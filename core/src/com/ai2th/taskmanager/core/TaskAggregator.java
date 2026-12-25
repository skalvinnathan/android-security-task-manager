package com.ai2th.taskmanager.core;

import com.ai2th.taskmanager.core.TaskModels.ActiveServiceInfo;
import com.ai2th.taskmanager.core.TaskModels.AlarmStats;
import com.ai2th.taskmanager.core.TaskModels.AppTaskSummary;
import com.ai2th.taskmanager.core.TaskModels.DeviceSecurityPosture;
import com.ai2th.taskmanager.core.TaskModels.MemorySummary;
import com.ai2th.taskmanager.core.TaskModels.PackageMetadata;
import com.ai2th.taskmanager.core.TaskModels.ProcessEntry;
import com.ai2th.taskmanager.core.TaskModels.ProcessKind;
import com.ai2th.taskmanager.core.TaskModels.RawCpuSample;
import com.ai2th.taskmanager.core.TaskModels.RawMemSample;
import com.ai2th.taskmanager.core.TaskModels.RiskAssessment;
import com.ai2th.taskmanager.core.TaskModels.RiskFlag;
import com.ai2th.taskmanager.core.TaskModels.SafetyLevel;
import com.ai2th.taskmanager.core.TaskModels.ScheduledJobInfo;
import com.ai2th.taskmanager.core.TaskModels.SortMode;
import com.ai2th.taskmanager.core.TaskModels.TaskSnapshot;
import com.ai2th.taskmanager.core.TaskModels.WakeLockInfo;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Merges CPU, memory, active services, scheduled jobs, wake locks, alarms,
 * and Android security capabilities into a unified Security Task Manager snapshot.
 * Traces subprocesses and sandboxed helpers (e.g., WebView) back to the owning app.
 */
public final class TaskAggregator {
    private static final int MANY_JOBS_THRESHOLD = 5;
    private static final int EXCESSIVE_WAKEUPS_THRESHOLD = 100;
    private static final int EXCESSIVE_PENDING_ALARMS_THRESHOLD = 10;

    private TaskAggregator() {}

    public static TaskSnapshot aggregate(
            String windowDescription,
            String loadAverage,
            List<RawCpuSample> cpuSamples,
            List<RawMemSample> memSamples,
            Map<String, PackageMetadata> packages,
            boolean includeSystemInternals
    ) {
        return aggregate(windowDescription, loadAverage,
                new MemorySummary(0, 0, 0, 0, 0, 0, 0, 0, 0, "unknown"),
                cpuSamples, memSamples, List.of(), List.of(),
                DeviceSecurityPosture.empty(), packages,
                includeSystemInternals, SortMode.CPU);
    }

    public static TaskSnapshot aggregate(
            String windowDescription,
            String loadAverage,
            MemorySummary memorySummary,
            List<RawCpuSample> cpuSamples,
            List<RawMemSample> memSamples,
            List<ActiveServiceInfo> activeServices,
            List<ScheduledJobInfo> scheduledJobs,
            Map<String, PackageMetadata> packages,
            boolean includeSystemInternals,
            SortMode sortMode
    ) {
        return aggregate(windowDescription, loadAverage, memorySummary,
                cpuSamples, memSamples, activeServices, scheduledJobs,
                DeviceSecurityPosture.empty(), packages,
                includeSystemInternals, sortMode);
    }

    public static TaskSnapshot aggregate(
            String windowDescription,
            String loadAverage,
            MemorySummary memorySummary,
            List<RawCpuSample> cpuSamples,
            List<RawMemSample> memSamples,
            List<ActiveServiceInfo> activeServices,
            List<ScheduledJobInfo> scheduledJobs,
            DeviceSecurityPosture posture,
            Map<String, PackageMetadata> packages,
            boolean includeSystemInternals,
            SortMode sortMode
    ) {
        DeviceSecurityPosture safePosture = posture != null ? posture : DeviceSecurityPosture.empty();
        InstallerLineage.LineageReport lineage = InstallerLineage.analyze(packages);
        var orphanedSet = InstallerLineage.findOrphanedSet(lineage);

        Map<Integer, RawMemSample> memByPid = new HashMap<>();
        for (RawMemSample s : memSamples) {
            memByPid.put(s.pid(), s);
        }

        // Index host PID -> owning package from active services so sandboxed helper
        // processes (such as WebView) get attributed back to the app using them.
        Map<Integer, String> pidToOwner = new HashMap<>();
        Map<String, List<ActiveServiceInfo>> servicesByOwner = new HashMap<>();
        for (ActiveServiceInfo svc : activeServices) {
            servicesByOwner.computeIfAbsent(svc.ownerPackage(), ignored -> new ArrayList<>()).add(svc);
            if (svc.hostPid() > 0 && svc.hostProcessName() != null
                    && svc.hostProcessName().contains(":sandboxed_process")) {
                pidToOwner.putIfAbsent(svc.hostPid(), svc.ownerPackage());
            }
        }

        Map<String, List<ScheduledJobInfo>> jobsByOwner = new HashMap<>();
        for (ScheduledJobInfo job : scheduledJobs) {
            jobsByOwner.computeIfAbsent(job.sourcePackage(), ignored -> new ArrayList<>()).add(job);
        }

        Map<String, List<WakeLockInfo>> wakeLocksByPkg = new HashMap<>();
        Map<Integer, List<WakeLockInfo>> wakeLocksByUid = new HashMap<>();
        for (WakeLockInfo wl : safePosture.wakeLocks()) {
            if (wl.ownerPackage() != null && !wl.ownerPackage().isBlank()) {
                wakeLocksByPkg.computeIfAbsent(wl.ownerPackage(), ignored -> new ArrayList<>()).add(wl);
            } else if (wl.uid() >= 0) {
                wakeLocksByUid.computeIfAbsent(wl.uid(), ignored -> new ArrayList<>()).add(wl);
            }
        }

        // Union of all PIDs observed in either CPU or memory output.
        Map<Integer, ProcessEntry> mergedByPid = new LinkedHashMap<>();
        for (RawCpuSample cpu : cpuSamples) {
            RawMemSample mem = memByPid.get(cpu.pid());
            mergedByPid.put(cpu.pid(), buildEntry(cpu, mem, packages));
        }
        for (RawMemSample mem : memSamples) {
            if (!mergedByPid.containsKey(mem.pid())) {
                mergedByPid.put(mem.pid(), buildEntry(null, mem, packages));
            }
        }

        // Group entries by owning package (tracing sandboxed PIDs back to owner).
        Map<String, List<ProcessEntry>> grouped = new LinkedHashMap<>();
        for (ProcessEntry entry : mergedByPid.values()) {
            if (!includeSystemInternals
                    && (entry.kind() == ProcessKind.KERNEL || entry.kind() == ProcessKind.NATIVE_DAEMON)) {
                continue;
            }
            String groupKey = pidToOwner.getOrDefault(entry.pid(), normalizeGroupKey(entry));
            grouped.computeIfAbsent(groupKey, ignored -> new ArrayList<>()).add(entry);
        }

        long totalRamKb = memorySummary != null ? memorySummary.totalRamKb() : 0L;
        List<AppTaskSummary> apps = new ArrayList<>();
        for (Map.Entry<String, List<ProcessEntry>> e : grouped.entrySet()) {
            String appId = e.getKey();
            List<ProcessEntry> procs = e.getValue();
            procs.sort(Comparator.comparingDouble(ProcessEntry::cpuPercent)
                    .thenComparingLong(ProcessEntry::rssKb)
                    .reversed());

            PackageMetadata ownerMeta = packages.get(appId);
            ProcessEntry primary = procs.get(0);
            int uid = ownerMeta != null ? ownerMeta.uid() : primary.uid();
            String installer = ownerMeta != null ? ownerMeta.installerPackage() : primary.installerPackage();
            boolean anySystem = ownerMeta != null && ownerMeta.isSystemApp();

            double totalCpu = 0.0;
            double totalUser = 0.0;
            double totalKernel = 0.0;
            long totalRssKb = 0L;
            boolean anyForeground = false;
            SafetyLevel strictestSafety = SafetyLevel.STOPPABLE;

            List<ActiveServiceInfo> appServices = servicesByOwner.getOrDefault(appId, List.of());
            for (ActiveServiceInfo svc : appServices) {
                anyForeground |= svc.isForeground();
            }
            List<ScheduledJobInfo> appJobs = jobsByOwner.getOrDefault(appId, List.of());

            for (ProcessEntry p : procs) {
                totalCpu += p.cpuPercent();
                totalUser += p.cpuUserPercent();
                totalKernel += p.cpuKernelPercent();
                totalRssKb += p.rssKb();
                anyForeground |= p.isForeground();
                // Never let a hosted system helper (e.g., WebView sandboxed process)
                // flip a user app into isSystemApp=true or WARN_BEFORE_STOP.
                boolean isOwnProcess = p.basePackage().equals(appId);
                if (ownerMeta == null && isOwnProcess) {
                    anySystem |= p.isSystemApp();
                }
                if (isOwnProcess && p.safetyLevel().ordinal() < strictestSafety.ordinal()) {
                    strictestSafety = p.safetyLevel();
                }
            }

            ProcessKind appKind = ownerMeta != null
                    ? SafetyClassifier.classifyKind(appId, appId, uid, ownerMeta.isSystemApp())
                    : primary.kind();
            if (ownerMeta != null) {
                strictestSafety = SafetyClassifier.classifySafety(appKind, appId, ownerMeta.isSystemApp());
            }

            List<WakeLockInfo> appWakeLocks = new ArrayList<>();
            appWakeLocks.addAll(wakeLocksByPkg.getOrDefault(appId, List.of()));
            if (uid >= 0 && wakeLocksByUid.containsKey(uid)) {
                appWakeLocks.addAll(wakeLocksByUid.get(uid));
            }

            AlarmStats alarmStats = safePosture.alarmStatsByPackage().get(appId);
            int pendingAlarms = uid >= 0 ? safePosture.pendingAlarmsByUid().getOrDefault(uid, 0) : 0;
            if (alarmStats == null && pendingAlarms > 0) {
                alarmStats = new AlarmStats(appId, uid, 0, 0, pendingAlarms);
            } else if (alarmStats != null && pendingAlarms > alarmStats.pendingAlarms()) {
                alarmStats = new AlarmStats(appId, alarmStats.uid(), alarmStats.wakeupCount(),
                        alarmStats.totalAlarms(), pendingAlarms);
            }

            var evaluatedRisks = SafetyClassifier.evaluateRiskFlags(
                    appKind, uid, anySystem, anyForeground, installer,
                    totalCpu, totalUser, totalKernel, totalRssKb);
            EnumSet<RiskFlag> appRisks = evaluatedRisks.isEmpty()
                    ? EnumSet.noneOf(RiskFlag.class)
                    : EnumSet.copyOf(evaluatedRisks);

            boolean isApp = appKind == ProcessKind.USER_APP || appKind == ProcessKind.SYSTEM_APP;
            if (isApp) {
                if (appJobs.size() >= MANY_JOBS_THRESHOLD) {
                    appRisks.add(RiskFlag.MANY_BACKGROUND_JOBS);
                }
                if (safePosture.accessibilityPackages().contains(appId)) {
                    appRisks.add(RiskFlag.ACCESSIBILITY_SERVICE_ACTIVE);
                }
                if (safePosture.notificationListenerPackages().contains(appId)) {
                    appRisks.add(RiskFlag.NOTIFICATION_LISTENER_ACTIVE);
                }
                if (safePosture.deviceAdminPackages().contains(appId)) {
                    appRisks.add(RiskFlag.DEVICE_ADMIN_ACTIVE);
                }
                if (safePosture.overlayPackages().contains(appId)) {
                    appRisks.add(RiskFlag.OVERLAY_ALLOWED);
                }
                if (safePosture.installUnknownPackages().contains(appId)) {
                    appRisks.add(RiskFlag.CAN_INSTALL_APPS);
                }
                List<String> installedChildren = lineage.childrenOf(appId);
                if (!SafetyClassifier.isTrustedInstaller(appId) && !installedChildren.isEmpty()) {
                    appRisks.add(RiskFlag.INSTALLED_OTHER_APPS);
                }
                if (orphanedSet.contains(appId)) {
                    appRisks.add(RiskFlag.ORPHANED_INSTALLER);
                }
                if (!appWakeLocks.isEmpty()) {
                    appRisks.add(RiskFlag.HOLDING_WAKELOCK);
                }
                if (alarmStats != null && (alarmStats.wakeupCount() >= EXCESSIVE_WAKEUPS_THRESHOLD
                        || alarmStats.pendingAlarms() >= EXCESSIVE_PENDING_ALARMS_THRESHOLD)) {
                    appRisks.add(RiskFlag.EXCESSIVE_WAKEUP_ALARMS);
                }
                if (appKind == ProcessKind.USER_APP && !anySystem
                        && (safePosture.cameraAllowedPackages().contains(appId)
                        || safePosture.micAllowedPackages().contains(appId)
                        || safePosture.smsAllowedPackages().contains(appId))) {
                    appRisks.add(RiskFlag.SENSITIVE_APPOPS_GRANTED);
                }
            }

            List<String> childPkgs = lineage.childrenOf(appId);
            boolean installerInstalled = InstallerLineage.isInstallerStillInstalled(ownerMeta, packages);

            RiskAssessment assessment = RiskScorer.score(appKind, anySystem, appRisks);
            double ramPct = totalRamKb > 0 ? round1((totalRssKb * 100.0) / totalRamKb) : 0.0;

            apps.add(new AppTaskSummary(
                    appId,
                    appId,
                    uid,
                    installer,
                    round1(totalCpu),
                    round1(totalUser),
                    round1(totalKernel),
                    totalRssKb,
                    ramPct,
                    procs.size(),
                    anySystem,
                    anyForeground,
                    appKind,
                    strictestSafety,
                    appRisks,
                    assessment,
                    procs,
                    appServices,
                    appJobs,
                    appWakeLocks,
                    alarmStats,
                    installerInstalled,
                    childPkgs
            ));
        }

        apps.sort(comparatorFor(sortMode));
        return new TaskSnapshot(windowDescription, loadAverage, memorySummary, safePosture, apps);
    }

    public static Optional<AppTaskSummary> findByPackage(TaskSnapshot snapshot, String packageName) {
        return snapshot.apps().stream()
                .filter(a -> a.id().equals(packageName))
                .findFirst();
    }

    private static Comparator<AppTaskSummary> comparatorFor(SortMode mode) {
        return switch (mode) {
            case RAM -> Comparator.comparingLong(AppTaskSummary::totalRssKb)
                    .thenComparingDouble(AppTaskSummary::totalCpuPercent)
                    .reversed()
                    .thenComparing(AppTaskSummary::displayName);
            case JOBS -> Comparator.comparingInt((AppTaskSummary a) -> a.scheduledJobs().size() + a.activeServices().size())
                    .thenComparingLong(AppTaskSummary::totalRssKb)
                    .reversed()
                    .thenComparing(AppTaskSummary::displayName);
            case RISK -> Comparator.comparingInt((AppTaskSummary a) -> a.riskFlags().size())
                    .thenComparingInt((AppTaskSummary a) -> a.riskAssessment().score())
                    .thenComparingDouble(AppTaskSummary::totalCpuPercent)
                    .reversed()
                    .thenComparing(AppTaskSummary::displayName);
            case SCORE -> Comparator.comparingInt((AppTaskSummary a) -> a.riskAssessment().score())
                    .thenComparingDouble(AppTaskSummary::totalCpuPercent)
                    .thenComparingLong(AppTaskSummary::totalRssKb)
                    .reversed()
                    .thenComparing(AppTaskSummary::displayName);
            case CPU -> Comparator.comparingDouble(AppTaskSummary::totalCpuPercent)
                    .thenComparingLong(AppTaskSummary::totalRssKb)
                    .reversed()
                    .thenComparing(AppTaskSummary::displayName);
        };
    }

    private static ProcessEntry buildEntry(
            RawCpuSample cpu,
            RawMemSample mem,
            Map<String, PackageMetadata> packages
    ) {
        String processName = cpu != null ? cpu.processName() : mem.processName();
        int pid = cpu != null ? cpu.pid() : mem.pid();
        if ("system_server".equals(processName) || "system".equals(processName)) {
            processName = "system_server";
        }
        String basePackage = resolveOwnerPackage(SafetyClassifier.extractBasePackage(processName), packages);
        PackageMetadata meta = packages.get(basePackage);

        int uid = meta != null ? meta.uid() : ("system_server".equals(basePackage) ? 1000 : -1);
        boolean isSystemApp = meta != null && meta.isSystemApp();
        String installer = meta != null ? meta.installerPackage() : null;
        boolean isForeground = mem != null && mem.hasActivities();
        double cpuTotal = cpu != null ? cpu.cpuPercent() : 0.0;
        double cpuUser = cpu != null ? cpu.cpuUserPercent() : 0.0;
        double cpuKernel = cpu != null ? cpu.cpuKernelPercent() : 0.0;
        long rssKb = mem != null ? mem.rssKb() : 0L;

        ProcessKind kind = SafetyClassifier.classifyKind(processName, basePackage, uid, isSystemApp);
        SafetyLevel safety = SafetyClassifier.classifySafety(kind, basePackage, isSystemApp);
        var risks = SafetyClassifier.evaluateRiskFlags(
                kind, uid, isSystemApp, isForeground, installer, cpuTotal, cpuUser, cpuKernel, rssKb);

        return new ProcessEntry(
                pid, uid, processName, basePackage, installer,
                cpuTotal, cpuUser, cpuKernel, rssKb,
                isSystemApp, isForeground, kind, safety, risks
        );
    }

    /**
     * Resolves colon-less custom process names (e.g., `com.google.android.gms.unstable`,
     * `com.miui.securitycenter.remote`) to the longest matching installed package prefix.
     * In AOSP itself, TaskManagerService uses RunningAppProcessInfo.pkgList directly.
     */
    static String resolveOwnerPackage(String basePackage, Map<String, PackageMetadata> packages) {
        if (basePackage == null || basePackage.isEmpty() || packages.containsKey(basePackage)) {
            return basePackage;
        }
        String candidate = basePackage;
        while (true) {
            int dot = candidate.lastIndexOf('.');
            if (dot <= 0) {
                return basePackage;
            }
            candidate = candidate.substring(0, dot);
            if (packages.containsKey(candidate)) {
                return candidate;
            }
        }
    }

    private static String normalizeGroupKey(ProcessEntry entry) {
        if ("system_server".equals(entry.processName())) {
            return "system_server";
        }
        if (!entry.basePackage().isEmpty()) {
            return entry.basePackage();
        }
        return entry.processName();
    }

    private static double round1(double v) {
        return Math.round(v * 10.0) / 10.0;
    }
}
