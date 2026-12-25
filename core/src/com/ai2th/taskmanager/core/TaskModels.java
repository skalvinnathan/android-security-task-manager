package com.ai2th.taskmanager.core;

import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Core data models for the Android Native Security Task Manager.
 * Designed as pure Java so the logic can be unit-tested standalone and ported
 * cleanly into AOSP's system_server (TaskManagerService).
 */
public final class TaskModels {
    private TaskModels() {}

    public enum SortMode {
        CPU,
        RAM,
        JOBS,
        RISK,
        SCORE
    }

    public enum ProcessKind {
        KERNEL,
        NATIVE_DAEMON,
        CORE_SYSTEM,
        SYSTEM_APP,
        USER_APP
    }

    public enum SafetyLevel {
        /** Must never be stopped from the Task Manager UI or service. */
        PROTECTED,
        /** Non-user or sensitive component; require explicit confirmation. */
        WARN_BEFORE_STOP,
        /** Normal user-installed or stoppable background package. */
        STOPPABLE
    }

    public enum RiskSeverity {
        CLEAN,
        LOW,
        MEDIUM,
        HIGH,
        CRITICAL
    }

    public enum RiskFlag {
        /** Background (non-foreground) process using elevated CPU (>= 5%). */
        HIGH_CPU_BACKGROUND,
        /** High RAM usage (>= 250 MiB). */
        HIGH_RAM,
        /** Non-system app with no known app-store installer (sideloaded/unknown). */
        UNKNOWN_INSTALLER,
        /** High kernel-mode CPU share (>= 2x user CPU and >= 2% total) worth inspecting. */
        ELEVATED_KERNEL_CPU,
        /** App has many registered/active background jobs (>= 5). */
        MANY_BACKGROUND_JOBS,
        /** App holds an active Accessibility Service (top trojan/stalkerware vector). */
        ACCESSIBILITY_SERVICE_ACTIVE,
        /** App can read all notifications including 2FA OTPs and private messages. */
        NOTIFICATION_LISTENER_ACTIVE,
        /** App has active Device Admin privileges (can block uninstallation). */
        DEVICE_ADMIN_ACTIVE,
        /** App is allowed to draw overlays over other apps (tapjacking risk). */
        OVERLAY_ALLOWED,
        /** App currently holds a CPU WakeLock (keeps CPU awake with screen off). */
        HOLDING_WAKELOCK,
        /** App schedules excessive background wake-up alarms. */
        EXCESSIVE_WAKEUP_ALARMS,
        /** Non-system app granted sensitive sensor/messaging AppOps (camera/mic/SMS). */
        SENSITIVE_APPOPS_GRANTED,
        /** App is allowed to install other APKs (REQUEST_INSTALL_PACKAGES). */
        CAN_INSTALL_APPS,
        /** Non-store app that actually installed one or more other apps (dropper behavior). */
        INSTALLED_OTHER_APPS,
        /** Non-system app whose non-store installer is no longer installed (leftover payload). */
        ORPHANED_INSTALLER
    }

    public record MemorySummary(
            long totalRamKb,
            long usedRamKb,
            long availableRamKb,
            long trueFreeRamKb,
            long cachedPssKb,
            long cachedKernelKb,
            long zramPhysicalKb,
            long swapUsedKb,
            long swapTotalKb,
            String status
    ) {
        public double usedPercent() {
            return totalRamKb > 0 ? Math.round((usedRamKb * 1000.0) / totalRamKb) / 10.0 : 0.0;
        }

        public long cachedTotalKb() {
            return cachedPssKb + cachedKernelKb;
        }
    }

    public record ActiveServiceInfo(
            int userId,
            String ownerPackage,
            String component,
            String hostProcessName,
            int hostPid,
            boolean isForeground
    ) {}

    public record ScheduledJobInfo(
            String jobId,
            String sourcePackage,
            String component,
            boolean isActive
    ) {}

    public record WakeLockInfo(
            String type,
            String tag,
            int uid,
            int pid,
            String ownerPackage
    ) {}

    public record AlarmStats(
            String packageName,
            int uid,
            int wakeupCount,
            int totalAlarms,
            int pendingAlarms
    ) {}

    public record DeviceSecurityPosture(
            String wakefulness,
            Set<String> accessibilityPackages,
            Set<String> notificationListenerPackages,
            Set<String> deviceAdminPackages,
            Set<String> overlayPackages,
            Set<String> installUnknownPackages,
            Set<String> cameraAllowedPackages,
            Set<String> micAllowedPackages,
            Set<String> smsAllowedPackages,
            List<WakeLockInfo> wakeLocks,
            Map<String, AlarmStats> alarmStatsByPackage,
            Map<Integer, Integer> pendingAlarmsByUid
    ) {
        public DeviceSecurityPosture {
            accessibilityPackages = Set.copyOf(accessibilityPackages);
            notificationListenerPackages = Set.copyOf(notificationListenerPackages);
            deviceAdminPackages = Set.copyOf(deviceAdminPackages);
            overlayPackages = Set.copyOf(overlayPackages);
            installUnknownPackages = Set.copyOf(installUnknownPackages);
            cameraAllowedPackages = Set.copyOf(cameraAllowedPackages);
            micAllowedPackages = Set.copyOf(micAllowedPackages);
            smsAllowedPackages = Set.copyOf(smsAllowedPackages);
            wakeLocks = List.copyOf(wakeLocks);
            alarmStatsByPackage = Map.copyOf(alarmStatsByPackage);
            pendingAlarmsByUid = Map.copyOf(pendingAlarmsByUid);
        }

        public static DeviceSecurityPosture empty() {
            return new DeviceSecurityPosture(
                    "unknown", Set.of(), Set.of(), Set.of(), Set.of(), Set.of(),
                    Set.of(), Set.of(), Set.of(), List.of(), Map.of(), Map.of());
        }
    }

    public record RiskAssessment(
            int score,
            RiskSeverity severity,
            List<String> reasons
    ) {
        public RiskAssessment {
            reasons = List.copyOf(reasons);
        }
    }

    public record RawCpuSample(
            int pid,
            String processName,
            double cpuPercent,
            double cpuUserPercent,
            double cpuKernelPercent,
            long minorFaults,
            long majorFaults
    ) {}

    public record RawMemSample(
            int pid,
            String processName,
            long rssKb,
            boolean hasActivities
    ) {}

    public record PackageMetadata(
            String packageName,
            int uid,
            String installerPackage,
            boolean isSystemApp
    ) {}

    public record ProcessEntry(
            int pid,
            int uid,
            String processName,
            String basePackage,
            String installerPackage,
            double cpuPercent,
            double cpuUserPercent,
            double cpuKernelPercent,
            long rssKb,
            boolean isSystemApp,
            boolean isForeground,
            ProcessKind kind,
            SafetyLevel safetyLevel,
            Set<RiskFlag> riskFlags
    ) {
        public ProcessEntry {
            riskFlags = Collections.unmodifiableSet(
                    riskFlags.isEmpty() ? EnumSet.noneOf(RiskFlag.class) : EnumSet.copyOf(riskFlags));
        }
    }

    public record AppTaskSummary(
            String id,
            String displayName,
            int uid,
            String installerPackage,
            double totalCpuPercent,
            double totalCpuUserPercent,
            double totalCpuKernelPercent,
            long totalRssKb,
            double ramPercent,
            int processCount,
            boolean isSystemApp,
            boolean isForeground,
            ProcessKind kind,
            SafetyLevel safetyLevel,
            Set<RiskFlag> riskFlags,
            RiskAssessment riskAssessment,
            List<ProcessEntry> processes,
            List<ActiveServiceInfo> activeServices,
            List<ScheduledJobInfo> scheduledJobs,
            List<WakeLockInfo> wakeLocks,
            AlarmStats alarmStats,
            boolean installerStillInstalled,
            List<String> installedChildren
    ) {
        public AppTaskSummary {
            riskFlags = Collections.unmodifiableSet(
                    riskFlags.isEmpty() ? EnumSet.noneOf(RiskFlag.class) : EnumSet.copyOf(riskFlags));
            processes = List.copyOf(processes);
            activeServices = List.copyOf(activeServices);
            scheduledJobs = List.copyOf(scheduledJobs);
            wakeLocks = List.copyOf(wakeLocks);
            installedChildren = List.copyOf(installedChildren);
        }

        public int activeJobCount() {
            int count = 0;
            for (ScheduledJobInfo job : scheduledJobs) {
                if (job.isActive()) {
                    count++;
                }
            }
            return count;
        }

        public boolean isStoppable() {
            return safetyLevel != SafetyLevel.PROTECTED
                    && (kind == ProcessKind.USER_APP || kind == ProcessKind.SYSTEM_APP);
        }
    }

    public record TaskSnapshot(
            String windowDescription,
            String loadAverage,
            MemorySummary memorySummary,
            DeviceSecurityPosture securityPosture,
            List<AppTaskSummary> apps
    ) {
        public TaskSnapshot {
            apps = List.copyOf(apps);
        }
    }
}
