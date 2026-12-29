package com.ai2th.taskmanager.core;

import com.ai2th.taskmanager.core.TaskModels.ActiveServiceInfo;
import com.ai2th.taskmanager.core.TaskModels.AlarmStats;
import com.ai2th.taskmanager.core.TaskModels.AppTaskSummary;
import com.ai2th.taskmanager.core.TaskModels.DeviceSecurityPosture;
import com.ai2th.taskmanager.core.TaskModels.MemorySummary;
import com.ai2th.taskmanager.core.TaskModels.PackageMetadata;
import com.ai2th.taskmanager.core.TaskModels.ProcessEntry;
import com.ai2th.taskmanager.core.TaskModels.ScheduledJobInfo;
import com.ai2th.taskmanager.core.TaskModels.SortMode;
import com.ai2th.taskmanager.core.TaskModels.TaskSnapshot;
import com.ai2th.taskmanager.core.TaskModels.WakeLockInfo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Production-grade CLI Security Task Manager over adb.
 * Mirrors the exact logic of AOSP's proposed TaskManagerService.
 */
public final class TaskManagerCli {
    // Prevents shell metacharacter injection when invoking `adb shell am force-stop`.
    private static final Pattern LEGAL_PACKAGE_PATTERN = Pattern.compile(
            "^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+)+$"
    );

    private TaskManagerCli() {}

    public static void main(String[] args) throws Exception {
        boolean includeInternals = false;
        boolean confirmStop = false;
        boolean auditMode = false;
        boolean jsonMode = false;
        boolean lineageMode = false;
        boolean demoMode = false;
        int servePort = 0;
        int watchSeconds = 0;
        int limit = 20;
        SortMode sortMode = SortMode.CPU;
        String tracePkg = null;
        String stopPkg = null;
        String uninstallPkg = null;

        for (String arg : args) {
            if ("--help".equals(arg) || "-h".equals(arg)) {
                printUsage();
                return;
            } else if ("--all".equals(arg)) {
                includeInternals = true;
            } else if ("--confirm".equals(arg)) {
                confirmStop = true;
            } else if ("--audit".equals(arg)) {
                auditMode = true;
            } else if ("--json".equals(arg)) {
                jsonMode = true;
            } else if ("--lineage".equals(arg)) {
                lineageMode = true;
            } else if ("--demo".equals(arg)) {
                demoMode = true;
            } else if ("--serve".equals(arg)) {
                servePort = 8765;
            } else if (arg.startsWith("--serve=")) {
                try {
                    servePort = Integer.parseInt(arg.substring("--serve=".length()));
                } catch (NumberFormatException ex) {
                    System.err.println("ERROR: Invalid --serve port: " + arg);
                    System.exit(1);
                }
                if (servePort < 1024 || servePort > 65535) {
                    System.err.println("ERROR: --serve port must be between 1024 and 65535.");
                    System.exit(1);
                }
            } else if ("--watch".equals(arg)) {
                watchSeconds = 3;
            } else if (arg.startsWith("--watch=")) {
                try {
                    watchSeconds = Integer.parseInt(arg.substring("--watch=".length()));
                } catch (NumberFormatException ex) {
                    System.err.println("ERROR: Invalid --watch interval: " + arg);
                    System.exit(1);
                }
                if (watchSeconds < 1) {
                    System.err.println("ERROR: --watch interval must be >= 1 second.");
                    System.exit(1);
                }
            } else if (arg.startsWith("--limit=")) {
                try {
                    limit = Integer.parseInt(arg.substring("--limit=".length()));
                } catch (NumberFormatException ex) {
                    System.err.println("ERROR: Invalid --limit value: " + arg);
                    System.exit(1);
                }
                if (limit < 1) {
                    System.err.println("ERROR: --limit must be >= 1.");
                    System.exit(1);
                }
            } else if (arg.startsWith("--sort=")) {
                String rawSort = arg.substring("--sort=".length()).toUpperCase(Locale.ROOT);
                try {
                    sortMode = SortMode.valueOf(rawSort);
                } catch (IllegalArgumentException ex) {
                    System.err.println("ERROR: Unknown --sort mode '" + rawSort + "'. Use cpu, ram, jobs, risk, or score.");
                    System.exit(1);
                }
            } else if (arg.startsWith("--trace=")) {
                tracePkg = arg.substring("--trace=".length()).trim();
                if (!isValidPackageName(tracePkg)) {
                    System.err.println("ERROR: Invalid package name for --trace: " + tracePkg);
                    System.exit(1);
                }
            } else if (arg.startsWith("--stop=")) {
                stopPkg = arg.substring("--stop=".length()).trim();
                if (!isValidPackageName(stopPkg)) {
                    System.err.println("ERROR: Invalid package name for --stop: " + stopPkg);
                    System.exit(1);
                }
            } else if (arg.startsWith("--uninstall=")) {
                uninstallPkg = arg.substring("--uninstall=".length()).trim();
                if (!isValidPackageName(uninstallPkg)) {
                    System.err.println("ERROR: Invalid package name for --uninstall: " + uninstallPkg);
                    System.exit(1);
                }
            } else {
                System.err.println("ERROR: Unknown argument: " + arg);
                printUsage();
                System.exit(1);
            }
        }

        if (servePort > 0) {
            final int finalPort = servePort;
            final boolean isDemo = demoMode;
            java.nio.file.Path htmlPath = java.nio.file.Path.of("dashboard", "index.html");
            DashboardServer.start(finalPort, htmlPath,
                    () -> isDemo ? DemoSnapshot.create() : captureDashboardData(),
                    pkg -> {
                        if (!isDemo) runAdb("shell", "am", "force-stop", pkg);
                    },
                    (pkg, op) -> {
                        if (!isDemo) runAdb("shell", "cmd", "appops", "set", pkg, op, "ignore");
                    },
                    pkg -> {
                        if (!isDemo) runAdb("shell", "pm", "uninstall", "--user", "0", pkg);
                    });
            // Keep daemon alive until Ctrl+C.
            Thread.currentThread().join();
            return;
        }

        if (demoMode) {
            var demo = DemoSnapshot.create();
            if (jsonMode) {
                System.out.print(JsonFormatter.toJson(demo.snapshot(), limit));
            } else if (auditMode) {
                printAudit(demo.snapshot(), demo.lineage(), limit);
            } else if (lineageMode) {
                printLineage(demo.packages(), demo.lineage(), demo.snapshot().securityPosture());
            } else if (tracePkg != null) {
                printTrace(demo.snapshot(), demo.packages(), demo.lineage(), tracePkg);
            } else if (uninstallPkg != null) {
                handleUninstall(uninstallPkg, demo.packages(), demo.lineage(),
                        demo.snapshot().securityPosture(), false);
            } else {
                printOverview(demo.snapshot(), sortMode, limit, includeInternals);
            }
            return;
        }

        if (auditMode && sortMode == SortMode.CPU) {
            sortMode = SortMode.SCORE;
        }

        do {
            CapturedState state = captureState(includeInternals, sortMode);
            TaskSnapshot snapshot = state.snapshot();
            if (jsonMode) {
                System.out.print(JsonFormatter.toJson(snapshot, limit));
                return;
            }
            if (lineageMode) {
                printLineage(state.packages(), state.lineage(), snapshot.securityPosture());
                return;
            }
            if (uninstallPkg != null) {
                handleUninstall(uninstallPkg, state.packages(), state.lineage(),
                        snapshot.securityPosture(), confirmStop);
                return;
            }
            if (tracePkg != null) {
                printTrace(snapshot, state.packages(), state.lineage(), tracePkg);
                return;
            }
            if (stopPkg != null) {
                handleStop(snapshot, stopPkg, confirmStop);
                return;
            }
            if (watchSeconds > 0) {
                System.out.println("\n--- Refresh (" + java.time.LocalTime.now().withNano(0) + ") ---");
            }
            if (auditMode) {
                printAudit(snapshot, state.lineage(), limit);
            } else {
                printOverview(snapshot, sortMode, limit, includeInternals);
            }
            if (watchSeconds > 0) {
                Thread.sleep(watchSeconds * 1000L);
            }
        } while (watchSeconds > 0);
    }

    private static DashboardServer.DashboardData captureDashboardData()
            throws IOException, InterruptedException {
        CapturedState state = captureState(true, SortMode.RAM);
        String bootRaw = runAdbBestEffort("shell", "cmd", "package", "query-receivers", "--brief",
                "-a", "android.intent.action.BOOT_COMPLETED");
        String usersRaw = runAdbBestEffort("shell", "pm", "list", "users");
        String batteryRaw = runAdbBestEffort("shell", "dumpsys", "battery");
        String storageRaw = runAdbBestEffort("shell", "df", "-k", "/data");
        String netRaw = runAdbBestEffort("shell", "dumpsys", "connectivity");
        String netstatsRaw = runAdbBestEffort("shell", "dumpsys", "netstats", "detail");
        String usageRaw = runAdbBestEffort("shell", "dumpsys", "usagestats");
        String coresRaw = runAdbBestEffort("shell", "nproc");
        String abi = runAdbBestEffort("shell", "getprop", "ro.product.cpu.abi").trim();
        String rel = runAdbBestEffort("shell", "getprop", "ro.build.version.release").trim();
        String model = runAdbBestEffort("shell", "getprop", "ro.product.model").trim();

        Set<String> systemPkgs = new java.util.HashSet<>();
        for (PackageMetadata m : state.packages().values()) {
            if (m.isSystemApp()) {
                systemPkgs.add(m.packageName());
            }
        }
        return new DashboardServer.DashboardData(
                state.snapshot(),
                state.packages(),
                state.lineage(),
                StartupReceiverParser.parseBootReceivers(bootRaw, systemPkgs),
                StartupReceiverParser.parseUsers(usersRaw),
                SystemVitalsParser.parseBattery(batteryRaw),
                SystemVitalsParser.parseStorage(storageRaw),
                SystemVitalsParser.parseNetwork(netRaw),
                NetworkUsageParser.parseNetstatsDetail(netstatsRaw),
                SystemVitalsParser.parseUsageStats(usageRaw),
                SystemVitalsParser.parseCpuCores(coresRaw),
                abi.isEmpty() ? "unknown" : abi,
                rel.isEmpty() ? "unknown" : rel,
                model.isEmpty() ? "Android" : model
        );
    }

    private record CapturedState(
            TaskSnapshot snapshot,
            Map<String, PackageMetadata> packages,
            InstallerLineage.LineageReport lineage
    ) {}

    private static CapturedState captureState(boolean includeInternals, SortMode sortMode)
            throws IOException, InterruptedException {
        String cpuRaw = runAdb("shell", "dumpsys", "cpuinfo");
        String memRaw = runAdb("shell", "dumpsys", "meminfo");
        String svcRaw = runAdb("shell", "dumpsys", "activity", "services");
        String jobRaw = runAdb("shell", "dumpsys", "jobscheduler");
        String pmSysRaw = runAdb("shell", "pm", "list", "packages", "-s");
        String pmMetaRaw = runAdb("shell", "pm", "list", "packages", "-i", "-U");

        // Security surfaces (best-effort so older/restricted Android builds still work).
        String a11yRaw = runAdbBestEffort("shell", "settings", "get", "secure", "enabled_accessibility_services");
        String notifRaw = runAdbBestEffort("shell", "settings", "get", "secure", "enabled_notification_listeners");
        String adminRaw = runAdbBestEffort("shell", "dumpsys", "device_policy");
        String overlayRaw = runAdbBestEffort("shell", "cmd", "appops", "query-op", "SYSTEM_ALERT_WINDOW", "allow");
        String installRaw = runAdbBestEffort("shell", "cmd", "appops", "query-op", "REQUEST_INSTALL_PACKAGES", "allow");
        String cameraRaw = runAdbBestEffort("shell", "cmd", "appops", "query-op", "CAMERA", "allow");
        String micRaw = runAdbBestEffort("shell", "cmd", "appops", "query-op", "RECORD_AUDIO", "allow");
        String smsRaw = runAdbBestEffort("shell", "cmd", "appops", "query-op", "READ_SMS", "allow");
        String powerRaw = runAdbBestEffort("shell", "dumpsys", "power");
        String alarmRaw = runAdbBestEffort("shell", "dumpsys", "alarm");

        var powerInfo = SecurityAuditParser.parsePowerInfo(powerRaw);
        var alarmInfo = SecurityAuditParser.parseAlarmInfo(alarmRaw);
        DeviceSecurityPosture posture = new DeviceSecurityPosture(
                powerInfo.wakefulness(),
                SecurityAuditParser.parseComponentPackages(a11yRaw),
                SecurityAuditParser.parseComponentPackages(notifRaw),
                SecurityAuditParser.parseDeviceAdminPackages(adminRaw),
                SecurityAuditParser.parsePackageLines(overlayRaw),
                SecurityAuditParser.parsePackageLines(installRaw),
                SecurityAuditParser.parsePackageLines(cameraRaw),
                SecurityAuditParser.parsePackageLines(micRaw),
                SecurityAuditParser.parsePackageLines(smsRaw),
                powerInfo.wakeLocks(),
                alarmInfo.alarmStatsByPackage(),
                alarmInfo.pendingAlarmsByUid()
        );

        TelemetryParser.ParsedCpuInfo cpuInfo = TelemetryParser.parseCpuInfo(cpuRaw);
        MemorySummary memSummary = TelemetryParser.parseMemorySummary(memRaw);
        List<TaskModels.RawMemSample> memSamples = TelemetryParser.parseMemInfo(memRaw);
        List<ActiveServiceInfo> activeServices = TelemetryParser.parseActiveServices(svcRaw);
        List<ScheduledJobInfo> scheduledJobs = TelemetryParser.parseScheduledJobs(jobRaw);
        Set<String> systemPackages = TelemetryParser.parseSystemPackageNames(pmSysRaw);
        Map<String, PackageMetadata> packages = TelemetryParser.parsePackages(pmMetaRaw, systemPackages);
        InstallerLineage.LineageReport lineage = InstallerLineage.analyze(packages);

        TaskSnapshot snapshot = TaskAggregator.aggregate(
                cpuInfo.windowDescription(),
                cpuInfo.loadAverage(),
                memSummary,
                cpuInfo.samples(),
                memSamples,
                activeServices,
                scheduledJobs,
                posture,
                packages,
                includeInternals,
                sortMode
        );
        return new CapturedState(snapshot, packages, lineage);
    }

    static boolean isValidPackageName(String pkg) {
        return pkg != null && LEGAL_PACKAGE_PATTERN.matcher(pkg).matches();
    }

    private static void printUsage() {
        System.out.println("""
                Usage: java -cp out com.ai2th.taskmanager.core.TaskManagerCli [options]
                  --sort=cpu|ram|jobs|risk|score   Sort table (default: cpu; score in --audit)
                  --limit=N                        Rows to display (default: 20)
                  --all                            Include kernel threads & native daemons
                  --audit                          Security posture & threat-score audit report
                  --lineage                        Show apps allowed to install APKs & parent->child install chains
                  --json                           Emit structured JSON snapshot
                  --watch[=seconds]                Continuously monitor every N seconds (default: 3)
                  --trace=<package>                Forensic trace of processes, services, jobs, wakelocks, alarms, lineage
                  --stop=<package>                 Dry-run safe stop check (add --confirm to execute)
                  --uninstall=<package>            Check uninstall blockers & remediation plan (add --confirm to remove)
                  --serve[=port]                   Launch Windows-11-style web UI on 127.0.0.1 (default: 8765)
                  --demo                           Use zero-PII synthetic threat data (no phone required)
                  --help                           Show this help message
                """);
    }

    private static void printOverview(TaskSnapshot snapshot, SortMode sortMode, int limit, boolean includeInternals) {
        MemorySummary m = snapshot.memorySummary();
        System.out.println("=== Android Native Security Task Manager ===");
        System.out.println("Load Average : " + snapshot.loadAverage() + " | Wakefulness: " + snapshot.securityPosture().wakefulness());
        System.out.println("CPU Window   : " + snapshot.windowDescription());
        if (m != null && m.totalRamKb() > 0) {
            if (m.trueFreeRamKb() > 0 || m.cachedTotalKb() > 0) {
                System.out.printf("Memory (RAM) : %.2f GB used / %.2f GB total (%.1f%%) | %.2f GB free (+ %.2f GB cached) | ZRAM %.2f GB (status: %s)%n",
                        kbToGb(m.usedRamKb()), kbToGb(m.totalRamKb()), m.usedPercent(),
                        kbToGb(m.trueFreeRamKb()), kbToGb(m.cachedTotalKb()), kbToGb(m.swapUsedKb()), m.status());
            } else {
                System.out.printf("Memory (RAM) : %.2f GB used / %.2f GB total (%.1f%%) | %.2f GB avail (incl. cache) | ZRAM %.2f GB (status: %s)%n",
                        kbToGb(m.usedRamKb()), kbToGb(m.totalRamKb()), m.usedPercent(),
                        kbToGb(m.availableRamKb()), kbToGb(m.swapUsedKb()), m.status());
            }
        }
        System.out.println("Sorted by    : " + sortMode + " | Showing top "
                + Math.min(limit, snapshot.apps().size()) + " of " + snapshot.apps().size()
                + (includeInternals ? " (including kernel/native)" : " (apps & core system)"));
        System.out.println();
        System.out.printf("%-5s %-8s %-6s %-8s %-7s %-12s %-16s %-32s %s%n",
                "SCORE", "CPU%", "RAM%", "RAM(MB)", "SVC/JOB", "KIND", "SAFETY", "PACKAGE", "RISKS");
        System.out.println("-".repeat(142));

        int count = 0;
        for (AppTaskSummary app : snapshot.apps()) {
            if (count++ >= limit) {
                break;
            }
            String risks = app.riskFlags().isEmpty()
                    ? "-"
                    : app.riskFlags().stream().map(Enum::name).sorted().collect(Collectors.joining(","));
            String pkgLabel = app.processCount() > 1
                    ? app.displayName() + " (x" + app.processCount() + ")"
                    : app.displayName();
            String svcJob = app.activeServices().size() + "/" + app.scheduledJobs().size();

            System.out.printf("%-5d %-8.1f %-6.1f %-8.1f %-7s %-12s %-16s %-32s %s%n",
                    app.riskAssessment().score(),
                    app.totalCpuPercent(),
                    app.ramPercent(),
                    app.totalRssKb() / 1024.0,
                    svcJob,
                    app.kind(),
                    app.safetyLevel(),
                    truncate(pkgLabel, 32),
                    risks);
        }
    }

    private static void printAudit(TaskSnapshot snapshot, InstallerLineage.LineageReport lineage, int limit) {
        DeviceSecurityPosture p = snapshot.securityPosture();
        System.out.println("=== Android Security Posture Audit ===");
        System.out.println("Wakefulness            : " + p.wakefulness());
        System.out.println("Accessibility Services : " + formatSet(p.accessibilityPackages()));
        System.out.println("Notification Listeners : " + formatSet(p.notificationListenerPackages()));
        System.out.println("Device Admins          : " + formatSet(p.deviceAdminPackages()));
        System.out.println("Can Install APKs       : " + p.installUnknownPackages().size() + " app(s) (see --lineage)");
        System.out.println("Non-Store Chains       : " + lineage.nonStoreInstallChains().size() + " installer(s)");
        System.out.println("Orphaned Payloads      : " + (lineage.orphanedPayloads().isEmpty()
                ? "none" : String.join(", ", lineage.orphanedPayloads())));
        System.out.println("Overlay Allowed Apps   : " + p.overlayPackages().size() + " app(s)");
        System.out.println("Active CPU WakeLocks   : " + p.wakeLocks().size());
        System.out.println();
        System.out.println("Top Risk-Scored Running Apps (0–100):");
        System.out.println("-".repeat(110));

        int shown = 0;
        for (AppTaskSummary app : snapshot.apps()) {
            if (app.riskAssessment().score() == 0) {
                continue;
            }
            if (shown++ >= limit) {
                break;
            }
            System.out.printf("[%3d %-8s] %s (%s, installer=%s)%n",
                    app.riskAssessment().score(),
                    app.riskAssessment().severity(),
                    app.displayName(),
                    app.kind(),
                    app.installerPackage() != null ? app.installerPackage() : "none/unknown");
            for (String reason : app.riskAssessment().reasons()) {
                System.out.println("      " + reason);
            }
        }
        if (shown == 0) {
            System.out.println("  No risk-flagged running apps detected.");
        }
    }

    private static void printLineage(
            Map<String, PackageMetadata> packages,
            InstallerLineage.LineageReport lineage,
            DeviceSecurityPosture posture
    ) {
        System.out.println("=== App Installer Lineage & Dropper Detection ===");
        System.out.println("\nApps Allowed to Install Other APKs (REQUEST_INSTALL_PACKAGES):");
        if (posture.installUnknownPackages().isEmpty()) {
            System.out.println("  none");
        } else {
            for (String pkg : posture.installUnknownPackages()) {
                PackageMetadata meta = packages.get(pkg);
                String origin = meta == null ? "not installed"
                        : (meta.isSystemApp() ? "system" : "user, installer="
                                + (meta.installerPackage() != null ? meta.installerPackage() : "none/unknown"));
                List<String> kids = lineage.childrenOf(pkg);
                System.out.printf("  - %s (%s)%s%n", pkg, origin,
                        kids.isEmpty() ? "" : "  -> installed " + kids.size() + " app(s)");
            }
        }

        System.out.println("\nOrphaned Payloads (installer was uninstalled / non-store):");
        if (lineage.orphanedPayloads().isEmpty()) {
            System.out.println("  none");
        } else {
            for (String pkg : lineage.orphanedPayloads()) {
                PackageMetadata meta = packages.get(pkg);
                System.out.println("  ! " + pkg + " (original installer: "
                        + (meta != null ? meta.installerPackage() : "unknown") + ")");
            }
        }

        System.out.println("\nNon-Play-Store Install Chains:");
        if (lineage.nonStoreInstallChains().isEmpty()) {
            System.out.println("  none");
        } else {
            for (String installer : lineage.nonStoreInstallChains()) {
                List<String> kids = lineage.childrenOf(installer);
                String status = packages.containsKey(installer) ? "installed" : "UNINSTALLED";
                System.out.println("  " + installer + " [" + status + "] -> "
                        + kids.size() + " app(s): " + String.join(", ", kids));
            }
        }
    }

    private static void handleUninstall(
            String packageName,
            Map<String, PackageMetadata> packages,
            InstallerLineage.LineageReport lineage,
            DeviceSecurityPosture posture,
            boolean confirm
    ) throws Exception {
        InstallerLineage.UninstallPlan plan = InstallerLineage.buildUninstallPlan(
                packageName, packages, lineage, posture);
        System.out.println("=== Uninstall & Remediation Plan: " + packageName + " ===");
        System.out.println("Status   : " + plan.status());
        System.out.println("Upstream : " + (plan.upstreamInstaller() != null
                ? plan.upstreamInstaller() + (plan.upstreamStillInstalled() ? " (still installed)" : " (UNINSTALLED)")
                : "(preinstalled or unknown)"));
        System.out.println("Children : " + (plan.childPackages().isEmpty()
                ? "none" : String.join(", ", plan.childPackages())));

        if (!plan.blockers().isEmpty()) {
            System.out.println("\nBlockers / Warnings:");
            for (String b : plan.blockers()) {
                System.out.println("  ! " + b);
            }
        }
        System.out.println("\nRecommended Steps:");
        for (int i = 0; i < plan.steps().size(); i++) {
            System.out.println("  " + (i + 1) + ". " + plan.steps().get(i));
        }

        if (plan.status() == InstallerLineage.UninstallStatus.BLOCKED) {
            System.out.println("\nABORTED: Cannot uninstall until blocker is resolved.");
            System.exit(2);
        }
        if (!confirm) {
            System.out.println("\nDRY RUN: Re-run with --confirm to force-stop and uninstall `" + packageName + "` for user 0.");
            return;
        }
        runAdbBestEffort("shell", "am", "force-stop", packageName);
        runAdb("shell", "pm", "uninstall", "--user", "0", packageName);
        System.out.println("\nUNINSTALLED: Removed " + packageName + " for user 0.");
        if (!plan.childPackages().isEmpty()) {
            System.out.println("REMINDER: Check child apps installed by it: " + String.join(", ", plan.childPackages()));
        }
    }

    private static void printTrace(
            TaskSnapshot snapshot,
            Map<String, PackageMetadata> packages,
            InstallerLineage.LineageReport lineage,
            String packageName
    ) {
        Optional<AppTaskSummary> opt = TaskAggregator.findByPackage(snapshot, packageName);
        if (opt.isEmpty()) {
            System.out.println("Not currently running (or hidden internal): " + packageName);
            return;
        }
        AppTaskSummary app = opt.get();
        SafeStopPolicy.StopCheck stop = SafeStopPolicy.evaluate(app);
        InstallerLineage.UninstallPlan uninstall = InstallerLineage.buildUninstallPlan(
                packageName, packages, lineage, snapshot.securityPosture());
        System.out.println("=== Forensic Application Trace: " + app.displayName() + " ===");
        System.out.println("UID / Kind   : " + app.uid() + " / " + app.kind() + (app.isSystemApp() ? " (system)" : " (user)"));
        System.out.println("Installer    : " + (app.installerPackage() != null
                ? app.installerPackage() + (app.installerStillInstalled() ? " (installed)" : " (UNINSTALLED)")
                : "(none/unknown)"));
        System.out.println("Installed By : " + (app.installedChildren().isEmpty()
                ? "installed 0 other apps"
                : "installed " + app.installedChildren().size() + " app(s): " + String.join(", ", app.installedChildren())));
        System.out.printf("Totals       : %.1f%% CPU (user %.1f%%, kernel %.1f%%) | %.1f MB RAM (%.1f%% of total)%n",
                app.totalCpuPercent(), app.totalCpuUserPercent(), app.totalCpuKernelPercent(),
                app.totalRssKb() / 1024.0, app.ramPercent());
        System.out.println("Risk Score   : " + app.riskAssessment().score() + "/100 (" + app.riskAssessment().severity() + ")");
        for (String reason : app.riskAssessment().reasons()) {
            System.out.println("               " + reason);
        }
        System.out.println("Stop Policy  : " + stop.decision() + " — " + stop.reason());
        System.out.println("Uninstall    : " + uninstall.status()
                + (uninstall.blockers().isEmpty() ? "" : " (" + uninstall.blockers().size() + " blocker/warning(s); run --uninstall=" + packageName + ")"));

        System.out.println("\nProcesses (" + app.processes().size() + "):");
        for (ProcessEntry p : app.processes()) {
            System.out.printf("  PID %-6d %-6.1f%% CPU  %-7.1f MB  %s%s%n",
                    p.pid(), p.cpuPercent(), p.rssKb() / 1024.0, p.processName(),
                    p.basePackage().equals(app.id()) ? "" : "  [traced via service]");
        }

        System.out.println("\nActive Services (" + app.activeServices().size() + "):");
        for (ActiveServiceInfo s : app.activeServices()) {
            System.out.printf("  [u%d %s] %s (host PID %d: %s)%n",
                    s.userId(), s.isForeground() ? "FG" : "BG", s.component(), s.hostPid(),
                    s.hostProcessName() != null ? s.hostProcessName() : "not running");
        }

        System.out.println("\nScheduled Jobs (" + app.scheduledJobs().size() + ", active: " + app.activeJobCount() + "):");
        int shown = 0;
        for (ScheduledJobInfo j : app.scheduledJobs()) {
            if (shown++ >= 15) {
                System.out.println("  ... (" + (app.scheduledJobs().size() - 15) + " more)");
                break;
            }
            System.out.printf("  [%s] #%s %s%n",
                    j.isActive() ? "ACTIVE" : "IDLE", j.jobId(), j.component());
        }

        System.out.println("\nWakeLocks (" + app.wakeLocks().size() + "):");
        for (WakeLockInfo wl : app.wakeLocks()) {
            System.out.printf("  [%s] '%s' (uid=%d pid=%d)%n", wl.type(), wl.tag(), wl.uid(), wl.pid());
        }

        AlarmStats alarms = app.alarmStats();
        System.out.println("\nAlarm Activity: " + (alarms == null
                ? "none recorded"
                : alarms.wakeupCount() + " wakeups / " + alarms.totalAlarms() + " total / " + alarms.pendingAlarms() + " pending"));
    }

    private static void handleStop(TaskSnapshot snapshot, String packageName, boolean confirm) throws Exception {
        AppTaskSummary app = TaskAggregator.findByPackage(snapshot, packageName).orElse(null);
        SafeStopPolicy.StopCheck check = SafeStopPolicy.evaluate(app);
        System.out.println("Stop Check for " + packageName + ": " + check.decision());
        System.out.println("Reason: " + check.reason());

        if (!check.canExecute()) {
            System.out.println("ABORTED: Server-side policy refuses to stop this package.");
            System.exit(2);
        }
        if (!confirm) {
            System.out.println("DRY RUN: Re-run with --confirm to execute `adb shell am force-stop " + packageName + "`.");
            return;
        }
        runAdb("shell", "am", "force-stop", packageName);
        System.out.println("STOPPED: Executed force-stop on " + packageName + ".");
    }

    private static String runAdbBestEffort(String... command) {
        try {
            return runAdb(command);
        } catch (Exception ignored) {
            return "";
        }
    }

    private static String runAdb(String... command) throws IOException, InterruptedException {
        String[] full = new String[command.length + 1];
        full[0] = "adb";
        System.arraycopy(command, 0, full, 1, command.length);
        Process p = new ProcessBuilder(full).redirectErrorStream(false).start();
        String stdout = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        String stderr = new String(p.getErrorStream().readAllBytes(), StandardCharsets.UTF_8);
        int exit = p.waitFor();
        if (exit != 0) {
            throw new IllegalStateException("adb failed (" + exit + "): " + stderr);
        }
        return stdout;
    }

    private static String formatSet(Set<String> items) {
        return items.isEmpty() ? "none" : String.join(", ", items);
    }

    private static double kbToGb(long kb) {
        return kb / (1024.0 * 1024.0);
    }

    private static String truncate(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }
}
