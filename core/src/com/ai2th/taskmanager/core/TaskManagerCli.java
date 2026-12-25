package com.ai2th.taskmanager.core;

import com.ai2th.taskmanager.core.TaskModels.ActiveServiceInfo;
import com.ai2th.taskmanager.core.TaskModels.AppTaskSummary;
import com.ai2th.taskmanager.core.TaskModels.MemorySummary;
import com.ai2th.taskmanager.core.TaskModels.PackageMetadata;
import com.ai2th.taskmanager.core.TaskModels.ProcessEntry;
import com.ai2th.taskmanager.core.TaskModels.ScheduledJobInfo;
import com.ai2th.taskmanager.core.TaskModels.SortMode;
import com.ai2th.taskmanager.core.TaskModels.TaskSnapshot;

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
 * Windows/Mac-style read-only CLI Task Manager preview over adb, with full
 * app/process/service/job tracing and dry-run safe stop.
 *
 * Usage:
 *   --sort=cpu|ram|jobs|risk   Sort table (default: cpu)
 *   --limit=N                  Rows to display (default: 20, must be >= 1)
 *   --all                      Include kernel threads & native daemons
 *   --trace=<package>          Trace every process, service, and job back to <package>
 *   --stop=<package>           Dry-run safe stop check (add --confirm to actually stop)
 *   --help                     Show usage without invoking adb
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
        int limit = 20;
        SortMode sortMode = SortMode.CPU;
        String tracePkg = null;
        String stopPkg = null;

        for (String arg : args) {
            if ("--help".equals(arg) || "-h".equals(arg)) {
                printUsage();
                return;
            } else if ("--all".equals(arg)) {
                includeInternals = true;
            } else if ("--confirm".equals(arg)) {
                confirmStop = true;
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
                    System.err.println("ERROR: Unknown --sort mode '" + rawSort + "'. Use cpu, ram, jobs, or risk.");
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
            } else {
                System.err.println("ERROR: Unknown argument: " + arg);
                printUsage();
                System.exit(1);
            }
        }

        String cpuRaw = runAdb("shell", "dumpsys", "cpuinfo");
        String memRaw = runAdb("shell", "dumpsys", "meminfo");
        String svcRaw = runAdb("shell", "dumpsys", "activity", "services");
        String jobRaw = runAdb("shell", "dumpsys", "jobscheduler");
        String pmSysRaw = runAdb("shell", "pm", "list", "packages", "-s");
        String pmMetaRaw = runAdb("shell", "pm", "list", "packages", "-i", "-U");

        TelemetryParser.ParsedCpuInfo cpuInfo = TelemetryParser.parseCpuInfo(cpuRaw);
        MemorySummary memSummary = TelemetryParser.parseMemorySummary(memRaw);
        List<TaskModels.RawMemSample> memSamples = TelemetryParser.parseMemInfo(memRaw);
        List<ActiveServiceInfo> activeServices = TelemetryParser.parseActiveServices(svcRaw);
        List<ScheduledJobInfo> scheduledJobs = TelemetryParser.parseScheduledJobs(jobRaw);
        Set<String> systemPackages = TelemetryParser.parseSystemPackageNames(pmSysRaw);
        Map<String, PackageMetadata> packages = TelemetryParser.parsePackages(pmMetaRaw, systemPackages);

        TaskSnapshot snapshot = TaskAggregator.aggregate(
                cpuInfo.windowDescription(),
                cpuInfo.loadAverage(),
                memSummary,
                cpuInfo.samples(),
                memSamples,
                activeServices,
                scheduledJobs,
                packages,
                includeInternals,
                sortMode
        );

        if (tracePkg != null) {
            printTrace(snapshot, tracePkg);
            return;
        }
        if (stopPkg != null) {
            handleStop(snapshot, stopPkg, confirmStop);
            return;
        }

        printOverview(snapshot, sortMode, limit, includeInternals);
    }

    static boolean isValidPackageName(String pkg) {
        return pkg != null && LEGAL_PACKAGE_PATTERN.matcher(pkg).matches();
    }

    private static void printUsage() {
        System.out.println("""
                Usage: java -cp out com.ai2th.taskmanager.core.TaskManagerCli [options]
                  --sort=cpu|ram|jobs|risk   Sort table (default: cpu)
                  --limit=N                  Rows to display (default: 20)
                  --all                      Include kernel threads & native daemons
                  --trace=<package>          Trace every process, service, and job back to <package>
                  --stop=<package>           Dry-run safe stop check (add --confirm to execute)
                  --help                     Show this help message
                """);
    }

    private static void printOverview(TaskSnapshot snapshot, SortMode sortMode, int limit, boolean includeInternals) {
        MemorySummary m = snapshot.memorySummary();
        System.out.println("=== Android Native Task Manager (Core Preview) ===");
        System.out.println("Load Average : " + snapshot.loadAverage());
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
        System.out.printf("%-6s %-8s %-6s %-8s %-12s %-16s %-34s %-20s %s%n",
                "CPU%", "RAM(MB)", "RAM%", "SVC/JOB", "KIND", "SAFETY", "PACKAGE", "INSTALLER", "RISKS");
        System.out.println("-".repeat(142));

        int count = 0;
        for (AppTaskSummary app : snapshot.apps()) {
            if (count++ >= limit) {
                break;
            }
            String installer = app.installerPackage() == null
                    ? (app.isSystemApp() ? "(preinstalled)" : "(none/unknown)")
                    : app.installerPackage();
            String risks = app.riskFlags().isEmpty()
                    ? "-"
                    : app.riskFlags().stream().map(Enum::name).sorted().collect(Collectors.joining(","));
            String pkgLabel = app.processCount() > 1
                    ? app.displayName() + " (x" + app.processCount() + ")"
                    : app.displayName();
            String svcJob = app.activeServices().size() + "/" + app.scheduledJobs().size();

            System.out.printf("%-6.1f %-8.1f %-6.1f %-8s %-12s %-16s %-34s %-20s %s%n",
                    app.totalCpuPercent(),
                    app.totalRssKb() / 1024.0,
                    app.ramPercent(),
                    svcJob,
                    app.kind(),
                    app.safetyLevel(),
                    truncate(pkgLabel, 34),
                    truncate(installer, 20),
                    risks);
        }
    }

    private static void printTrace(TaskSnapshot snapshot, String packageName) {
        Optional<AppTaskSummary> opt = TaskAggregator.findByPackage(snapshot, packageName);
        if (opt.isEmpty()) {
            System.out.println("Not currently running (or hidden internal): " + packageName);
            return;
        }
        AppTaskSummary app = opt.get();
        SafeStopPolicy.StopCheck stop = SafeStopPolicy.evaluate(app);
        System.out.println("=== Application Trace: " + app.displayName() + " ===");
        System.out.println("UID / Kind   : " + app.uid() + " / " + app.kind() + (app.isSystemApp() ? " (system)" : " (user)"));
        System.out.println("Installer    : " + (app.installerPackage() != null ? app.installerPackage() : "(none/unknown)"));
        System.out.printf("Totals       : %.1f%% CPU (user %.1f%%, kernel %.1f%%) | %.1f MB RAM (%.1f%% of total)%n",
                app.totalCpuPercent(), app.totalCpuUserPercent(), app.totalCpuKernelPercent(),
                app.totalRssKb() / 1024.0, app.ramPercent());
        System.out.println("Stop Policy  : " + stop.decision() + " — " + stop.reason());
        System.out.println("Risk Flags   : " + (app.riskFlags().isEmpty() ? "none" : app.riskFlags()));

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

    private static double kbToGb(long kb) {
        return kb / (1024.0 * 1024.0);
    }

    private static String truncate(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }
}
