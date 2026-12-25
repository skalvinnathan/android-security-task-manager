package com.ai2th.taskmanager.core;

import com.ai2th.taskmanager.core.TaskModels.ActiveServiceInfo;
import com.ai2th.taskmanager.core.TaskModels.MemorySummary;
import com.ai2th.taskmanager.core.TaskModels.PackageMetadata;
import com.ai2th.taskmanager.core.TaskModels.RawCpuSample;
import com.ai2th.taskmanager.core.TaskModels.RawMemSample;
import com.ai2th.taskmanager.core.TaskModels.ScheduledJobInfo;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses Android diagnostic outputs (`dumpsys cpuinfo`, `dumpsys meminfo`,
 * `dumpsys activity services`, `dumpsys jobscheduler`, `pm list packages`).
 *
 * Used by the local CLI harness to validate core logic against real device
 * snapshots. In AOSP itself, TaskManagerService queries ProcessCpuTracker,
 * ActivityManagerInternal, JobSchedulerInternal, and PackageManagerInternal directly.
 */
public final class TelemetryParser {
    private static final Pattern LOAD_PATTERN = Pattern.compile("^Load:\\s*(.+)$");
    private static final Pattern WINDOW_PATTERN = Pattern.compile("^CPU usage from\\s+(.+):$");

    // Uses reluctant `.+?` before `: ` so multi-colon Chromium/WebView process names
    // (and rare kernel names with spaces) parse reliably.
    private static final Pattern CPU_LINE_PATTERN = Pattern.compile(
            "^\\s{2}([0-9.]+)%\\s+(\\d+)/(.+?):\\s*([0-9.]+)%\\s+user\\s+\\+\\s*([0-9.]+)%\\s+kernel"
                    + "(?:\\s*/\\s*faults:(?:\\s*(\\d+)\\s+minor)?(?:\\s*(\\d+)\\s+major)?)?"
    );

    // Example:
    //     431,668K: system (pid 1757)
    //     271,012K: com.google.android.dialer (pid 32694 / activities)
    private static final Pattern MEM_LINE_PATTERN = Pattern.compile(
            "^\\s*([0-9,]+)K:\\s+(.+?)\\s+\\(pid\\s+(\\d+)([^)]*)\\)\\s*$"
    );

    private static final Pattern TOTAL_RAM_PATTERN = Pattern.compile(
            "^Total RAM:\\s*([0-9,]+)K(?:\\s*\\(status\\s+([^)]+)\\))?"
    );
    private static final Pattern FREE_RAM_PATTERN = Pattern.compile(
            "^Free RAM:\\s*([0-9,]+)K(?:\\s*\\(\\s*([0-9,]+)K\\s+cached\\s+pss\\s*\\+\\s*([0-9,]+)K\\s+cached\\s+kernel\\s*\\+\\s*([0-9,]+)K\\s+free\\))?"
    );
    private static final Pattern USED_RAM_PATTERN = Pattern.compile("^Used RAM:\\s*([0-9,]+)K");
    private static final Pattern ZRAM_PATTERN = Pattern.compile(
            "^ZRAM:\\s*([0-9,]+)K\\s+physical\\s+used\\s+for\\s+([0-9,]+)K\\s+in\\s+swap\\s*\\(\\s*([0-9,]+)K\\s+total\\s+swap\\)"
    );

    // Example:
    //   * ServiceRecord{d368fcc u0 com.mxtech.videoplayer.ad/org.chromium.content.app.SandboxedProcessService1:877_0}
    //     app=ProcessRecord{304721 4055:com.google.android.webview:sandboxed_process1:...}
    private static final Pattern SERVICE_RECORD_PATTERN = Pattern.compile(
            "^\\s*\\*\\s*ServiceRecord\\{[^\\s]+\\s+u(\\d+)\\s+([^/\\s]+)/([^}\\s]+)\\}\\s*$"
    );
    private static final Pattern PROCESS_RECORD_PATTERN = Pattern.compile(
            "^\\s*app=ProcessRecord\\{[^\\s]+\\s+(\\d+):([^/\\s}]+)(?:/[^}]*)?\\}\\s*$"
    );

    // Example:
    //   JOB #1000/99: 60236bf com.miui.securitycenter/com.miui.antivirus.service.VirusAutoUpdateJobService
    //     Source: uid=1000 user=0 pkg=com.miui.securitycenter
    private static final Pattern JOB_HEADER_PATTERN = Pattern.compile(
            "^\\s*JOB\\s+#([^:]+):\\s+[0-9a-fA-F]+\\s+(.+?)\\s*$"
    );
    private static final Pattern JOB_SOURCE_PATTERN = Pattern.compile(
            "^\\s*Source:.*\\bpkg=([^\\s]+)"
    );
    private static final Pattern ACTIVE_SLOT_PATTERN = Pattern.compile(
            "^\\s*Slot\\s+#\\d+:\\s+[0-9a-fA-F]+\\s+([^\\s]+)"
    );
    private static final Pattern EMAIL_PATTERN = Pattern.compile(
            "[a-zA-Z0-9._%+\\-]+@[a-zA-Z0-9.\\-]+\\.[a-zA-Z]{2,}"
    );

    // Example:
    // package:in.krosbits.musicolet  installer=com.android.vending uid:10304
    private static final Pattern PM_PACKAGE_PATTERN = Pattern.compile(
            "^package:([^\\s]+)\\s+installer=([^\\s]+)\\s+uid:(\\d+)\\s*$"
    );

    private TelemetryParser() {}

    public record ParsedCpuInfo(
            String loadAverage,
            String windowDescription,
            List<RawCpuSample> samples
    ) {}

    public static ParsedCpuInfo parseCpuInfo(String text) {
        String loadAvg = "unknown";
        String window = "unknown";
        List<RawCpuSample> samples = new ArrayList<>();

        for (String line : text.split("\\r?\\n")) {
            Matcher loadMatcher = LOAD_PATTERN.matcher(line);
            if (loadMatcher.matches()) {
                loadAvg = loadMatcher.group(1).trim();
                continue;
            }
            Matcher windowMatcher = WINDOW_PATTERN.matcher(line);
            if (windowMatcher.matches()) {
                window = windowMatcher.group(1).trim();
                continue;
            }
            // Only match top-level process entries (exactly 2 leading spaces).
            Matcher cpuMatcher = CPU_LINE_PATTERN.matcher(line);
            if (cpuMatcher.find()) {
                double total = Double.parseDouble(cpuMatcher.group(1));
                int pid = Integer.parseInt(cpuMatcher.group(2));
                String name = cpuMatcher.group(3).trim();
                double user = Double.parseDouble(cpuMatcher.group(4));
                double kernel = Double.parseDouble(cpuMatcher.group(5));
                long minor = cpuMatcher.group(6) != null ? Long.parseLong(cpuMatcher.group(6)) : 0L;
                long major = cpuMatcher.group(7) != null ? Long.parseLong(cpuMatcher.group(7)) : 0L;
                samples.add(new RawCpuSample(pid, name, total, user, kernel, minor, major));
            }
        }
        return new ParsedCpuInfo(loadAvg, window, samples);
    }

    public static MemorySummary parseMemorySummary(String memInfoText) {
        long totalRam = 0, usedRam = 0, availableRam = 0, trueFreeRam = 0;
        long cachedPss = 0, cachedKernel = 0;
        long zramPhys = 0, swapUsed = 0, swapTotal = 0;
        String status = "unknown";

        for (String line : memInfoText.split("\\r?\\n")) {
            String trimmed = line.trim();
            Matcher m;
            if ((m = TOTAL_RAM_PATTERN.matcher(trimmed)).find()) {
                totalRam = parseKb(m.group(1));
                if (m.group(2) != null) {
                    status = m.group(2).trim();
                }
            } else if ((m = FREE_RAM_PATTERN.matcher(trimmed)).find()) {
                availableRam = parseKb(m.group(1));
                if (m.group(2) != null) {
                    cachedPss = parseKb(m.group(2));
                }
                if (m.group(3) != null) {
                    cachedKernel = parseKb(m.group(3));
                }
                if (m.group(4) != null) {
                    trueFreeRam = parseKb(m.group(4));
                }
            } else if ((m = USED_RAM_PATTERN.matcher(trimmed)).find()) {
                usedRam = parseKb(m.group(1));
            } else if ((m = ZRAM_PATTERN.matcher(trimmed)).find()) {
                zramPhys = parseKb(m.group(1));
                swapUsed = parseKb(m.group(2));
                swapTotal = parseKb(m.group(3));
            }
        }
        return new MemorySummary(totalRam, usedRam, availableRam, trueFreeRam,
                cachedPss, cachedKernel, zramPhys, swapUsed, swapTotal, status);
    }

    public static List<RawMemSample> parseMemInfo(String text) {
        Map<Integer, RawMemSample> byPid = new LinkedHashMap<>();
        boolean inRssSection = false;
        boolean inPssSection = false;

        for (String line : text.split("\\r?\\n")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("Total RSS by process:")) {
                inRssSection = true;
                inPssSection = false;
                continue;
            }
            if (trimmed.startsWith("Total PSS by process:")) {
                if (!byPid.isEmpty()) {
                    break;
                }
                inPssSection = true;
                inRssSection = false;
                continue;
            }
            if ((inRssSection || inPssSection) && (trimmed.isEmpty() || trimmed.endsWith(":"))) {
                if (!byPid.isEmpty()) {
                    break;
                }
                continue;
            }
            if (inRssSection || inPssSection) {
                Matcher m = MEM_LINE_PATTERN.matcher(line);
                if (m.matches()) {
                    long kb = parseKb(m.group(1));
                    String name = m.group(2).trim();
                    int pid = Integer.parseInt(m.group(3));
                    String details = m.group(4) != null ? m.group(4) : "";
                    boolean hasActivities = details.contains("activities");
                    byPid.putIfAbsent(pid, new RawMemSample(pid, name, kb, hasActivities));
                }
            }
        }
        return new ArrayList<>(byPid.values());
    }

    /**
     * Parses `dumpsys activity services`, preserving userId and host PID/process so
     * sandboxed helper processes (e.g., WebView) can be traced back to the owning app.
     */
    public static List<ActiveServiceInfo> parseActiveServices(String text) {
        List<ActiveServiceInfo> services = new ArrayList<>();
        int userId = 0;
        String ownerPkg = null;
        String component = null;
        String hostProc = null;
        int hostPid = -1;
        boolean isForeground = false;

        for (String line : text.split("\\r?\\n")) {
            Matcher rec = SERVICE_RECORD_PATTERN.matcher(line);
            if (rec.matches()) {
                if (ownerPkg != null && component != null) {
                    services.add(new ActiveServiceInfo(userId, ownerPkg, component, hostProc, hostPid, isForeground));
                }
                userId = Integer.parseInt(rec.group(1));
                ownerPkg = rec.group(2).trim();
                component = rec.group(3).trim();
                hostProc = null;
                hostPid = -1;
                isForeground = false;
                continue;
            }
            if (ownerPkg == null) {
                continue;
            }
            Matcher proc = PROCESS_RECORD_PATTERN.matcher(line);
            if (proc.matches()) {
                hostPid = Integer.parseInt(proc.group(1));
                hostProc = proc.group(2).trim();
            } else if (line.trim().startsWith("isForeground=true")) {
                isForeground = true;
            }
        }
        if (ownerPkg != null && component != null) {
            services.add(new ActiveServiceInfo(userId, ownerPkg, component, hostProc, hostPid, isForeground));
        }
        return services;
    }

    /**
     * Parses `dumpsys jobscheduler`, separating actively executing slots from
     * registered background jobs using exact redacted-component matching.
     */
    public static List<ScheduledJobInfo> parseScheduledJobs(String text) {
        List<ScheduledJobInfo> jobs = new ArrayList<>();
        Set<String> activeComponents = new HashSet<>();
        boolean inActiveSection = false;

        String currentJobId = null;
        String currentComponent = null;
        String currentSourcePkg = null;

        for (String line : text.split("\\r?\\n")) {
            String trimmed = line.trim();
            if (trimmed.equals("Active jobs:")) {
                inActiveSection = true;
                continue;
            }
            Matcher header = JOB_HEADER_PATTERN.matcher(line);
            if (header.matches()) {
                inActiveSection = false;
                flushJob(jobs, currentJobId, currentSourcePkg, currentComponent, activeComponents);
                currentJobId = header.group(1).trim();
                currentComponent = redactEmails(header.group(2).trim());
                currentSourcePkg = extractPackageFallback(currentComponent);
                continue;
            }
            if (inActiveSection) {
                if (trimmed.isEmpty() || trimmed.equals("N/A")) {
                    inActiveSection = false;
                    continue;
                }
                Matcher slot = ACTIVE_SLOT_PATTERN.matcher(line);
                if (slot.find()) {
                    activeComponents.add(redactEmails(slot.group(1).trim()));
                }
                continue;
            }
            if (currentJobId != null) {
                Matcher src = JOB_SOURCE_PATTERN.matcher(line);
                if (src.find()) {
                    currentSourcePkg = src.group(1).trim();
                }
            }
        }
        flushJob(jobs, currentJobId, currentSourcePkg, currentComponent, activeComponents);
        return jobs;
    }

    public static Set<String> parseSystemPackageNames(String pmSystemOutput) {
        Set<String> systemPackages = new HashSet<>();
        for (String line : pmSystemOutput.split("\\r?\\n")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("package:")) {
                systemPackages.add(trimmed.substring("package:".length()).trim());
            }
        }
        return systemPackages;
    }

    public static Map<String, PackageMetadata> parsePackages(String pmInstallerUidOutput, Set<String> systemPackages) {
        Map<String, PackageMetadata> result = new HashMap<>();
        for (String line : pmInstallerUidOutput.split("\\r?\\n")) {
            Matcher m = PM_PACKAGE_PATTERN.matcher(line.trim());
            if (m.matches()) {
                String pkg = m.group(1);
                String installer = m.group(2);
                int uid = Integer.parseInt(m.group(3));
                boolean isSystem = systemPackages.contains(pkg);
                String normalizedInstaller = "null".equalsIgnoreCase(installer) ? null : installer;
                result.put(pkg, new PackageMetadata(pkg, uid, normalizedInstaller, isSystem));
            }
        }
        return result;
    }

    static String redactEmails(String value) {
        return EMAIL_PATTERN.matcher(value).replaceAll("<account>");
    }

    private static void flushJob(
            List<ScheduledJobInfo> jobs,
            String jobId,
            String sourcePkg,
            String component,
            Set<String> activeComponents
    ) {
        if (jobId != null && sourcePkg != null && !sourcePkg.isBlank()) {
            boolean isActive = component != null && activeComponents.contains(component);
            jobs.add(new ScheduledJobInfo(jobId, sourcePkg, component != null ? component : "", isActive));
        }
    }

    private static String extractPackageFallback(String component) {
        int slash = component.indexOf('/');
        return slash > 0 ? component.substring(0, slash) : null;
    }

    private static long parseKb(String numeric) {
        return Long.parseLong(numeric.replace(",", ""));
    }
}
