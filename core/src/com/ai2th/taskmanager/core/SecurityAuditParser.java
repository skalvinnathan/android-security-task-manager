package com.ai2th.taskmanager.core;

import com.ai2th.taskmanager.core.TaskModels.AlarmStats;
import com.ai2th.taskmanager.core.TaskModels.WakeLockInfo;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses Android security & persistence surfaces:
 *   - Accessibility services (top banking trojan / stalkerware vector)
 *   - Notification listeners (2FA OTP & private message interception)
 *   - Device admins (uninstall blocking / persistence)
 *   - Overlay / Camera / Microphone / SMS AppOps grants
 *   - Active CPU WakeLocks (`dumpsys power`)
 *   - Alarm wake-up abuse & pending alarms per UID (`dumpsys alarm`)
 */
public final class SecurityAuditParser {
    private static final Pattern WAKEFULNESS_PATTERN = Pattern.compile("^\\s*mWakefulness=([^\\s]+)");
    // Example:
    //   PARTIAL_WAKE_LOCK '*sync*/foo' ACQ=-1m2s3ms (uid=10160 pid=21834 pkg=com.google.android.gms)
    //   PARTIAL_WAKE_LOCK 'AudioMix' ACQ=-5s (uid=1041 pid=0)
    private static final Pattern WAKELOCK_PATTERN = Pattern.compile(
            "^\\s*([A-Z_]+_WAKE_LOCK)\\s+'([^']*)'\\s+.*\\(uid=(\\d+)\\s+pid=(\\d+)(?:\\s+pkg=([^\\s)]+))?"
    );

    // Example:
    //   Active admin ComponentInfo{com.example.mdm/com.example.mdm.AdminReceiver}:
    //   AdminInfo{com.example.mdm/com.example.mdm.AdminReceiver}
    private static final Pattern DEVICE_ADMIN_PATTERN = Pattern.compile(
            "(?:ComponentInfo|AdminInfo)\\{([^/\\s}]+)/[^}]+\\}"
    );

    // Example:
    //   Pending alarms per uid: [1000:4, u0a160:15, u0a436:12]
    private static final Pattern PENDING_ALARMS_LINE_PATTERN = Pattern.compile(
            "^\\s*Pending alarms per uid:\\s*\\[([^]]*)\\]"
    );
    private static final Pattern UID_COUNT_PATTERN = Pattern.compile(
            "([u0-9a]+):(\\d+)"
    );
    // Example:
    //   +1m1s946ms running, 809 wakeups, 809 alarms: u0a188:com.xiaomi.xmsf
    private static final Pattern TOP_ALARM_PATTERN = Pattern.compile(
            "^\\s*\\+[^,]+,\\s*(\\d+)\\s+wakeups,\\s*(\\d+)\\s+alarms:\\s*([u0-9a]+):([^\\s]+)"
    );

    private static final Pattern PACKAGE_TOKEN_PATTERN = Pattern.compile(
            "^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+)+$"
    );

    private SecurityAuditParser() {}

    /**
     * Parses colon-separated component lists from `settings get secure
     * enabled_accessibility_services` or `enabled_notification_listeners`.
     */
    public static Set<String> parseComponentPackages(String raw) {
        Set<String> pkgs = new LinkedHashSet<>();
        if (raw == null || raw.isBlank() || "null".equalsIgnoreCase(raw.trim())) {
            return pkgs;
        }
        for (String entry : raw.trim().split(":")) {
            String trimmed = entry.trim();
            int slash = trimmed.indexOf('/');
            String pkg = slash > 0 ? trimmed.substring(0, slash) : trimmed;
            if (PACKAGE_TOKEN_PATTERN.matcher(pkg).matches()) {
                pkgs.add(pkg);
            }
        }
        return pkgs;
    }

    /** Parses line-separated package lists from `cmd appops query-op <OP> allow`. */
    public static Set<String> parsePackageLines(String raw) {
        Set<String> pkgs = new LinkedHashSet<>();
        if (raw == null || raw.isBlank()) {
            return pkgs;
        }
        for (String line : raw.split("\\r?\\n")) {
            String trimmed = line.trim();
            if (PACKAGE_TOKEN_PATTERN.matcher(trimmed).matches()) {
                pkgs.add(trimmed);
            }
        }
        return pkgs;
    }

    /** Parses active device admin package names from `dumpsys device_policy`. */
    public static Set<String> parseDeviceAdminPackages(String raw) {
        Set<String> pkgs = new LinkedHashSet<>();
        if (raw == null || raw.isBlank()) {
            return pkgs;
        }
        boolean inAdminBlock = false;
        for (String line : raw.split("\\r?\\n")) {
            String trimmed = line.trim();
            if (trimmed.contains("Enabled Device Admins") || trimmed.startsWith("Active admin")) {
                inAdminBlock = true;
            }
            if (inAdminBlock || trimmed.startsWith("AdminInfo{")) {
                Matcher m = DEVICE_ADMIN_PATTERN.matcher(trimmed);
                while (m.find()) {
                    String pkg = m.group(1).trim();
                    if (PACKAGE_TOKEN_PATTERN.matcher(pkg).matches()) {
                        pkgs.add(pkg);
                    }
                }
            }
        }
        return pkgs;
    }

    public record ParsedPowerInfo(String wakefulness, List<WakeLockInfo> wakeLocks) {}

    /** Parses wakefulness and held WakeLocks from `dumpsys power`. */
    public static ParsedPowerInfo parsePowerInfo(String raw) {
        String wakefulness = "unknown";
        List<WakeLockInfo> wakeLocks = new ArrayList<>();
        if (raw == null || raw.isBlank()) {
            return new ParsedPowerInfo(wakefulness, wakeLocks);
        }
        for (String line : raw.split("\\r?\\n")) {
            Matcher wf = WAKEFULNESS_PATTERN.matcher(line);
            if (wf.find()) {
                wakefulness = wf.group(1).trim();
                continue;
            }
            Matcher wl = WAKELOCK_PATTERN.matcher(line);
            if (wl.find()) {
                String type = wl.group(1);
                String tag = TelemetryParser.redactEmails(wl.group(2));
                int uid = Integer.parseInt(wl.group(3));
                int pid = Integer.parseInt(wl.group(4));
                String pkg = wl.group(5);
                wakeLocks.add(new WakeLockInfo(type, tag, uid, pid, pkg));
            }
        }
        return new ParsedPowerInfo(wakefulness, wakeLocks);
    }

    public record ParsedAlarmInfo(
            Map<Integer, Integer> pendingAlarmsByUid,
            Map<String, AlarmStats> alarmStatsByPackage
    ) {}

    /** Parses `dumpsys alarm` for pending alarms per UID and top wakeup offenders. */
    public static ParsedAlarmInfo parseAlarmInfo(String raw) {
        Map<Integer, Integer> pendingByUid = new HashMap<>();
        Map<String, AlarmStats> statsByPkg = new HashMap<>();
        if (raw == null || raw.isBlank()) {
            return new ParsedAlarmInfo(pendingByUid, statsByPkg);
        }
        boolean inTopAlarms = false;
        for (String line : raw.split("\\r?\\n")) {
            String trimmed = line.trim();
            Matcher pending = PENDING_ALARMS_LINE_PATTERN.matcher(line);
            if (pending.find()) {
                Matcher pair = UID_COUNT_PATTERN.matcher(pending.group(1));
                while (pair.find()) {
                    int uid = parseAndroidUid(pair.group(1));
                    int count = Integer.parseInt(pair.group(2));
                    if (uid >= 0) {
                        pendingByUid.merge(uid, count, Integer::sum);
                    }
                }
                continue;
            }
            if (trimmed.equals("Top Alarms:")) {
                inTopAlarms = true;
                continue;
            }
            if (inTopAlarms) {
                if (trimmed.isEmpty() || (trimmed.endsWith(":") && !trimmed.startsWith("*"))) {
                    inTopAlarms = false;
                    continue;
                }
                Matcher top = TOP_ALARM_PATTERN.matcher(line);
                if (top.find()) {
                    int wakeups = Integer.parseInt(top.group(1));
                    int total = Integer.parseInt(top.group(2));
                    int uid = parseAndroidUid(top.group(3));
                    String pkg = top.group(4).trim();
                    int pendingCount = pendingByUid.getOrDefault(uid, 0);
                    statsByPkg.merge(pkg,
                            new AlarmStats(pkg, uid, wakeups, total, pendingCount),
                            (a, b) -> new AlarmStats(
                                    pkg,
                                    a.uid() >= 0 ? a.uid() : b.uid(),
                                    a.wakeupCount() + b.wakeupCount(),
                                    a.totalAlarms() + b.totalAlarms(),
                                    Math.max(a.pendingAlarms(), b.pendingAlarms())
                            ));
                }
            }
        }
        return new ParsedAlarmInfo(pendingByUid, statsByPkg);
    }

    /**
     * Converts Android shorthand UIDs (e.g., `1000`, `u0a160`, `u10a160`) to numeric Linux UIDs.
     */
    public static int parseAndroidUid(String rawUid) {
        if (rawUid == null || rawUid.isBlank()) {
            return -1;
        }
        String s = rawUid.trim();
        try {
            if (s.chars().allMatch(Character::isDigit)) {
                return Integer.parseInt(s);
            }
            Matcher m = Pattern.compile("^u(\\d+)a(\\d+)$").matcher(s);
            if (m.matches()) {
                int userId = Integer.parseInt(m.group(1));
                int appId = Integer.parseInt(m.group(2));
                return userId * 100_000 + 10_000 + appId;
            }
        } catch (NumberFormatException ignored) {
            return -1;
        }
        return -1;
    }
}
