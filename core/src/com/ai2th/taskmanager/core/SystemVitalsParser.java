package com.ai2th.taskmanager.core;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses Android device vitals & App History (`dumpsys battery`, `df -k /data`,
 * `dumpsys connectivity`, `dumpsys usagestats`) for the Performance & App History tabs.
 */
public final class SystemVitalsParser {
    private static final Pattern LEVEL_PATTERN = Pattern.compile("^\\s*level:\\s*(\\d+)");
    private static final Pattern TEMP_PATTERN = Pattern.compile("^\\s*temperature:\\s*(-?\\d+)");
    private static final Pattern STATUS_PATTERN = Pattern.compile("^\\s*status:\\s*(\\d+)");
    private static final Pattern HEALTH_PATTERN = Pattern.compile("^\\s*health:\\s*(\\d+)");
    private static final Pattern AC_PATTERN = Pattern.compile("^\\s*AC powered:\\s*(true|false)");
    private static final Pattern USB_PATTERN = Pattern.compile("^\\s*USB powered:\\s*(true|false)");
    private static final Pattern WIRELESS_PATTERN = Pattern.compile("^\\s*Wireless powered:\\s*(true|false)");

    private static final Pattern DF_PATTERN = Pattern.compile(
            "^\\S+\\s+(\\d+)\\s+(\\d+)\\s+(\\d+)\\s+(\\d+)%\\s+(/\\S+)"
    );

    private static final Pattern ACTIVE_NET_PATTERN = Pattern.compile("Active default network:\\s*(\\d+)");
    private static final Pattern PRIVATE_DNS_PATTERN = Pattern.compile("PrivateDnsServerName:\\s*([^\\s]+)");

    // Example:
    //   package=com.google.android.youtube totalTimeUsed="3:18:46" lastTimeUsed="2026-12-25 17:37:05" ... totalTimeFS="03:51" ... appLaunchCount=7
    private static final Pattern USAGE_LINE_PATTERN = Pattern.compile(
            "package=([a-zA-Z0-9._]+)\\s+totalTimeUsed=\"([^\"]+)\"\\s+lastTimeUsed=\"([^\"]+)\".*?"
                    + "lastTimeComponentUsed=\"([^\"]+)\"\\s+totalTimeFS=\"([^\"]+)\".*?appLaunchCount=(\\d+)"
    );

    public record BatteryInfo(
            int level,
            double temperatureC,
            String status,
            String health,
            String powerSource
    ) {}

    public record StorageInfo(
            long totalKb,
            long usedKb,
            long freeKb,
            int usedPercent,
            String mountPoint
    ) {}

    public record NetworkInfo(
            String activeNetworkId,
            boolean privateDnsEnabled,
            String privateDnsHost,
            boolean vpnActive
    ) {}

    public record AppUsageRecord(
            String packageName,
            String foregroundTime,
            long foregroundSeconds,
            String foregroundServiceTime,
            long foregroundServiceSeconds,
            int launchCount,
            String lastTimeUsed,
            String lastComponentUsed,
            boolean stealthBackground
    ) {}

    private SystemVitalsParser() {}

    public static BatteryInfo parseBattery(String raw) {
        int level = -1;
        double tempC = 0.0;
        String status = "Unknown";
        String health = "Unknown";
        boolean ac = false, usb = false, wireless = false;
        if (raw != null) {
            for (String line : raw.split("\\r?\\n")) {
                Matcher m;
                if ((m = LEVEL_PATTERN.matcher(line)).find()) level = Integer.parseInt(m.group(1));
                else if ((m = TEMP_PATTERN.matcher(line)).find()) tempC = Integer.parseInt(m.group(1)) / 10.0;
                else if ((m = STATUS_PATTERN.matcher(line)).find()) status = mapBatteryStatus(m.group(1));
                else if ((m = HEALTH_PATTERN.matcher(line)).find()) health = mapBatteryHealth(m.group(1));
                else if ((m = AC_PATTERN.matcher(line)).find()) ac = Boolean.parseBoolean(m.group(1));
                else if ((m = USB_PATTERN.matcher(line)).find()) usb = Boolean.parseBoolean(m.group(1));
                else if ((m = WIRELESS_PATTERN.matcher(line)).find()) wireless = Boolean.parseBoolean(m.group(1));
            }
        }
        String source = ac ? "AC Adapter" : (usb ? "USB" : (wireless ? "Wireless" : "Battery"));
        return new BatteryInfo(level, tempC, status, health, source);
    }

    public static StorageInfo parseStorage(String raw) {
        if (raw != null) {
            for (String line : raw.split("\\r?\\n")) {
                Matcher m = DF_PATTERN.matcher(line.trim());
                if (m.find()) {
                    return new StorageInfo(
                            Long.parseLong(m.group(1)),
                            Long.parseLong(m.group(2)),
                            Long.parseLong(m.group(3)),
                            Integer.parseInt(m.group(4)),
                            m.group(5)
                    );
                }
            }
        }
        return new StorageInfo(0, 0, 0, 0, "/data");
    }

    public static NetworkInfo parseNetwork(String raw) {
        String activeId = "none";
        boolean privateDns = false;
        String dnsHost = "";
        boolean vpn = false;
        if (raw != null) {
            for (String line : raw.split("\\r?\\n")) {
                Matcher a = ACTIVE_NET_PATTERN.matcher(line);
                if (a.find()) activeId = a.group(1);
                if (line.contains("UsePrivateDns: true")) privateDns = true;
                Matcher d = PRIVATE_DNS_PATTERN.matcher(line);
                if (d.find() && !"null".equalsIgnoreCase(d.group(1))) {
                    dnsHost = d.group(1);
                }
                if (line.contains("Transports: VPN")
                        || (line.contains("VPN") && !line.contains("NOT_VPN") && line.contains("CONNECTED"))) {
                    vpn = true;
                }
            }
        }
        return new NetworkInfo(activeId, privateDns, dnsHost, vpn);
    }

    public static int parseCpuCores(String raw) {
        if (raw == null || raw.isBlank()) return 0;
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException ignored) {
            return 0;
        }
    }

    public static List<AppUsageRecord> parseUsageStats(String raw) {
        Map<String, AppUsageRecord> byPkg = new LinkedHashMap<>();
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        // Only scan the first window (in-memory/daily) to avoid duplicating yearly entries.
        for (String line : raw.split("\\r?\\n")) {
            Matcher m = USAGE_LINE_PATTERN.matcher(line);
            if (!m.find()) {
                continue;
            }
            String pkg = m.group(1);
            String fgStr = m.group(2);
            String lastUsed = m.group(3);
            String lastComp = m.group(4);
            String fsStr = m.group(5);
            int launches = Integer.parseInt(m.group(6));

            long fgSec = parseDurationSeconds(fgStr);
            long fsSec = parseDurationSeconds(fsStr);
            if (fgSec == 0 && fsSec == 0 && launches == 0 && lastComp.startsWith("1970-")) {
                continue;
            }
            boolean stealth = launches == 0 && fsSec > 0;
            AppUsageRecord candidate = new AppUsageRecord(
                    pkg, fgStr, fgSec, fsStr, fsSec, launches, lastUsed, lastComp, stealth);

            AppUsageRecord existing = byPkg.get(pkg);
            if (existing == null
                    || (candidate.foregroundSeconds() + candidate.foregroundServiceSeconds())
                    > (existing.foregroundSeconds() + existing.foregroundServiceSeconds())) {
                byPkg.put(pkg, candidate);
            }
        }
        List<AppUsageRecord> list = new ArrayList<>(byPkg.values());
        list.sort(Comparator.comparingLong((AppUsageRecord r) -> r.foregroundSeconds() + r.foregroundServiceSeconds())
                .reversed()
                .thenComparing(AppUsageRecord::launchCount, Comparator.reverseOrder())
                .thenComparing(AppUsageRecord::packageName));
        return list;
    }

    static long parseDurationSeconds(String raw) {
        if (raw == null || raw.isBlank()) return 0L;
        String[] parts = raw.trim().split(":");
        try {
            if (parts.length == 2) {
                return Long.parseLong(parts[0]) * 60L + Long.parseLong(parts[1]);
            }
            if (parts.length == 3) {
                return Long.parseLong(parts[0]) * 3600L + Long.parseLong(parts[1]) * 60L + Long.parseLong(parts[2]);
            }
        } catch (NumberFormatException ignored) {
            return 0L;
        }
        return 0L;
    }

    private static String mapBatteryStatus(String code) {
        return switch (code) {
            case "2" -> "Charging";
            case "3" -> "Discharging";
            case "4" -> "Not charging";
            case "5" -> "Full";
            default -> "Unknown";
        };
    }

    private static String mapBatteryHealth(String code) {
        return switch (code) {
            case "2" -> "Good";
            case "3" -> "Overheat";
            case "4" -> "Dead";
            case "5" -> "Over voltage";
            case "7" -> "Cold";
            default -> "Unknown";
        };
    }
}
