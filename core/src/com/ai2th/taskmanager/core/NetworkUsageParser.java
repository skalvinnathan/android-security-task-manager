package com.ai2th.taskmanager.core;

import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses per-UID network usage (Rx/Tx bytes) from Android diagnostics where
 * exposed (`dumpsys netstats detail` NetworkStatsHistory buckets or legacy
 * `/proc/net/xt_qtaguid/stats`).
 *
 * On Android 12+ where shell `dumpsys netstats detail` may omit per-bucket
 * byte counters, callers receive an empty map rather than fabricated zeros.
 * Inside AOSP's system_server, TaskManagerService queries NetworkStatsManager directly.
 */
public final class NetworkUsageParser {
    // Example header:
    //   ident=[{type=1, ...}] uid=10310 set=DEFAULT tag=0x0
    private static final Pattern IDENT_UID_PATTERN = Pattern.compile("\\buid=(\\d+)\\s+set=([A-Z]+)\\s+tag=0x([0-9a-fA-F]+)");
    // Example bucket:
    //   st=1735000000 rb=123456 rp=120 tb=45678 tp=90 op=0
    private static final Pattern BUCKET_PATTERN = Pattern.compile("\\brb=(\\d+)\\s+rp=\\d+\\s+tb=(\\d+)");

    public record UidNetworkUsage(
            int uid,
            long rxBytes,
            long txBytes,
            long bgRxBytes,
            long bgTxBytes
    ) {
        public long totalBytes() {
            return rxBytes + txBytes;
        }

        public long bgTotalBytes() {
            return bgRxBytes + bgTxBytes;
        }
    }

    private NetworkUsageParser() {}

    public static Map<Integer, UidNetworkUsage> parseNetstatsDetail(String raw) {
        Map<Integer, long[]> totals = new HashMap<>(); // [rx, tx, bgRx, bgTx]
        if (raw == null || raw.isBlank()) {
            return Map.of();
        }
        int currentUid = -1;
        boolean currentBg = false;
        boolean currentTagZero = false;

        for (String line : raw.split("\\r?\\n")) {
            Matcher header = IDENT_UID_PATTERN.matcher(line);
            if (header.find()) {
                currentUid = Integer.parseInt(header.group(1));
                currentBg = "DEFAULT".equals(header.group(2));
                currentTagZero = "0".equals(header.group(3));
                continue;
            }
            if (currentUid < 0 || !currentTagZero) {
                continue;
            }
            Matcher bucket = BUCKET_PATTERN.matcher(line);
            if (bucket.find()) {
                long rb = Long.parseLong(bucket.group(1));
                long tb = Long.parseLong(bucket.group(2));
                long[] acc = totals.computeIfAbsent(currentUid, ignored -> new long[4]);
                acc[0] += rb;
                acc[1] += tb;
                if (currentBg) {
                    acc[2] += rb;
                    acc[3] += tb;
                }
            }
        }

        Map<Integer, UidNetworkUsage> out = new HashMap<>();
        for (Map.Entry<Integer, long[]> e : totals.entrySet()) {
            long[] acc = e.getValue();
            out.put(e.getKey(), new UidNetworkUsage(e.getKey(), acc[0], acc[1], acc[2], acc[3]));
        }
        return out;
    }

    /** Formats bytes into compact human-readable form (B / KB / MB / GB). */
    public static String formatBytes(long bytes) {
        if (bytes < 1024L) return bytes + " B";
        double kb = bytes / 1024.0;
        if (kb < 1024.0) return String.format(java.util.Locale.ROOT, "%.1f KB", kb);
        double mb = kb / 1024.0;
        if (mb < 1024.0) return String.format(java.util.Locale.ROOT, "%.1f MB", mb);
        return String.format(java.util.Locale.ROOT, "%.2f GB", mb / 1024.0);
    }
}
