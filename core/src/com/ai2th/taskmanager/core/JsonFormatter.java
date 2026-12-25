package com.ai2th.taskmanager.core;

import com.ai2th.taskmanager.core.TaskModels.AppTaskSummary;
import com.ai2th.taskmanager.core.TaskModels.DeviceSecurityPosture;
import com.ai2th.taskmanager.core.TaskModels.MemorySummary;
import com.ai2th.taskmanager.core.TaskModels.RiskFlag;
import com.ai2th.taskmanager.core.TaskModels.TaskSnapshot;

import java.util.List;

/**
 * Zero-dependency RFC 8259 JSON serializer for TaskSnapshot so dashboards,
 * automated security audits, and ROM UIs can consume structured output safely.
 */
public final class JsonFormatter {
    private JsonFormatter() {}

    public static String toJson(TaskSnapshot snapshot, int limit) {
        StringBuilder sb = new StringBuilder(4096);
        sb.append("{\n");
        appendField(sb, 1, "loadAverage", snapshot.loadAverage(), true);
        appendField(sb, 1, "cpuWindow", snapshot.windowDescription(), true);

        MemorySummary m = snapshot.memorySummary();
        sb.append("  \"memory\": {\n");
        if (m != null) {
            appendRawField(sb, 2, "totalRamKb", Long.toString(m.totalRamKb()), true);
            appendRawField(sb, 2, "usedRamKb", Long.toString(m.usedRamKb()), true);
            appendRawField(sb, 2, "usedPercent", Double.toString(m.usedPercent()), true);
            appendRawField(sb, 2, "trueFreeRamKb", Long.toString(m.trueFreeRamKb()), true);
            appendRawField(sb, 2, "cachedTotalKb", Long.toString(m.cachedTotalKb()), true);
            appendRawField(sb, 2, "swapUsedKb", Long.toString(m.swapUsedKb()), true);
            appendField(sb, 2, "status", m.status(), false);
        } else {
            appendRawField(sb, 2, "totalRamKb", "0", false);
        }
        sb.append("  },\n");

        DeviceSecurityPosture p = snapshot.securityPosture();
        sb.append("  \"securityPosture\": {\n");
        appendField(sb, 2, "wakefulness", p.wakefulness(), true);
        appendRawField(sb, 2, "accessibilityServiceCount", Integer.toString(p.accessibilityPackages().size()), true);
        appendRawField(sb, 2, "notificationListenerCount", Integer.toString(p.notificationListenerPackages().size()), true);
        appendRawField(sb, 2, "deviceAdminCount", Integer.toString(p.deviceAdminPackages().size()), true);
        appendRawField(sb, 2, "overlayAllowedCount", Integer.toString(p.overlayPackages().size()), true);
        appendRawField(sb, 2, "installUnknownAllowedCount", Integer.toString(p.installUnknownPackages().size()), true);
        appendRawField(sb, 2, "activeWakeLockCount", Integer.toString(p.wakeLocks().size()), false);
        sb.append("  },\n");

        int count = Math.min(limit, snapshot.apps().size());
        sb.append("  \"apps\": [\n");
        for (int i = 0; i < count; i++) {
            AppTaskSummary app = snapshot.apps().get(i);
            sb.append("    {\n");
            appendField(sb, 3, "package", app.displayName(), true);
            appendRawField(sb, 3, "uid", Integer.toString(app.uid()), true);
            appendField(sb, 3, "kind", app.kind().name(), true);
            appendField(sb, 3, "safetyLevel", app.safetyLevel().name(), true);
            appendFieldOrNull(sb, 3, "installer", app.installerPackage(), true);
            appendRawField(sb, 3, "cpuPercent", Double.toString(app.totalCpuPercent()), true);
            appendRawField(sb, 3, "ramKb", Long.toString(app.totalRssKb()), true);
            appendRawField(sb, 3, "ramPercent", Double.toString(app.ramPercent()), true);
            appendRawField(sb, 3, "processCount", Integer.toString(app.processCount()), true);
            appendRawField(sb, 3, "activeServices", Integer.toString(app.activeServices().size()), true);
            appendRawField(sb, 3, "scheduledJobs", Integer.toString(app.scheduledJobs().size()), true);
            appendRawField(sb, 3, "activeJobs", Integer.toString(app.activeJobCount()), true);
            appendRawField(sb, 3, "wakeLocks", Integer.toString(app.wakeLocks().size()), true);
            appendRawField(sb, 3, "installedChildCount", Integer.toString(app.installedChildren().size()), true);
            appendRawField(sb, 3, "installerStillInstalled", Boolean.toString(app.installerStillInstalled()), true);
            appendRawField(sb, 3, "riskScore", Integer.toString(app.riskAssessment().score()), true);
            appendField(sb, 3, "riskSeverity", app.riskAssessment().severity().name(), true);
            appendStringArray(sb, 3, "riskFlags",
                    app.riskFlags().stream().map(RiskFlag::name).sorted().toList(), true);
            appendStringArray(sb, 3, "riskReasons", app.riskAssessment().reasons(), false);
            sb.append("    }").append(i + 1 < count ? "," : "").append("\n");
        }
        sb.append("  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    static String escape(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.toString();
    }

    private static void appendField(StringBuilder sb, int indent, String key, String value, boolean comma) {
        sb.append("  ".repeat(indent)).append('"').append(escape(key)).append("\": \"")
                .append(escape(value)).append('"').append(comma ? "," : "").append('\n');
    }

    private static void appendFieldOrNull(StringBuilder sb, int indent, String key, String value, boolean comma) {
        if (value == null) {
            appendRawField(sb, indent, key, "null", comma);
        } else {
            appendField(sb, indent, key, value, comma);
        }
    }

    private static void appendRawField(StringBuilder sb, int indent, String key, String raw, boolean comma) {
        sb.append("  ".repeat(indent)).append('"').append(escape(key)).append("\": ")
                .append(raw).append(comma ? "," : "").append('\n');
    }

    private static void appendStringArray(StringBuilder sb, int indent, String key, List<String> items, boolean comma) {
        sb.append("  ".repeat(indent)).append('"').append(escape(key)).append("\": [");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append('"').append(escape(items.get(i))).append('"');
        }
        sb.append(']').append(comma ? "," : "").append('\n');
    }
}
