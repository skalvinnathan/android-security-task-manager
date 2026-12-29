package com.ai2th.taskmanager.core;

import com.ai2th.taskmanager.core.InstallerLineage.LineageReport;
import com.ai2th.taskmanager.core.InstallerLineage.UninstallPlan;
import com.ai2th.taskmanager.core.NetworkUsageParser.UidNetworkUsage;
import com.ai2th.taskmanager.core.StartupReceiverParser.AndroidUserInfo;
import com.ai2th.taskmanager.core.StartupReceiverParser.StartupReceiverInfo;
import com.ai2th.taskmanager.core.SystemVitalsParser.AppUsageRecord;
import com.ai2th.taskmanager.core.SystemVitalsParser.BatteryInfo;
import com.ai2th.taskmanager.core.SystemVitalsParser.NetworkInfo;
import com.ai2th.taskmanager.core.SystemVitalsParser.StorageInfo;
import com.ai2th.taskmanager.core.TaskModels.ActiveServiceInfo;
import com.ai2th.taskmanager.core.TaskModels.AppTaskSummary;
import com.ai2th.taskmanager.core.TaskModels.DeviceSecurityPosture;
import com.ai2th.taskmanager.core.TaskModels.MemorySummary;
import com.ai2th.taskmanager.core.TaskModels.PackageMetadata;
import com.ai2th.taskmanager.core.TaskModels.ProcessEntry;
import com.ai2th.taskmanager.core.TaskModels.RiskFlag;
import com.ai2th.taskmanager.core.TaskModels.ScheduledJobInfo;
import com.ai2th.taskmanager.core.TaskModels.SortMode;
import com.ai2th.taskmanager.core.TaskModels.TaskSnapshot;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Loopback-only (127.0.0.1) HTTP server powering the modern Windows-11-style
 * Android Security Task Manager dashboard with live adb telemetry.
 */
public final class DashboardServer {
    private static final Set<String> REVOKABLE_OPS = Set.of(
            "REQUEST_INSTALL_PACKAGES",
            "SYSTEM_ALERT_WINDOW"
    );

    private DashboardServer() {}

    @FunctionalInterface
    public interface StateProvider {
        DashboardData fetch() throws IOException, InterruptedException;
    }

    @FunctionalInterface
    public interface StopExecutor {
        void forceStop(String packageName) throws IOException, InterruptedException;
    }

    @FunctionalInterface
    public interface RevokeOpExecutor {
        void revokeOp(String packageName, String op) throws IOException, InterruptedException;
    }

    @FunctionalInterface
    public interface UninstallExecutor {
        void uninstall(String packageName) throws IOException, InterruptedException;
    }

    public record DashboardData(
            TaskSnapshot snapshot,
            Map<String, PackageMetadata> packages,
            LineageReport lineage,
            List<StartupReceiverInfo> bootReceivers,
            List<AndroidUserInfo> users,
            BatteryInfo battery,
            StorageInfo storage,
            NetworkInfo network,
            Map<Integer, UidNetworkUsage> networkUsageByUid,
            List<AppUsageRecord> appHistory,
            int cpuCores,
            String deviceAbi,
            String androidVersion,
            String deviceModel
    ) {}

    public static void start(
            int port,
            Path dashboardHtml,
            StateProvider provider,
            StopExecutor stopExecutor,
            RevokeOpExecutor revokeExecutor,
            UninstallExecutor uninstallExecutor
    ) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);

        server.createContext("/favicon.ico", ex -> {
            ex.sendResponseHeaders(204, -1);
            ex.close();
        });

        server.createContext("/", ex -> {
            if (!"GET".equals(ex.getRequestMethod())) {
                sendText(ex, 405, "text/plain", "Method Not Allowed");
                return;
            }
            if (!Files.exists(dashboardHtml)) {
                sendText(ex, 404, "text/plain", "dashboard/index.html not found at " + dashboardHtml);
                return;
            }
            byte[] html = Files.readAllBytes(dashboardHtml);
            ex.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            ex.getResponseHeaders().set("Cache-Control", "no-store");
            ex.sendResponseHeaders(200, html.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(html);
            }
        });

        server.createContext("/api/demo", ex -> {
            if (!"GET".equals(ex.getRequestMethod())) {
                sendText(ex, 405, "application/json; charset=utf-8", "{\"error\":\"Method Not Allowed\"}");
                return;
            }
            sendText(ex, 200, "application/json; charset=utf-8", buildDashboardJson(DemoSnapshot.create()));
        });

        server.createContext("/api/snapshot", ex -> {
            try {
                DashboardData data = provider.fetch();
                sendText(ex, 200, "application/json; charset=utf-8", buildDashboardJson(data));
            } catch (Exception e) {
                sendAdbAwareError(ex, e);
            }
        });

        server.createContext("/api/uninstall-plan", ex -> {
            Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
            String pkg = q.get("pkg");
            if (!TaskManagerCli.isValidPackageName(pkg)) {
                sendText(ex, 400, "application/json; charset=utf-8", "{\"error\":\"Invalid package name\"}");
                return;
            }
            try {
                DashboardData data = provider.fetch();
                UninstallPlan plan = InstallerLineage.buildUninstallPlan(
                        pkg, data.packages(), data.lineage(), data.snapshot().securityPosture());
                sendText(ex, 200, "application/json; charset=utf-8", buildUninstallPlanJson(plan));
            } catch (Exception e) {
                sendAdbAwareError(ex, e);
            }
        });

        server.createContext("/api/stop", ex -> {
            if (!"POST".equals(ex.getRequestMethod())) {
                sendText(ex, 405, "application/json; charset=utf-8", "{\"error\":\"Use POST\"}");
                return;
            }
            Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
            String pkg = q.get("pkg");
            boolean confirm = "true".equalsIgnoreCase(q.get("confirm"));
            if (!TaskManagerCli.isValidPackageName(pkg)) {
                sendText(ex, 400, "application/json; charset=utf-8", "{\"error\":\"Invalid package name\"}");
                return;
            }
            try {
                DashboardData data = provider.fetch();
                AppTaskSummary app = TaskAggregator.findByPackage(data.snapshot(), pkg).orElse(null);
                SafeStopPolicy.StopCheck check = SafeStopPolicy.evaluate(app);
                if (!check.canExecute()) {
                    sendText(ex, 403, "application/json; charset=utf-8",
                            "{\"decision\":\"" + check.decision() + "\",\"executed\":false,\"reason\":\""
                                    + JsonFormatter.escape(check.reason()) + "\"}");
                    return;
                }
                if (confirm) {
                    stopExecutor.forceStop(pkg);
                }
                sendText(ex, 200, "application/json; charset=utf-8",
                        "{\"decision\":\"" + check.decision() + "\",\"executed\":" + confirm + ",\"reason\":\""
                                + JsonFormatter.escape(check.reason()) + "\"}");
            } catch (Exception e) {
                sendAdbAwareError(ex, e);
            }
        });

        server.createContext("/api/revoke-op", ex -> {
            if (!"POST".equals(ex.getRequestMethod())) {
                sendText(ex, 405, "application/json; charset=utf-8", "{\"error\":\"Use POST\"}");
                return;
            }
            Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
            String pkg = q.get("pkg");
            String op = q.get("op");
            boolean confirm = "true".equalsIgnoreCase(q.get("confirm"));
            if (!TaskManagerCli.isValidPackageName(pkg) || op == null || !REVOKABLE_OPS.contains(op)) {
                sendText(ex, 400, "application/json; charset=utf-8",
                        "{\"error\":\"Invalid package or non-allowlisted AppOp\"}");
                return;
            }
            try {
                if (confirm) {
                    revokeExecutor.revokeOp(pkg, op);
                }
                sendText(ex, 200, "application/json; charset=utf-8",
                        "{\"executed\":" + confirm + ",\"op\":\"" + JsonFormatter.escape(op) + "\"}");
            } catch (Exception e) {
                sendAdbAwareError(ex, e);
            }
        });

        server.createContext("/api/uninstall", ex -> {
            if (!"POST".equals(ex.getRequestMethod())) {
                sendText(ex, 405, "application/json; charset=utf-8", "{\"error\":\"Use POST\"}");
                return;
            }
            Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());
            String pkg = q.get("pkg");
            boolean confirm = "true".equalsIgnoreCase(q.get("confirm"));
            if (!TaskManagerCli.isValidPackageName(pkg)) {
                sendText(ex, 400, "application/json; charset=utf-8", "{\"error\":\"Invalid package name\"}");
                return;
            }
            try {
                DashboardData data = provider.fetch();
                UninstallPlan plan = InstallerLineage.buildUninstallPlan(
                        pkg, data.packages(), data.lineage(), data.snapshot().securityPosture());
                if (plan.status() == InstallerLineage.UninstallStatus.BLOCKED) {
                    sendText(ex, 403, "application/json; charset=utf-8",
                            "{\"executed\":false,\"status\":\"BLOCKED\",\"reason\":\""
                                    + JsonFormatter.escape(String.join("; ", plan.blockers())) + "\"}");
                    return;
                }
                if (confirm) {
                    stopExecutor.forceStop(pkg);
                    uninstallExecutor.uninstall(pkg);
                }
                sendText(ex, 200, "application/json; charset=utf-8",
                        "{\"executed\":" + confirm + ",\"status\":\"" + plan.status() + "\"}");
            } catch (Exception e) {
                sendAdbAwareError(ex, e);
            }
        });

        server.setExecutor(null);
        server.start();
        System.out.println("Android Security Task Manager UI running at http://127.0.0.1:" + port + "/");
        System.out.println("Bound to loopback (127.0.0.1) only. Press Ctrl+C to stop.");
    }

    public static String buildDashboardJson(DashboardData data) {
        TaskSnapshot snap = data.snapshot();
        MemorySummary m = snap.memorySummary();
        DeviceSecurityPosture p = snap.securityPosture();
        LineageReport lineage = data.lineage();
        BatteryInfo bat = data.battery();
        StorageInfo st = data.storage();
        NetworkInfo net = data.network();

        StringBuilder sb = new StringBuilder(24576);
        sb.append("{\n");
        sb.append("  \"device\": {");
        sb.append("\"model\":\"").append(JsonFormatter.escape(data.deviceModel())).append("\",");
        sb.append("\"androidVersion\":\"").append(JsonFormatter.escape(data.androidVersion())).append("\",");
        sb.append("\"abi\":\"").append(JsonFormatter.escape(data.deviceAbi())).append("\",");
        sb.append("\"cpuCores\":").append(data.cpuCores()).append(",");
        sb.append("\"loadAverage\":\"").append(JsonFormatter.escape(snap.loadAverage())).append("\",");
        sb.append("\"cpuWindow\":\"").append(JsonFormatter.escape(snap.windowDescription())).append("\",");
        sb.append("\"wakefulness\":\"").append(JsonFormatter.escape(p.wakefulness())).append("\"},\n");

        sb.append("  \"battery\": {");
        sb.append("\"level\":").append(bat != null ? bat.level() : -1).append(",");
        sb.append("\"temperatureC\":").append(bat != null ? bat.temperatureC() : 0).append(",");
        sb.append("\"status\":\"").append(JsonFormatter.escape(bat != null ? bat.status() : "Unknown")).append("\",");
        sb.append("\"health\":\"").append(JsonFormatter.escape(bat != null ? bat.health() : "Unknown")).append("\",");
        sb.append("\"powerSource\":\"").append(JsonFormatter.escape(bat != null ? bat.powerSource() : "Unknown")).append("\"},\n");

        sb.append("  \"storage\": {");
        sb.append("\"totalKb\":").append(st != null ? st.totalKb() : 0).append(",");
        sb.append("\"usedKb\":").append(st != null ? st.usedKb() : 0).append(",");
        sb.append("\"freeKb\":").append(st != null ? st.freeKb() : 0).append(",");
        sb.append("\"usedPercent\":").append(st != null ? st.usedPercent() : 0).append("},\n");

        sb.append("  \"network\": {");
        sb.append("\"activeNetworkId\":\"").append(JsonFormatter.escape(net != null ? net.activeNetworkId() : "none")).append("\",");
        sb.append("\"privateDnsEnabled\":").append(net != null && net.privateDnsEnabled()).append(",");
        sb.append("\"privateDnsHost\":\"").append(JsonFormatter.escape(net != null ? net.privateDnsHost() : "")).append("\",");
        sb.append("\"vpnActive\":").append(net != null && net.vpnActive()).append("},\n");

        sb.append("  \"memory\": {");
        sb.append("\"totalRamKb\":").append(m != null ? m.totalRamKb() : 0).append(",");
        sb.append("\"usedRamKb\":").append(m != null ? m.usedRamKb() : 0).append(",");
        sb.append("\"usedPercent\":").append(m != null ? m.usedPercent() : 0).append(",");
        sb.append("\"trueFreeRamKb\":").append(m != null ? m.trueFreeRamKb() : 0).append(",");
        sb.append("\"cachedTotalKb\":").append(m != null ? m.cachedTotalKb() : 0).append(",");
        sb.append("\"swapUsedKb\":").append(m != null ? m.swapUsedKb() : 0).append(",");
        sb.append("\"swapTotalKb\":").append(m != null ? m.swapTotalKb() : 0).append(",");
        sb.append("\"status\":\"").append(JsonFormatter.escape(m != null ? m.status() : "unknown")).append("\"},\n");

        sb.append("  \"security\": {");
        appendJsonStrArray(sb, "accessibility", List.copyOf(p.accessibilityPackages())); sb.append(",");
        appendJsonStrArray(sb, "notificationListeners", List.copyOf(p.notificationListenerPackages())); sb.append(",");
        appendJsonStrArray(sb, "deviceAdmins", List.copyOf(p.deviceAdminPackages())); sb.append(",");
        appendJsonStrArray(sb, "installUnknown", List.copyOf(p.installUnknownPackages())); sb.append(",");
        appendJsonStrArray(sb, "overlayAllowed", List.copyOf(p.overlayPackages())); sb.append(",");
        appendJsonStrArray(sb, "orphanedPayloads", lineage.orphanedPayloads()); sb.append(",");
        sb.append("\"wakeLockCount\":").append(p.wakeLocks().size());
        sb.append("},\n");

        sb.append("  \"installChains\": [");
        for (int i = 0; i < lineage.nonStoreInstallChains().size(); i++) {
            String inst = lineage.nonStoreInstallChains().get(i);
            if (i > 0) sb.append(",");
            sb.append("{\"installer\":\"").append(JsonFormatter.escape(inst)).append("\",");
            sb.append("\"installed\":").append(data.packages().containsKey(inst)).append(",");
            appendJsonStrArray(sb, "children", lineage.childrenOf(inst));
            sb.append("}");
        }
        sb.append("],\n");

        sb.append("  \"apps\": [\n");
        for (int i = 0; i < snap.apps().size(); i++) {
            AppTaskSummary a = snap.apps().get(i);
            if (i > 0) sb.append(",\n");
            sb.append("    {\"package\":\"").append(JsonFormatter.escape(a.displayName())).append("\",");
            sb.append("\"uid\":").append(a.uid()).append(",");
            sb.append("\"kind\":\"").append(a.kind().name()).append("\",");
            sb.append("\"safety\":\"").append(a.safetyLevel().name()).append("\",");
            sb.append("\"isSystem\":").append(a.isSystemApp()).append(",");
            sb.append("\"isForeground\":").append(a.isForeground()).append(",");
            sb.append("\"installer\":").append(a.installerPackage() == null ? "null"
                    : "\"" + JsonFormatter.escape(a.installerPackage()) + "\"").append(",");
            sb.append("\"installerStillInstalled\":").append(a.installerStillInstalled()).append(",");
            sb.append("\"cpu\":").append(a.totalCpuPercent()).append(",");
            sb.append("\"cpuUser\":").append(a.totalCpuUserPercent()).append(",");
            sb.append("\"cpuKernel\":").append(a.totalCpuKernelPercent()).append(",");
            sb.append("\"ramKb\":").append(a.totalRssKb()).append(",");
            sb.append("\"ramPercent\":").append(a.ramPercent()).append(",");
            sb.append("\"processCount\":").append(a.processCount()).append(",");
            sb.append("\"serviceCount\":").append(a.activeServices().size()).append(",");
            sb.append("\"jobCount\":").append(a.scheduledJobs().size()).append(",");
            sb.append("\"activeJobCount\":").append(a.activeJobCount()).append(",");
            sb.append("\"wakeLockCount\":").append(a.wakeLocks().size()).append(",");
            UidNetworkUsage netUse = data.networkUsageByUid() != null ? data.networkUsageByUid().get(a.uid()) : null;
            sb.append("\"netRxBytes\":").append(netUse != null ? Long.toString(netUse.rxBytes()) : "null").append(",");
            sb.append("\"netTxBytes\":").append(netUse != null ? Long.toString(netUse.txBytes()) : "null").append(",");
            sb.append("\"netBgBytes\":").append(netUse != null ? Long.toString(netUse.bgTotalBytes()) : "null").append(",");
            sb.append("\"riskScore\":").append(a.riskAssessment().score()).append(",");
            sb.append("\"riskSeverity\":\"").append(a.riskAssessment().severity().name()).append("\",");
            appendJsonStrArray(sb, "riskFlags", a.riskFlags().stream().map(RiskFlag::name).sorted().toList());
            sb.append(",");
            appendJsonStrArray(sb, "riskReasons", a.riskAssessment().reasons());
            sb.append(",");
            appendJsonStrArray(sb, "children", a.installedChildren());
            sb.append(",\"pids\":[");
            for (int j = 0; j < a.processes().size(); j++) {
                ProcessEntry pe = a.processes().get(j);
                if (j > 0) sb.append(",");
                sb.append("{\"pid\":").append(pe.pid()).append(",\"name\":\"")
                        .append(JsonFormatter.escape(pe.processName())).append("\",\"cpu\":")
                        .append(pe.cpuPercent()).append(",\"ramKb\":").append(pe.rssKb())
                        .append(",\"traced\":").append(!pe.basePackage().equals(a.id())).append("}");
            }
            sb.append("],\"jobs\":[");
            int jobLimit = Math.min(20, a.scheduledJobs().size());
            for (int j = 0; j < jobLimit; j++) {
                ScheduledJobInfo ji = a.scheduledJobs().get(j);
                if (j > 0) sb.append(",");
                sb.append("{\"id\":\"").append(JsonFormatter.escape(ji.jobId()))
                        .append("\",\"component\":\"").append(JsonFormatter.escape(ji.component()))
                        .append("\",\"active\":").append(ji.isActive()).append("}");
            }
            sb.append("]}");
        }
        sb.append("\n  ],\n");

        sb.append("  \"appHistory\": [");
        int hLimit = Math.min(120, data.appHistory().size());
        for (int i = 0; i < hLimit; i++) {
            AppUsageRecord r = data.appHistory().get(i);
            if (i > 0) sb.append(",");
            sb.append("{\"package\":\"").append(JsonFormatter.escape(r.packageName())).append("\",");
            sb.append("\"fgTime\":\"").append(JsonFormatter.escape(r.foregroundTime())).append("\",");
            sb.append("\"fgSec\":").append(r.foregroundSeconds()).append(",");
            sb.append("\"fsTime\":\"").append(JsonFormatter.escape(r.foregroundServiceTime())).append("\",");
            sb.append("\"fsSec\":").append(r.foregroundServiceSeconds()).append(",");
            sb.append("\"launches\":").append(r.launchCount()).append(",");
            sb.append("\"lastUsed\":\"").append(JsonFormatter.escape(r.lastTimeUsed())).append("\",");
            sb.append("\"lastComp\":\"").append(JsonFormatter.escape(r.lastComponentUsed())).append("\",");
            sb.append("\"stealth\":").append(r.stealthBackground()).append("}");
        }
        sb.append("],\n");

        sb.append("  \"services\": [");
        boolean firstSvc = true;
        for (AppTaskSummary a : snap.apps()) {
            for (ActiveServiceInfo s : a.activeServices()) {
                if (!firstSvc) sb.append(",");
                firstSvc = false;
                sb.append("{\"owner\":\"").append(JsonFormatter.escape(s.ownerPackage())).append("\",");
                sb.append("\"component\":\"").append(JsonFormatter.escape(s.component())).append("\",");
                sb.append("\"userId\":").append(s.userId()).append(",");
                sb.append("\"pid\":").append(s.hostPid()).append(",");
                sb.append("\"host\":\"").append(JsonFormatter.escape(s.hostProcessName() != null ? s.hostProcessName() : "")).append("\",");
                sb.append("\"status\":\"").append(s.isForeground() ? "Foreground" : "Background").append("\"}");
            }
        }
        sb.append("],\n");

        sb.append("  \"startup\": [");
        int sLimit = Math.min(200, data.bootReceivers().size());
        for (int i = 0; i < sLimit; i++) {
            StartupReceiverInfo r = data.bootReceivers().get(i);
            if (i > 0) sb.append(",");
            sb.append("{\"package\":\"").append(JsonFormatter.escape(r.packageName())).append("\",");
            sb.append("\"component\":\"").append(JsonFormatter.escape(r.component())).append("\",");
            sb.append("\"priority\":").append(r.priority()).append(",");
            sb.append("\"isSystem\":").append(r.isSystemApp()).append("}");
        }
        sb.append("],\n");

        sb.append("  \"users\": [");
        for (int i = 0; i < data.users().size(); i++) {
            AndroidUserInfo u = data.users().get(i);
            if (i > 0) sb.append(",");
            sb.append("{\"id\":").append(u.userId()).append(",");
            sb.append("\"name\":\"").append(JsonFormatter.escape(u.displayName())).append("\",");
            sb.append("\"flags\":\"").append(JsonFormatter.escape(u.flags())).append("\",");
            sb.append("\"running\":").append(u.running()).append("}");
        }
        sb.append("]\n}\n");
        return sb.toString();
    }

    private static String buildUninstallPlanJson(UninstallPlan plan) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"package\":\"").append(JsonFormatter.escape(plan.packageName())).append("\",");
        sb.append("\"status\":\"").append(plan.status().name()).append("\",");
        sb.append("\"upstream\":").append(plan.upstreamInstaller() == null ? "null"
                : "\"" + JsonFormatter.escape(plan.upstreamInstaller()) + "\"").append(",");
        sb.append("\"upstreamStillInstalled\":").append(plan.upstreamStillInstalled()).append(",");
        appendJsonStrArray(sb, "children", plan.childPackages()); sb.append(",");
        appendJsonStrArray(sb, "blockers", plan.blockers()); sb.append(",");
        appendJsonStrArray(sb, "steps", plan.steps());
        sb.append("}");
        return sb.toString();
    }

    private static void appendJsonStrArray(StringBuilder sb, String key, List<String> items) {
        sb.append('"').append(key).append("\":[");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append('"').append(JsonFormatter.escape(items.get(i))).append('"');
        }
        sb.append("]");
    }

    private static Map<String, String> parseQuery(String raw) {
        Map<String, String> out = new HashMap<>();
        if (raw == null || raw.isBlank()) {
            return out;
        }
        for (String pair : raw.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                String k = URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8);
                String v = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
                out.put(k, v);
            }
        }
        return out;
    }

    static boolean isNoDeviceError(String message) {
        if (message == null) return false;
        String lower = message.toLowerCase(java.util.Locale.ROOT);
        return lower.contains("no devices/emulators found")
                || lower.contains("device offline")
                || lower.contains("device unauthorized")
                || lower.contains("device '") && lower.contains("' not found");
    }

    private static void sendAdbAwareError(HttpExchange ex, Exception e) throws IOException {
        String msg = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
        if (isNoDeviceError(msg)) {
            sendText(ex, 503, "application/json; charset=utf-8",
                    "{\"code\":\"NO_DEVICE\",\"error\":\"No Android device connected. Connect via USB or wireless debugging and authorize ADB, then click Refresh.\"}");
        } else {
            sendText(ex, 500, "application/json; charset=utf-8",
                    "{\"code\":\"ERROR\",\"error\":\"" + JsonFormatter.escape(msg) + "\"}");
        }
    }

    private static void sendText(HttpExchange ex, int code, String contentType, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.sendResponseHeaders(code, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    public static SortMode defaultSort() {
        return SortMode.RAM;
    }
}
