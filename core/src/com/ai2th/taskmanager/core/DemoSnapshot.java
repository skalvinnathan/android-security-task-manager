package com.ai2th.taskmanager.core;

import com.ai2th.taskmanager.core.DashboardServer.DashboardData;
import com.ai2th.taskmanager.core.StartupReceiverParser.AndroidUserInfo;
import com.ai2th.taskmanager.core.StartupReceiverParser.StartupReceiverInfo;
import com.ai2th.taskmanager.core.SystemVitalsParser.AppUsageRecord;
import com.ai2th.taskmanager.core.SystemVitalsParser.BatteryInfo;
import com.ai2th.taskmanager.core.SystemVitalsParser.NetworkInfo;
import com.ai2th.taskmanager.core.SystemVitalsParser.StorageInfo;
import com.ai2th.taskmanager.core.TaskModels.ActiveServiceInfo;
import com.ai2th.taskmanager.core.TaskModels.AlarmStats;
import com.ai2th.taskmanager.core.TaskModels.DeviceSecurityPosture;
import com.ai2th.taskmanager.core.TaskModels.MemorySummary;
import com.ai2th.taskmanager.core.TaskModels.PackageMetadata;
import com.ai2th.taskmanager.core.TaskModels.RawCpuSample;
import com.ai2th.taskmanager.core.TaskModels.RawMemSample;
import com.ai2th.taskmanager.core.TaskModels.ScheduledJobInfo;
import com.ai2th.taskmanager.core.TaskModels.SortMode;
import com.ai2th.taskmanager.core.TaskModels.TaskSnapshot;
import com.ai2th.taskmanager.core.TaskModels.WakeLockInfo;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Generates a synthetic, zero-PII demonstration snapshot so reviewers and users
 * without a connected Android device can explore every tab, threat score,
 * dropper-chain warning, WebView trace, and uninstall plan interactively.
 */
public final class DemoSnapshot {
    private DemoSnapshot() {}

    public static DashboardData create() {
        Map<String, PackageMetadata> packages = Map.ofEntries(
                Map.entry("com.android.systemui", new PackageMetadata("com.android.systemui", 10050, null, true)),
                Map.entry("com.android.phone", new PackageMetadata("com.android.phone", 1001, null, true)),
                Map.entry("com.android.settings", new PackageMetadata("com.android.settings", 1000, null, true)),
                Map.entry("com.google.android.gms", new PackageMetadata("com.google.android.gms", 10160, "com.android.vending", true)),
                Map.entry("com.google.android.webview", new PackageMetadata("com.google.android.webview", 10180, "com.android.vending", true)),
                Map.entry("org.mozilla.firefox", new PackageMetadata("org.mozilla.firefox", 10310, "com.android.vending", false)),
                Map.entry("com.example.flashdrop", new PackageMetadata("com.example.flashdrop", 10480, null, false)),
                Map.entry("com.example.cryptominer", new PackageMetadata("com.example.cryptominer", 10481, "com.example.flashdrop", false)),
                Map.entry("com.example.orphanagent", new PackageMetadata("com.example.orphanagent", 10482, "com.removed.loader", false)),
                Map.entry("com.example.notes", new PackageMetadata("com.example.notes", 10320, "com.android.vending", false))
        );

        List<RawCpuSample> cpuSamples = List.of(
                new RawCpuSample(1420, "system_server", 6.2, 2.4, 3.8, 1200, 12),
                new RawCpuSample(2100, "com.android.systemui", 3.1, 2.0, 1.1, 800, 2),
                new RawCpuSample(3410, "org.mozilla.firefox", 4.5, 3.2, 1.3, 1500, 4),
                new RawCpuSample(3455, "com.google.android.webview:sandboxed_process1", 1.8, 1.1, 0.7, 300, 0),
                new RawCpuSample(5100, "com.example.flashdrop", 2.4, 1.3, 1.1, 450, 1),
                new RawCpuSample(5200, "com.example.cryptominer", 18.6, 12.1, 6.5, 9200, 88),
                new RawCpuSample(5300, "com.example.orphanagent", 6.8, 1.8, 5.0, 2100, 20),
                new RawCpuSample(6010, "com.example.notes", 0.2, 0.1, 0.1, 60, 0),
                new RawCpuSample(401, "logd", 0.3, 0.1, 0.2, 120, 0)
        );

        List<RawMemSample> memSamples = List.of(
                new RawMemSample(1420, "system", 448_000, false),
                new RawMemSample(2100, "com.android.systemui", 288_000, false),
                new RawMemSample(2210, "com.google.android.gms", 312_000, false),
                new RawMemSample(3410, "org.mozilla.firefox", 365_000, true),
                new RawMemSample(3455, "com.google.android.webview:sandboxed_process1", 92_000, false),
                new RawMemSample(5100, "com.example.flashdrop", 148_000, false),
                new RawMemSample(5200, "com.example.cryptominer", 295_000, false),
                new RawMemSample(5300, "com.example.orphanagent", 118_000, false),
                new RawMemSample(6010, "com.example.notes", 76_000, false)
        );

        List<ActiveServiceInfo> services = List.of(
                new ActiveServiceInfo(0, "org.mozilla.firefox", "org.chromium.content.app.SandboxedProcessService1",
                        "com.google.android.webview:sandboxed_process1", 3455, false),
                new ActiveServiceInfo(0, "com.example.flashdrop", ".StealthAccessibilityService",
                        "com.example.flashdrop", 5100, true),
                new ActiveServiceInfo(0, "com.example.cryptominer", ".WorkerService",
                        "com.example.cryptominer", 5200, false),
                new ActiveServiceInfo(0, "com.example.orphanagent", ".BeaconService",
                        "com.example.orphanagent", 5300, false),
                new ActiveServiceInfo(0, "com.google.android.gms", ".chimera.PersistentBoundBrokerService",
                        "com.google.android.gms", 2210, false)
        );

        List<ScheduledJobInfo> jobs = List.of(
                new ScheduledJobInfo("u0a481/10", "com.example.cryptominer", "com.example.cryptominer/.MineJob", true),
                new ScheduledJobInfo("u0a481/11", "com.example.cryptominer", "com.example.cryptominer/.RespawnJob", false),
                new ScheduledJobInfo("u0a482/20", "com.example.orphanagent", "com.example.orphanagent/.UploadJob", true),
                new ScheduledJobInfo("u0a480/30", "com.example.flashdrop", "com.example.flashdrop/.UpdateCheckJob", false),
                new ScheduledJobInfo("u0a480/31", "com.example.flashdrop", "com.example.flashdrop/.KeepAliveJob", false),
                new ScheduledJobInfo("u0a480/32", "com.example.flashdrop", "com.example.flashdrop/.ConfigSyncJob", false),
                new ScheduledJobInfo("u0a480/33", "com.example.flashdrop", "com.example.flashdrop/.DropperRetryJob", false),
                new ScheduledJobInfo("u0a480/34", "com.example.flashdrop", "com.example.flashdrop/.TelemetryJob", false)
        );

        List<WakeLockInfo> wakeLocks = List.of(
                new WakeLockInfo("PARTIAL_WAKE_LOCK", "miner_cpu_lock", 10481, 5200, "com.example.cryptominer"),
                new WakeLockInfo("PARTIAL_WAKE_LOCK", "beacon_sync", 10482, 5300, "com.example.orphanagent")
        );

        Map<String, AlarmStats> alarms = Map.of(
                "com.example.cryptominer", new AlarmStats("com.example.cryptominer", 10481, 420, 480, 12),
                "com.example.orphanagent", new AlarmStats("com.example.orphanagent", 10482, 165, 210, 6)
        );

        DeviceSecurityPosture posture = new DeviceSecurityPosture(
                "Dozing",
                Set.of("com.example.flashdrop"),
                Set.of("com.example.orphanagent"),
                Set.of("com.example.flashdrop"),
                Set.of("com.example.flashdrop"),
                Set.of("com.example.flashdrop", "org.mozilla.firefox"),
                Set.of("org.mozilla.firefox"),
                Set.of("com.example.orphanagent"),
                Set.of("com.example.orphanagent"),
                wakeLocks,
                alarms,
                Map.of(10481, 12, 10482, 6)
        );

        MemorySummary memSummary = new MemorySummary(
                8_192_000L, 5_640_000L, 3_420_000L, 860_000L,
                1_640_000L, 920_000L, 780_000L, 1_920_000L, 4_194_300L, "normal"
        );

        InstallerLineage.LineageReport lineage = InstallerLineage.analyze(packages);
        TaskSnapshot snapshot = TaskAggregator.aggregate(
                "30000ms to 0ms ago (SYNTHETIC DEMO DATA)",
                "4.82 / 4.15 / 3.90",
                memSummary,
                cpuSamples,
                memSamples,
                services,
                jobs,
                posture,
                packages,
                true,
                SortMode.SCORE
        );

        List<StartupReceiverInfo> bootReceivers = List.of(
                new StartupReceiverInfo("com.example.flashdrop", "com.example.flashdrop/.BootReceiver", 999, false),
                new StartupReceiverInfo("com.example.cryptominer", "com.example.cryptominer/.PersistReceiver", 500, false),
                new StartupReceiverInfo("com.example.orphanagent", "com.example.orphanagent/.StartReceiver", 100, false),
                new StartupReceiverInfo("com.google.android.gms", "com.google.android.gms/.chimera.GmsIntentOperationService$PersistentTrustedReceiver", 0, true)
        );

        List<AndroidUserInfo> users = List.of(
                new AndroidUserInfo(0, "Owner (Demo)", "c13", true),
                new AndroidUserInfo(10, "Work profile (Demo)", "1030", false)
        );

        List<AppUsageRecord> history = List.of(
                new AppUsageRecord("org.mozilla.firefox", "1:42:10", 6130, "04:12", 252, 18, "2026-12-28 20:55:00", "2026-12-28 20:55:00", false),
                new AppUsageRecord("com.example.cryptominer", "00:00", 0, "6:14:22", 22462, 0, "1970-01-01 00:00:00", "2026-12-28 21:10:00", true),
                new AppUsageRecord("com.example.orphanagent", "00:00", 0, "2:08:05", 7685, 0, "1970-01-01 00:00:00", "2026-12-28 21:05:00", true),
                new AppUsageRecord("com.example.notes", "00:21:15", 1275, "00:00", 0, 6, "2026-12-28 19:20:00", "2026-12-28 19:20:00", false)
        );

        return new DashboardData(
                snapshot,
                packages,
                lineage,
                bootReceivers,
                users,
                new BatteryInfo(78, 34.2, "Discharging", "Good", "Battery"),
                new StorageInfo(128_000_000L, 68_400_000L, 59_600_000L, 53, "/data"),
                new NetworkInfo("DEMO-1", true, "dns.quad9.net", false),
                Map.of(
                        10310, new NetworkUsageParser.UidNetworkUsage(10310, 148_500_000L, 12_400_000L, 8_200_000L, 1_100_000L),
                        10480, new NetworkUsageParser.UidNetworkUsage(10480, 22_000_000L, 4_800_000L, 21_500_000L, 4_700_000L),
                        10481, new NetworkUsageParser.UidNetworkUsage(10481, 6_400_000L, 50_500_000L, 6_400_000L, 50_500_000L),
                        10482, new NetworkUsageParser.UidNetworkUsage(10482, 3_100_000L, 117_800_000L, 3_100_000L, 117_800_000L)
                ),
                history,
                8,
                "arm64-v8a",
                "15 (DEMO)",
                "Pixel Demo"
        );
    }
}
