package com.ai2th.taskmanager.core;

import com.ai2th.taskmanager.core.TaskModels.ActiveServiceInfo;
import com.ai2th.taskmanager.core.TaskModels.AppTaskSummary;
import com.ai2th.taskmanager.core.TaskModels.MemorySummary;
import com.ai2th.taskmanager.core.TaskModels.PackageMetadata;
import com.ai2th.taskmanager.core.TaskModels.ProcessKind;
import com.ai2th.taskmanager.core.TaskModels.RawMemSample;
import com.ai2th.taskmanager.core.TaskModels.RiskFlag;
import com.ai2th.taskmanager.core.TaskModels.SafetyLevel;
import com.ai2th.taskmanager.core.TaskModels.ScheduledJobInfo;
import com.ai2th.taskmanager.core.TaskModels.SortMode;
import com.ai2th.taskmanager.core.TaskModels.TaskSnapshot;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Zero-dependency self-tests for the core Android Task Manager logic.
 * Run: java -cp out com.ai2th.taskmanager.core.CoreSelfTest
 */
public final class CoreSelfTest {
    private static int passed = 0;

    public static void main(String[] args) {
        testCpuMemMergeAndSystemProtection();
        testMultiColonWebViewCpuParsingAndDuplicateMemPid();
        testMultiProcessAggregationAndRisks();
        testForegroundAppWithHeavySubprocessNotFlaggedBackground();
        testSystemAppWithNullInstallerIsNotFlaggedUnknown();
        testKernelAndNativeDaemonsFilteredAndProtected();
        testForegroundAppSkipsHighCpuBackgroundFlag();
        testMemorySummaryTrueFreeVsCachedAndRamSort();
        testServiceTracingWebViewSandboxedProcessAndMultiUser();
        testJobSchedulerExactActiveMatchAndEmailRedaction();
        testSafeStopPolicyDecisionsAndPrivilegedUids();
        testPackageNameValidationBlocksShellInjection();

        System.out.println("PASS: " + passed + " assertion groups succeeded.");
    }

    private static void testCpuMemMergeAndSystemProtection() {
        String cpu = """
                Load: 14.26 / 13.34 / 13.56
                CPU usage from 118245ms to 78916ms ago (test window):
                  33% 1757/system_server: 2% user + 31% kernel / faults: 1743 minor 1 major
                    28% 2036/MiuiMemoryServi: 0.1% user + 28% kernel
                  0.3% 10/rcu_preempt: 0% user + 0.3% kernel
                  0.3% 518/logd: 0.1% user + 0.1% kernel / faults: 186 minor
                """;
        String mem = """
                Total RSS by process:
                    431,668K: system (pid 1757)
                    310,572K: com.android.systemui (pid 2451)

                Total PSS by process:
                    999,999K: ignored (pid 9999)
                """;
        var parsedCpu = TelemetryParser.parseCpuInfo(cpu);
        assertEquals(3, parsedCpu.samples().size(), "should skip indented thread line");
        assertEquals("14.26 / 13.34 / 13.56", parsedCpu.loadAverage(), "load average parsed");

        List<RawMemSample> memSamples = TelemetryParser.parseMemInfo(mem);
        assertEquals(2, memSamples.size(), "should parse RSS section only");

        TaskSnapshot snap = TaskAggregator.aggregate(
                parsedCpu.windowDescription(), parsedCpu.loadAverage(),
                parsedCpu.samples(), memSamples, Map.of(), false);

        assertEquals(2, snap.apps().size(), "kernel & native daemons hidden when includeSystemInternals=false");
        AppTaskSummary sys = findById(snap, "system_server");
        assertEquals(431668L, sys.totalRssKb(), "system_server merged with meminfo 'system' by PID");
        assertEquals(ProcessKind.CORE_SYSTEM, sys.kind(), "system_server kind");
        assertEquals(SafetyLevel.PROTECTED, sys.safetyLevel(), "system_server protected");
        assertTrue(!sys.isStoppable(), "system_server must not be stoppable");

        AppTaskSummary sysUi = findById(snap, "com.android.systemui");
        assertEquals(SafetyLevel.PROTECTED, sysUi.safetyLevel(), "SystemUI protected");
        assertTrue(!sysUi.isStoppable(), "SystemUI must not be stoppable");

        // Regression test from real device: Mainline networkstack process name != package name.
        for (String pkg : List.of("com.android.networkstack.process", "com.android.shell", "com.android.permissioncontroller")) {
            ProcessKind k = SafetyClassifier.classifyKind(pkg, pkg, -1, false);
            assertEquals(ProcessKind.CORE_SYSTEM, k, pkg + " must be CORE_SYSTEM");
            assertEquals(SafetyLevel.PROTECTED, SafetyClassifier.classifySafety(k, pkg, false),
                    pkg + " must be PROTECTED");
        }
    }

    private static void testMultiColonWebViewCpuParsingAndDuplicateMemPid() {
        String cpu = """
                Load: 1.0 / 1.0 / 1.0
                CPU usage from 5000ms to 0ms ago:
                  1.2% 4055/com.google.android.webview:sandboxed_process1:org.chromium.content.app.SandboxedProcessService1:877_0: 0.7% user + 0.5% kernel
                """;
        var parsedCpu = TelemetryParser.parseCpuInfo(cpu);
        assertEquals(1, parsedCpu.samples().size(), "multi-colon WebView process parsed");
        assertEquals(4055, parsedCpu.samples().get(0).pid(), "multi-colon pid parsed");
        assertEquals(1.2, parsedCpu.samples().get(0).cpuPercent(), "multi-colon cpu parsed");

        String mem = """
                Total RSS by process:
                    100,000K: com.example.dup (pid 1234)
                    100,000K: com.example.dup (pid 1234)
                """;
        assertEquals(1, TelemetryParser.parseMemInfo(mem).size(), "duplicate PID deduplicated");
    }

    private static void testMultiProcessAggregationAndRisks() {
        String cpu = """
                Load: 2.0 / 1.5 / 1.0
                CPU usage from 10000ms to 0ms ago:
                  4.0% 100/com.sketchy.miner: 1.0% user + 3.0% kernel / faults: 50 minor
                  3.5% 101/com.sketchy.miner:bg: 0.5% user + 3.0% kernel / faults: 20 minor
                """;
        String mem = """
                Total RSS by process:
                    180,000K: com.sketchy.miner (pid 100)
                    100,000K: com.sketchy.miner:bg (pid 101)
                """;
        Map<String, PackageMetadata> pkgs = Map.of(
                "com.sketchy.miner", new PackageMetadata("com.sketchy.miner", 10444, null, false)
        );
        TaskSnapshot snap = TaskAggregator.aggregate("w", "l",
                TelemetryParser.parseCpuInfo(cpu).samples(),
                TelemetryParser.parseMemInfo(mem), pkgs, false);

        assertEquals(1, snap.apps().size(), "subprocesses grouped under base package");
        AppTaskSummary app = snap.apps().get(0);
        assertEquals(2, app.processCount(), "two subprocesses aggregated");
        assertEquals(7.5, app.totalCpuPercent(), "CPU summed across subprocesses");
        assertEquals(280000L, app.totalRssKb(), "RAM summed across subprocesses");
        assertTrue(app.isStoppable(), "user app is stoppable");
        assertTrue(app.riskFlags().contains(RiskFlag.HIGH_CPU_BACKGROUND), "high bg cpu flagged");
        assertTrue(app.riskFlags().contains(RiskFlag.HIGH_RAM), "high ram flagged");
        assertTrue(app.riskFlags().contains(RiskFlag.UNKNOWN_INSTALLER), "unknown installer flagged");
        assertTrue(app.riskFlags().contains(RiskFlag.ELEVATED_KERNEL_CPU), "elevated kernel cpu flagged");
    }

    private static void testForegroundAppWithHeavySubprocessNotFlaggedBackground() {
        String cpu = """
                Load: 1.0 / 1.0 / 1.0
                CPU usage from 5000ms to 0ms ago:
                  2.0% 200/com.example.fgapp: 1.5% user + 0.5% kernel
                  6.5% 201/com.example.fgapp:render: 5.0% user + 1.5% kernel
                """;
        String mem = """
                Total RSS by process:
                    150,000K: com.example.fgapp (pid 200 / activities)
                     80,000K: com.example.fgapp:render (pid 201)
                """;
        Map<String, PackageMetadata> pkgs = Map.of(
                "com.example.fgapp", new PackageMetadata("com.example.fgapp", 10410, "com.android.vending", false)
        );
        TaskSnapshot snap = TaskAggregator.aggregate("w", "l",
                TelemetryParser.parseCpuInfo(cpu).samples(),
                TelemetryParser.parseMemInfo(mem), pkgs, false);

        AppTaskSummary fg = findById(snap, "com.example.fgapp");
        assertTrue(fg.isForeground(), "app is foreground");
        assertTrue(!fg.riskFlags().contains(RiskFlag.HIGH_CPU_BACKGROUND),
                "foreground app's helper subprocess must NOT leak HIGH_CPU_BACKGROUND onto app");
    }

    private static void testSystemAppWithNullInstallerIsNotFlaggedUnknown() {
        String pmMeta = """
                package:com.android.mtp  installer=null uid:10087
                package:com.example.user  installer=com.android.vending uid:10321
                """;
        Set<String> sysPkgs = TelemetryParser.parseSystemPackageNames("package:com.android.mtp\n");
        Map<String, PackageMetadata> meta = TelemetryParser.parsePackages(pmMeta, sysPkgs);

        String mem = """
                Total RSS by process:
                    50,000K: com.android.mtp (pid 500)
                    50,000K: com.example.user (pid 501)
                """;
        TaskSnapshot snap = TaskAggregator.aggregate("w", "l", List.of(),
                TelemetryParser.parseMemInfo(mem), meta, false);

        AppTaskSummary mtp = findById(snap, "com.android.mtp");
        assertEquals(ProcessKind.SYSTEM_APP, mtp.kind(), "preinstalled app classified as SYSTEM_APP");
        assertEquals(SafetyLevel.WARN_BEFORE_STOP, mtp.safetyLevel(), "system app warns before stop");
        assertTrue(!mtp.riskFlags().contains(RiskFlag.UNKNOWN_INSTALLER),
                "preinstalled system app with null installer must NOT be flagged unknown");

        AppTaskSummary user = findById(snap, "com.example.user");
        assertEquals(ProcessKind.USER_APP, user.kind(), "play store app classified as USER_APP");
        assertEquals(SafetyLevel.STOPPABLE, user.safetyLevel(), "user app stoppable");
        assertTrue(!user.riskFlags().contains(RiskFlag.UNKNOWN_INSTALLER),
                "play store app must NOT be flagged unknown");
    }

    private static void testKernelAndNativeDaemonsFilteredAndProtected() {
        String cpu = """
                Load: 1.0 / 1.0 / 1.0
                CPU usage from 10000ms to 0ms ago:
                  0.5% 986/android.hardware.sensors@2.0-service.multihal-mediatek: 0.1% user + 0.3% kernel
                  0.2% 9/ksoftirqd/0: 0% user + 0.2% kernel
                  0.2% 962/netd: 0.1% user + 0.1% kernel
                """;
        TaskSnapshot snap = TaskAggregator.aggregate("w", "l",
                TelemetryParser.parseCpuInfo(cpu).samples(),
                List.of(), Map.of(), true);

        assertEquals(3, snap.apps().size(), "internals included when requested");
        for (AppTaskSummary app : snap.apps()) {
            assertEquals(SafetyLevel.PROTECTED, app.safetyLevel(), app.id() + " must be PROTECTED");
            assertTrue(!app.isStoppable(), app.id() + " must NOT be stoppable");
        }
    }

    private static void testForegroundAppSkipsHighCpuBackgroundFlag() {
        String cpu = """
                Load: 1.0 / 1.0 / 1.0
                CPU usage from 10000ms to 0ms ago:
                  12.0% 700/com.example.game: 10.0% user + 2.0% kernel
                """;
        String mem = """
                Total RSS by process:
                    120,000K: com.example.game (pid 700 / activities)
                """;
        Map<String, PackageMetadata> pkgs = Map.of(
                "com.example.game", new PackageMetadata("com.example.game", 10400, "com.android.vending", false)
        );
        TaskSnapshot snap = TaskAggregator.aggregate("w", "l",
                TelemetryParser.parseCpuInfo(cpu).samples(),
                TelemetryParser.parseMemInfo(mem), pkgs, false);

        AppTaskSummary game = snap.apps().get(0);
        assertTrue(game.isForeground(), "activities marker implies foreground");
        assertTrue(!game.riskFlags().contains(RiskFlag.HIGH_CPU_BACKGROUND),
                "foreground app should not trigger HIGH_CPU_BACKGROUND");
    }

    private static void testMemorySummaryTrueFreeVsCachedAndRamSort() {
        String memRaw = """
                Total RAM: 5,860,028K (status normal)
                 Free RAM: 4,344,765K (2,145,593K cached pss + 1,742,224K cached kernel +   456,948K free)
                 Used RAM: 4,581,802K (3,607,966K used pss +   973,836K kernel)
                     ZRAM: 1,029,832K physical used for 3,091,196K in swap (4,194,300K total swap)
                Total RSS by process:
                    100,000K: com.small.cpuheavy (pid 1)
                    586,000K: com.big.ramhog (pid 2)
                """;
        String cpuRaw = """
                Load: 1.0 / 1.0 / 1.0
                CPU usage from 1000ms to 0ms ago:
                  15.0% 1/com.small.cpuheavy: 10.0% user + 5.0% kernel
                  0.1% 2/com.big.ramhog: 0.1% user + 0% kernel
                """;
        MemorySummary summary = TelemetryParser.parseMemorySummary(memRaw);
        assertEquals(5860028L, summary.totalRamKb(), "total RAM parsed");
        assertEquals(4581802L, summary.usedRamKb(), "used RAM parsed");
        assertEquals(4344765L, summary.availableRamKb(), "available RAM (incl cache) parsed");
        assertEquals(456948L, summary.trueFreeRamKb(), "true free RAM separated from cache");
        assertEquals(2145593L + 1742224L, summary.cachedTotalKb(), "cached total computed");
        assertEquals(3091196L, summary.swapUsedKb(), "swap used parsed");
        assertEquals("normal", summary.status(), "RAM status parsed");

        TaskSnapshot snap = TaskAggregator.aggregate("w", "l", summary,
                TelemetryParser.parseCpuInfo(cpuRaw).samples(),
                TelemetryParser.parseMemInfo(memRaw),
                List.of(), List.of(), Map.of(), false, SortMode.RAM);

        assertEquals("com.big.ramhog", snap.apps().get(0).id(), "RAM sort ranks heaviest memory app first");
        assertEquals(10.0, snap.apps().get(0).ramPercent(), "ramPercent computed from total device RAM");
    }

    private static void testServiceTracingWebViewSandboxedProcessAndMultiUser() {
        String svcRaw = """
                  * ServiceRecord{d368fcc u0 com.mxtech.videoplayer.ad/org.chromium.content.app.SandboxedProcessService1:877_0}
                    app=ProcessRecord{304721 4055:com.google.android.webview:sandboxed_process1:org.chromium.content.app.SandboxedProcessService1:877_0/u0a310i254}
                  * ServiceRecord{abc1234 u10 com.example.work/.PlaybackService}
                    app=ProcessRecord{def5678 877:com.example.work/u10a310}
                    isForeground=true
                """;
        List<ActiveServiceInfo> services = TelemetryParser.parseActiveServices(svcRaw);
        assertEquals(2, services.size(), "parsed two service records");
        assertEquals(0, services.get(0).userId(), "primary userId parsed");
        assertEquals(10, services.get(1).userId(), "work profile userId parsed");
        assertTrue(services.get(1).isForeground(), "foreground service detected");

        String memRaw = """
                Total RSS by process:
                    220,000K: com.mxtech.videoplayer.ad (pid 877)
                     90,000K: com.google.android.webview:sandboxed_process1 (pid 4055)
                """;
        Map<String, PackageMetadata> pkgs = Map.of(
                "com.mxtech.videoplayer.ad", new PackageMetadata("com.mxtech.videoplayer.ad", 10310, "com.android.vending", false),
                "com.google.android.webview", new PackageMetadata("com.google.android.webview", 10180, "com.android.vending", true)
        );
        TaskSnapshot snap = TaskAggregator.aggregate("w", "l",
                new MemorySummary(1000000, 500000, 500000, 100000, 200000, 200000, 0, 0, 0, "normal"),
                List.of(), TelemetryParser.parseMemInfo(memRaw),
                services, List.of(), pkgs, false, SortMode.RAM);

        AppTaskSummary video = findById(snap, "com.mxtech.videoplayer.ad");
        assertEquals(2, video.processCount(), "sandboxed WebView process traced back to owning app");
        assertEquals(310000L, video.totalRssKb(), "sandboxed WebView RAM rolled up into owning app");
        assertEquals(1, video.activeServices().size(), "owning app shows linked service");
        assertTrue(!video.isSystemApp(), "user app hosting system WebView must remain user app");
        assertEquals(SafetyLevel.STOPPABLE, video.safetyLevel(), "user app hosting WebView remains STOPPABLE");
    }

    private static void testJobSchedulerExactActiveMatchAndEmailRedaction() {
        String jobsRaw = """
                Active jobs:
                  Slot #0: 12345ab com.example.sync/.Job
                  JOB #1000/99: 60236bf com.example.sync/.Job
                    Source: uid=u0a200 user=0 pkg=com.example.sync
                  JOB #1000/100: 60236bf com.example.sync/.Job2
                    Source: uid=u0a200 user=0 pkg=com.example.sync
                  JOB #1000/101: 201907e gmail-ls/com.google/user.example@gmail.com:android
                    Source: uid=u0a206 user=0 pkg=com.google.android.gm
                  JOB #1000/102: a1 com.example.sync/.Job3
                    Source: uid=u0a200 user=0 pkg=com.example.sync
                  JOB #1000/103: a2 com.example.sync/.Job4
                    Source: uid=u0a200 user=0 pkg=com.example.sync
                  JOB #1000/104: a3 com.example.sync/.Job5
                    Source: uid=u0a200 user=0 pkg=com.example.sync
                """;
        List<ScheduledJobInfo> jobs = TelemetryParser.parseScheduledJobs(jobsRaw);
        assertEquals(6, jobs.size(), "parsed all scheduled jobs even without blank line after Active jobs");
        assertTrue(jobs.get(0).isActive(), "exact active slot job marked active");
        assertTrue(!jobs.get(1).isActive(), "prefix-similar Job2 must NOT falsely match active Job");
        assertTrue(!jobs.get(2).component().contains("@gmail.com"), "email redacted from job label");
        assertTrue(jobs.get(2).component().contains("<account>"), "redacted placeholder present");

        Map<String, PackageMetadata> pkgs = Map.of(
                "com.example.sync", new PackageMetadata("com.example.sync", 10200, "com.android.vending", false)
        );
        TaskSnapshot snap = TaskAggregator.aggregate("w", "l",
                new MemorySummary(1000000, 500000, 500000, 100000, 200000, 200000, 0, 0, 0, "normal"),
                List.of(),
                List.of(new RawMemSample(900, "com.example.sync", 60000, false)),
                List.of(), jobs, pkgs, false, SortMode.JOBS);

        AppTaskSummary syncApp = snap.apps().get(0);
        assertEquals(5, syncApp.scheduledJobs().size(), "jobs traced to source package");
        assertEquals(1, syncApp.activeJobCount(), "exact active job count tracked");
        assertTrue(syncApp.riskFlags().contains(RiskFlag.MANY_BACKGROUND_JOBS), "many background jobs flagged");
    }

    private static void testSafeStopPolicyDecisionsAndPrivilegedUids() {
        AppTaskSummary sys = new AppTaskSummary("system_server", "system_server", 1000, null,
                10, 5, 5, 400000, 7.0, 1, true, false, ProcessKind.CORE_SYSTEM,
                SafetyLevel.PROTECTED, Set.of(), List.of(), List.of(), List.of());
        assertEquals(SafeStopPolicy.Decision.BLOCKED, SafeStopPolicy.evaluate(sys).decision(), "core system blocked");

        AppTaskSummary sneakyUid0 = new AppTaskSummary("com.fake.user", "com.fake.user", 0, null,
                1, 0.5, 0.5, 10000, 0.1, 1, false, false, ProcessKind.USER_APP,
                SafetyLevel.STOPPABLE, Set.of(), List.of(), List.of(), List.of());
        assertEquals(SafeStopPolicy.Decision.BLOCKED, SafeStopPolicy.evaluate(sneakyUid0).decision(),
                "UID 0 blocked unconditionally");

        AppTaskSummary sysApp = new AppTaskSummary("com.android.vending", "com.android.vending", 10150,
                "com.android.vending", 1, 0.5, 0.5, 150000, 2.5, 1, true, false,
                ProcessKind.SYSTEM_APP, SafetyLevel.WARN_BEFORE_STOP, Set.of(), List.of(), List.of(), List.of());
        assertEquals(SafeStopPolicy.Decision.NEEDS_CONFIRMATION, SafeStopPolicy.evaluate(sysApp).decision(),
                "system app requires confirmation");

        AppTaskSummary userApp = new AppTaskSummary("com.example.bg", "com.example.bg", 10350,
                "com.android.vending", 8, 4, 4, 200000, 3.5, 1, false, false,
                ProcessKind.USER_APP, SafetyLevel.STOPPABLE, Set.of(), List.of(), List.of(), List.of());
        assertEquals(SafeStopPolicy.Decision.ALLOWED, SafeStopPolicy.evaluate(userApp).decision(),
                "background user app allowed");
    }

    private static void testPackageNameValidationBlocksShellInjection() {
        assertTrue(TaskManagerCli.isValidPackageName("com.example.app"), "valid package accepted");
        assertTrue(TaskManagerCli.isValidPackageName("in.amazon.mShop.android.shopping"), "valid multi-segment accepted");
        assertTrue(!TaskManagerCli.isValidPackageName("com.foo;id"), "semicolon rejected");
        assertTrue(!TaskManagerCli.isValidPackageName("com.foo && reboot"), "command chaining rejected");
        assertTrue(!TaskManagerCli.isValidPackageName("$(whoami)"), "command substitution rejected");
        assertTrue(!TaskManagerCli.isValidPackageName(""), "empty rejected");
        assertTrue(!TaskManagerCli.isValidPackageName("singleword"), "single segment rejected");
    }

    private static AppTaskSummary findById(TaskSnapshot snap, String id) {
        return snap.apps().stream()
                .filter(a -> a.id().equals(id))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Missing app entry: " + id));
    }

    private static void assertEquals(Object expected, Object actual, String message) {
        if (!expected.equals(actual)) {
            throw new AssertionError(message + " | expected=" + expected + " actual=" + actual);
        }
        passed++;
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
        passed++;
    }
}
