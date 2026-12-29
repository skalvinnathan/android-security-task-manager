package com.ai2th.taskmanager.core;

import com.ai2th.taskmanager.core.TaskModels.ActiveServiceInfo;
import com.ai2th.taskmanager.core.TaskModels.AppTaskSummary;
import com.ai2th.taskmanager.core.TaskModels.DeviceSecurityPosture;
import com.ai2th.taskmanager.core.TaskModels.MemorySummary;
import com.ai2th.taskmanager.core.TaskModels.PackageMetadata;
import com.ai2th.taskmanager.core.TaskModels.ProcessKind;
import com.ai2th.taskmanager.core.TaskModels.RawMemSample;
import com.ai2th.taskmanager.core.TaskModels.RiskAssessment;
import com.ai2th.taskmanager.core.TaskModels.RiskFlag;
import com.ai2th.taskmanager.core.TaskModels.RiskSeverity;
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
        testSecurityAuditParsers();
        testRiskScorerCompoundThreatsAndSystemWeighting();
        testAggregatorScoreSortAndSecurityAttribution();
        testJsonFormatterEscaping();
        testInstallerLineageDropperAndUninstallRemediation();
        testStartupReceiversAndUsersParsing();
        testSystemVitalsAndUsageHistoryParsing();
        testNetworkUsageAndDemoSnapshot();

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
                SafetyLevel.PROTECTED, Set.of(), new RiskAssessment(0, RiskSeverity.CLEAN, List.of()),
                List.of(), List.of(), List.of(), List.of(), null, false, List.of());
        assertEquals(SafeStopPolicy.Decision.BLOCKED, SafeStopPolicy.evaluate(sys).decision(), "core system blocked");

        AppTaskSummary sneakyUid0 = new AppTaskSummary("com.fake.user", "com.fake.user", 0, null,
                1, 0.5, 0.5, 10000, 0.1, 1, false, false, ProcessKind.USER_APP,
                SafetyLevel.STOPPABLE, Set.of(), new RiskAssessment(0, RiskSeverity.CLEAN, List.of()),
                List.of(), List.of(), List.of(), List.of(), null, false, List.of());
        assertEquals(SafeStopPolicy.Decision.BLOCKED, SafeStopPolicy.evaluate(sneakyUid0).decision(),
                "UID 0 blocked unconditionally");

        AppTaskSummary sysApp = new AppTaskSummary("com.android.vending", "com.android.vending", 10150,
                "com.android.vending", 1, 0.5, 0.5, 150000, 2.5, 1, true, false,
                ProcessKind.SYSTEM_APP, SafetyLevel.WARN_BEFORE_STOP, Set.of(),
                new RiskAssessment(0, RiskSeverity.CLEAN, List.of()),
                List.of(), List.of(), List.of(), List.of(), null, false, List.of());
        assertEquals(SafeStopPolicy.Decision.NEEDS_CONFIRMATION, SafeStopPolicy.evaluate(sysApp).decision(),
                "system app requires confirmation");

        AppTaskSummary userApp = new AppTaskSummary("com.example.bg", "com.example.bg", 10350,
                "com.android.vending", 8, 4, 4, 200000, 3.5, 1, false, false,
                ProcessKind.USER_APP, SafetyLevel.STOPPABLE, Set.of(),
                new RiskAssessment(0, RiskSeverity.CLEAN, List.of()),
                List.of(), List.of(), List.of(), List.of(), null, false, List.of());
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

    private static void testSecurityAuditParsers() {
        Set<String> a11y = SecurityAuditParser.parseComponentPackages(
                "com.evil.trojan/.StealService:com.helper.app/com.helper.MyA11y");
        assertEquals(2, a11y.size(), "parsed two accessibility packages");
        assertTrue(a11y.contains("com.evil.trojan"), "trojan package extracted");
        assertEquals(0, SecurityAuditParser.parseComponentPackages("null").size(), "null returns empty set");

        Set<String> admins = SecurityAuditParser.parseDeviceAdminPackages("""
                  Active admin ComponentInfo{com.evil.locker/com.evil.locker.Admin}:
                    AdminInfo{com.evil.locker/com.evil.locker.Admin}
                """);
        assertEquals(1, admins.size(), "device admin parsed");
        assertTrue(admins.contains("com.evil.locker"), "device admin package extracted");

        var power = SecurityAuditParser.parsePowerInfo("""
                  mWakefulness=Dozing
                  PARTIAL_WAKE_LOCK '*sync*/user@gmail.com' ACQ=-1m (uid=10444 pid=900 pkg=com.evil.miner)
                """);
        assertEquals("Dozing", power.wakefulness(), "wakefulness parsed");
        assertEquals(1, power.wakeLocks().size(), "wakelock parsed");
        assertTrue(!power.wakeLocks().get(0).tag().contains("@gmail.com"), "wakelock email redacted");
        assertEquals("com.evil.miner", power.wakeLocks().get(0).ownerPackage(), "wakelock package parsed");

        assertEquals(10160, SecurityAuditParser.parseAndroidUid("u0a160"), "u0a160 converted");
        assertEquals(1010160, SecurityAuditParser.parseAndroidUid("u10a160"), "u10a160 converted");
        assertEquals(1000, SecurityAuditParser.parseAndroidUid("1000"), "system uid parsed");

        var alarms = SecurityAuditParser.parseAlarmInfo("""
                  Pending alarms per uid: [1000:4, u0a444:15]
                  Top Alarms:
                    +2m running, 250 wakeups, 300 alarms: u0a444:com.evil.miner
                      *walarm*:com.evil.miner.PING
                """);
        assertEquals(15, alarms.pendingAlarmsByUid().get(10444), "pending alarms parsed");
        assertEquals(250, alarms.alarmStatsByPackage().get("com.evil.miner").wakeupCount(), "wakeups parsed");
        assertEquals(15, alarms.alarmStatsByPackage().get("com.evil.miner").pendingAlarms(), "pending merged");
    }

    private static void testRiskScorerCompoundThreatsAndSystemWeighting() {
        RiskAssessment trojan = RiskScorer.score(ProcessKind.USER_APP, false, Set.of(
                RiskFlag.UNKNOWN_INSTALLER,
                RiskFlag.ACCESSIBILITY_SERVICE_ACTIVE,
                RiskFlag.OVERLAY_ALLOWED));
        assertEquals(RiskSeverity.CRITICAL, trojan.severity(), "sideloaded+a11y+overlay must be CRITICAL");
        assertTrue(trojan.score() >= 70, "trojan score >= 70");
        assertTrue(trojan.reasons().stream().anyMatch(r -> r.contains("COMBO")), "compound reason included");

        RiskAssessment sysNotif = RiskScorer.score(ProcessKind.SYSTEM_APP, true, Set.of(
                RiskFlag.NOTIFICATION_LISTENER_ACTIVE));
        assertEquals(RiskSeverity.LOW, sysNotif.severity(), "system notification listener stays LOW");

        RiskAssessment core = RiskScorer.score(ProcessKind.CORE_SYSTEM, true, Set.of(
                RiskFlag.HIGH_CPU_BACKGROUND, RiskFlag.HIGH_RAM));
        assertEquals(0, core.score(), "core system always scores 0");
    }

    private static void testAggregatorScoreSortAndSecurityAttribution() {
        String cpu = """
                Load: 1.0 / 1.0 / 1.0
                CPU usage from 5000ms to 0ms ago:
                  12.0% 900/com.evil.stalker: 8.0% user + 4.0% kernel
                  0.1% 901/com.clean.app: 0.1% user + 0% kernel
                """;
        String mem = """
                Total RSS by process:
                    120,000K: com.evil.stalker (pid 900)
                    150,000K: com.clean.app (pid 901)
                """;
        Map<String, PackageMetadata> pkgs = Map.of(
                "com.evil.stalker", new PackageMetadata("com.evil.stalker", 10444, null, false),
                "com.clean.app", new PackageMetadata("com.clean.app", 10445, "com.android.vending", false)
        );
        var power = SecurityAuditParser.parsePowerInfo(
                "  mWakefulness=Dozing\n  PARTIAL_WAKE_LOCK 'hide' ACQ=-10s (uid=10444 pid=900 pkg=com.evil.stalker)\n");
        var posture = new DeviceSecurityPosture(
                power.wakefulness(),
                Set.of("com.evil.stalker"),
                Set.of("com.evil.stalker"),
                Set.of(),
                Set.of("com.evil.stalker"),
                Set.of(),
                Set.of("com.evil.stalker"),
                Set.of(),
                Set.of(),
                power.wakeLocks(),
                Map.of(),
                Map.of());

        TaskSnapshot snap = TaskAggregator.aggregate("w", "l",
                new MemorySummary(1000000, 500000, 500000, 100000, 200000, 200000, 0, 0, 0, "normal"),
                TelemetryParser.parseCpuInfo(cpu).samples(),
                TelemetryParser.parseMemInfo(mem),
                List.of(), List.of(), posture, pkgs, false, SortMode.SCORE);

        AppTaskSummary top = snap.apps().get(0);
        assertEquals("com.evil.stalker", top.id(), "highest threat ranked first under SortMode.SCORE");
        assertEquals(RiskSeverity.CRITICAL, top.riskAssessment().severity(), "stalker scored CRITICAL");
        assertTrue(top.riskFlags().contains(RiskFlag.HOLDING_WAKELOCK), "wakelock flagged");
        assertTrue(top.riskFlags().contains(RiskFlag.SENSITIVE_APPOPS_GRANTED), "sensitive appops flagged");
        assertEquals(0, snap.apps().get(1).riskAssessment().score(), "clean play store app scored 0");
    }

    private static void testJsonFormatterEscaping() {
        assertEquals("a\\\"b\\\\c\\n", JsonFormatter.escape("a\"b\\c\n"), "JSON control chars escaped");
        TaskSnapshot empty = new TaskSnapshot("w", "1.0",
                new MemorySummary(100, 50, 50, 10, 40, 0, 0, 0, 0, "normal"),
                DeviceSecurityPosture.empty(), List.of());
        String json = JsonFormatter.toJson(empty, 5);
        assertTrue(json.startsWith("{"), "JSON starts with brace");
        assertTrue(json.contains("\"securityPosture\""), "JSON includes securityPosture");
        // Regression test from real device: native .so binaries & system process aliases.
        assertEquals(ProcessKind.NATIVE_DAEMON,
                SafetyClassifier.classifyKind("libqemu.so", "libqemu.so", -1, false),
                "native .so binary must be NATIVE_DAEMON");
        assertEquals(ProcessKind.NATIVE_DAEMON,
                SafetyClassifier.classifyKind("media.extractor", "media.extractor", -1, false),
                "media.extractor must be NATIVE_DAEMON");
        assertEquals(ProcessKind.NATIVE_DAEMON,
                SafetyClassifier.classifyKind("mtd@1.3", "mtd@1.3", -1, false),
                "HIDL daemon with @ must be NATIVE_DAEMON");
        assertTrue(!SafetyClassifier.evaluateRiskFlags(
                        ProcessKind.USER_APP, -1, false, false, null, 0, 0, 0, 0)
                        .contains(RiskFlag.UNKNOWN_INSTALLER),
                "unmatched process (uid=-1) must NOT raise UNKNOWN_INSTALLER");
        assertEquals(ProcessKind.CORE_SYSTEM,
                SafetyClassifier.classifyKind("android.process.acore", "android.process.acore", -1, false),
                "android.process.acore must be CORE_SYSTEM");
        assertEquals(ProcessKind.CORE_SYSTEM,
                SafetyClassifier.classifyKind("com.google.process.gservices", "com.google.process.gservices", -1, false),
                "com.google.process.gservices must be CORE_SYSTEM");

        // Regression test: colon-less subprocess names resolve to longest installed package prefix.
        Map<String, PackageMetadata> prefixPkgs = Map.of(
                "com.google.android.gms", new PackageMetadata("com.google.android.gms", 10160, "com.android.vending", true)
        );
        assertEquals("com.google.android.gms",
                TaskAggregator.resolveOwnerPackage("com.google.android.gms.unstable", prefixPkgs),
                "gms.unstable resolves to parent package com.google.android.gms");

        assertTrue(json.contains("\"apps\": ["), "JSON includes apps array");
    }

    private static void testInstallerLineageDropperAndUninstallRemediation() {
        Map<String, PackageMetadata> pkgs = Map.of(
                "com.dropper.app", new PackageMetadata("com.dropper.app", 10500, null, false),
                "com.payload.child", new PackageMetadata("com.payload.child", 10501, "com.dropper.app", false),
                "com.payload.orphan", new PackageMetadata("com.payload.orphan", 10502, "com.removed.dropper", false),
                "com.android.systemui", new PackageMetadata("com.android.systemui", 10050, null, true)
        );
        var lineage = InstallerLineage.analyze(pkgs);
        assertEquals(List.of("com.payload.child"), lineage.childrenOf("com.dropper.app"),
                "child payload linked to dropper");
        assertEquals(List.of("com.payload.orphan"), lineage.orphanedPayloads(),
                "leftover payload detected after original dropper uninstalled");

        var posture = new DeviceSecurityPosture(
                "Awake",
                Set.of("com.dropper.app"),
                Set.of(),
                Set.of("com.payload.child"),
                Set.of(),
                Set.of("com.dropper.app"),
                Set.of(),
                Set.of(),
                Set.of(),
                List.of(),
                Map.of(),
                Map.of());

        // Dropper with Accessibility + REQUEST_INSTALL_PACKAGES + installed child -> NEEDS_REMEDIATION + child warning
        var dropperPlan = InstallerLineage.buildUninstallPlan("com.dropper.app", pkgs, lineage, posture);
        assertEquals(InstallerLineage.UninstallStatus.NEEDS_REMEDIATION, dropperPlan.status(),
                "dropper needs remediation before uninstall");
        assertEquals(List.of("com.payload.child"), dropperPlan.childPackages(),
                "uninstall plan warns about child app");
        assertTrue(dropperPlan.steps().stream().anyMatch(s -> s.contains("com.payload.child")),
                "remediation steps remind user to remove child payload");

        // Child protected by Device Admin -> BLOCKED until deactivated
        var childPlan = InstallerLineage.buildUninstallPlan("com.payload.child", pkgs, lineage, posture);
        assertEquals(InstallerLineage.UninstallStatus.BLOCKED, childPlan.status(),
                "active Device Admin blocks uninstall");
        assertTrue(childPlan.blockers().stream().anyMatch(b -> b.contains("Device Admin")),
                "blocker explains Device Admin");

        // SystemUI -> BLOCKED
        var sysUiPlan = InstallerLineage.buildUninstallPlan("com.android.systemui", pkgs, lineage, posture);
        assertEquals(InstallerLineage.UninstallStatus.BLOCKED, sysUiPlan.status(),
                "core OS component uninstall blocked");

        // Risk scorer flags dropper combo in TaskAggregator
        TaskSnapshot snap = TaskAggregator.aggregate("w", "l",
                new MemorySummary(1000000, 500000, 500000, 100000, 200000, 200000, 0, 0, 0, "normal"),
                List.of(),
                List.of(
                        new RawMemSample(1, "com.dropper.app", 80000, false),
                        new RawMemSample(2, "com.payload.orphan", 50000, false)
                ),
                List.of(), List.of(), posture, pkgs, false, SortMode.SCORE);
        AppTaskSummary dropper = findById(snap, "com.dropper.app");
        assertTrue(dropper.riskFlags().contains(RiskFlag.CAN_INSTALL_APPS), "CAN_INSTALL_APPS flagged");
        assertTrue(dropper.riskFlags().contains(RiskFlag.INSTALLED_OTHER_APPS), "INSTALLED_OTHER_APPS flagged");
        assertEquals(RiskSeverity.CRITICAL, dropper.riskAssessment().severity(), "dropper scored CRITICAL");
        assertEquals(List.of("com.payload.child"), dropper.installedChildren(), "dropper shows installed children");

        AppTaskSummary orphan = findById(snap, "com.payload.orphan");
        assertTrue(orphan.riskFlags().contains(RiskFlag.ORPHANED_INSTALLER), "ORPHANED_INSTALLER flagged");
        assertTrue(!orphan.installerStillInstalled(), "orphan reports installer is gone");
    }

    private static void testStartupReceiversAndUsersParsing() {
        String bootRaw = """
                2 receivers found:
                  Receiver #0:
                    priority=1000 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=false
                    com.android.updater/.receiver.BootCompletedReceiver
                  Receiver #1:
                    priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=false
                    com.example.user/.AutoStart
                """;
        var receivers = StartupReceiverParser.parseBootReceivers(bootRaw, Set.of("com.android.updater"));
        assertEquals(2, receivers.size(), "parsed two boot receivers");
        assertEquals("com.example.user", receivers.get(0).packageName(), "user boot receiver sorted first");
        assertTrue(!receivers.get(0).isSystemApp(), "user boot receiver marked non-system");
        assertEquals(1000, receivers.get(1).priority(), "system boot receiver priority preserved");

        String usersRaw = """
                Users:
                  UserInfo{0:Owner:c13} running
                  UserInfo{10:Work profile:1030}
                """;
        var users = StartupReceiverParser.parseUsers(usersRaw);
        assertEquals(2, users.size(), "parsed two users");
        assertTrue(users.get(0).running(), "owner user running");
        assertTrue(!users.get(1).running(), "work profile stopped");
    }

    private static void testSystemVitalsAndUsageHistoryParsing() {
        var bat = SystemVitalsParser.parseBattery("""
                  AC powered: true
                  USB powered: false
                  status: 2
                  health: 2
                  level: 65
                  temperature: 365
                """);
        assertEquals(65, bat.level(), "battery level parsed");
        assertEquals(36.5, bat.temperatureC(), "battery temp C parsed");
        assertEquals("Charging", bat.status(), "battery status mapped");
        assertEquals("Good", bat.health(), "battery health mapped");
        assertEquals("AC Adapter", bat.powerSource(), "battery source mapped");

        var st = SystemVitalsParser.parseStorage("""
                Filesystem       1K-blocks     Used Available Use% Mounted on
                /dev/block/dm-40 112498656 82971276  29308240  74% /data/user/0
                """);
        assertEquals(74, st.usedPercent(), "storage percent parsed");
        assertEquals(29308240L, st.freeKb(), "storage free KB parsed");

        var net = SystemVitalsParser.parseNetwork("""
                Active default network: 159
                UsePrivateDns: true PrivateDnsServerName: dns.adguard-dns.com
                Capabilities: INTERNET&VPN CONNECTED
                """);
        assertEquals("159", net.activeNetworkId(), "active net ID parsed");
        assertTrue(net.privateDnsEnabled(), "private DNS detected");
        assertEquals("dns.adguard-dns.com", net.privateDnsHost(), "private DNS host parsed");
        assertTrue(net.vpnActive(), "VPN active detected");

        var noVpn = SystemVitalsParser.parseNetwork("""
                Active default network: 159
                NetworkAgentInfo{ ni{MOBILE[LTE] CONNECTED} nc{[ Transports: CELLULAR Capabilities: INTERNET&NOT_VPN&VALIDATED ]} }
                """);
        assertTrue(!noVpn.vpnActive(), "NOT_VPN must NOT falsely report VPN active");
        assertTrue(DashboardServer.isNoDeviceError("adb failed (1): error: no devices/emulators found"),
                "no devices error classified for 503 NO_DEVICE");
        assertTrue(DashboardServer.isNoDeviceError("error: device unauthorized."),
                "unauthorized error classified for 503 NO_DEVICE");
        assertTrue(!DashboardServer.isNoDeviceError("NullPointerException"),
                "generic error not misclassified as NO_DEVICE");

        var usage = SystemVitalsParser.parseUsageStats("""
                  package=com.google.android.youtube totalTimeUsed="3:18:46" lastTimeUsed="2026-12-25 17:37:05" totalTimeVisible="3:21:05" lastTimeVisible="2026-12-25 17:37:06" lastTimeComponentUsed="2026-12-25 17:31:29" totalTimeFS="03:51" lastTimeFS="2026-12-25 17:36:34" appLaunchCount=7
                  package=com.hidden.svc totalTimeUsed="00:00" lastTimeUsed="1970-01-01 05:30:00" totalTimeVisible="00:00" lastTimeVisible="1970-01-01 05:30:00" lastTimeComponentUsed="2026-12-25 19:00:00" totalTimeFS="12:30" lastTimeFS="2026-12-25 19:05:00" appLaunchCount=0
                """);
        assertEquals(2, usage.size(), "parsed two usage records");
        assertEquals(3 * 3600L + 18 * 60L + 46L, usage.get(0).foregroundSeconds(), "youtube fg duration parsed");
        assertTrue(!usage.get(0).stealthBackground(), "opened app not marked stealth");
        assertTrue(usage.get(1).stealthBackground(), "never-opened app with FS time marked stealth");
    }

    private static void testNetworkUsageAndDemoSnapshot() {
        String netRaw = """
                  ident=[{type=1}] uid=10481 set=DEFAULT tag=0x0
                    st=1735000000 rb=2048 rp=10 tb=4096 tp=20 op=0
                  ident=[{type=1}] uid=10481 set=FOREGROUND tag=0x0
                    st=1735000000 rb=1024 rp=5 tb=512 tp=3 op=0
                  ident=[{type=1}] uid=10481 set=DEFAULT tag=0x123
                    st=1735000000 rb=999999 rp=1 tb=999999 tp=1 op=0
                """;
        var netMap = NetworkUsageParser.parseNetstatsDetail(netRaw);
        assertEquals(1, netMap.size(), "one uid parsed from netstats detail");
        var u = netMap.get(10481);
        assertEquals(3072L, u.rxBytes(), "rx sums tag=0x0 across sets only");
        assertEquals(4608L, u.txBytes(), "tx sums tag=0x0 across sets only");
        assertEquals(6144L, u.bgTotalBytes(), "background total tracks DEFAULT set only");
        assertEquals("2.0 KB", NetworkUsageParser.formatBytes(2048), "byte formatter KB");

        var demo = DemoSnapshot.create();
        assertTrue(demo.snapshot().apps().size() >= 8, "demo includes diverse apps");
        assertEquals(RiskSeverity.CRITICAL,
                TaskAggregator.findByPackage(demo.snapshot(), "com.example.flashdrop").orElseThrow().riskAssessment().severity(),
                "demo dropper scores CRITICAL");
        assertEquals(List.of("com.example.orphanagent"), demo.lineage().orphanedPayloads(),
                "demo highlights orphaned payload");
        String demoJson = DashboardServer.buildDashboardJson(demo);
        assertTrue(demoJson.contains("com.example.cryptominer"), "demo JSON includes miner");
        assertTrue(demoJson.contains("\"netTxBytes\":50500000"), "demo JSON exposes per-UID network Tx bytes");
        assertTrue(demoJson.contains("\"netBgBytes\":120900000"), "demo JSON exposes orphan background bytes");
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
