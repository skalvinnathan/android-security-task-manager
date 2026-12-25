package com.ai2th.taskmanager.core;

import com.ai2th.taskmanager.core.TaskModels.ProcessKind;
import com.ai2th.taskmanager.core.TaskModels.RiskFlag;
import com.ai2th.taskmanager.core.TaskModels.SafetyLevel;

import java.util.EnumSet;
import java.util.Set;

/**
 * Classifies running processes into safety tiers and security/performance risk signals.
 *
 * This logic belongs server-side inside system_server so stop decisions are enforced
 * authoritatively rather than only in the UI.
 */
public final class SafetyClassifier {
    private static final double HIGH_CPU_BG_THRESHOLD = 5.0;
    private static final long HIGH_RAM_KB_THRESHOLD = 250L * 1024L;
    private static final double ELEVATED_KERNEL_TOTAL_THRESHOLD = 2.0;

    private static final Set<String> CORE_PROTECTED_PACKAGES = Set.of(
            "system",
            "system_server",
            "android",
            "com.android.systemui",
            "com.android.phone",
            "com.android.settings",
            "com.android.shell",
            "com.android.providers.settings",
            "com.android.providers.telephony",
            "com.android.providers.contacts",
            "com.android.providers.media",
            "com.android.providers.media.module",
            "com.google.android.providers.media.module",
            "com.android.permissioncontroller",
            "com.google.android.permissioncontroller",
            "com.android.packageinstaller",
            "com.google.android.packageinstaller",
            "com.android.cellbroadcastreceiver",
            "com.google.android.cellbroadcastreceiver",
            "com.android.ext.services",
            "com.google.android.ext.services",
            "com.android.emergency",
            "com.google.android.dialer",
            "com.android.dialer",
            "com.android.server.telecom",
            "com.android.networkstack",
            "com.android.networkstack.process",
            "com.google.android.networkstack",
            "com.google.android.networkstack.tethering",
            "com.android.keychain",
            "com.android.nfc",
            "com.android.se",
            "com.android.bluetooth",
            "com.android.ims",
            "com.google.android.ims"
    );

    // Representative allowlist for standalone CLI preview.
    // In AOSP, OEMs should supply this via an overlayable resource (e.g., config_trustedTaskInstallers).
    private static final Set<String> KNOWN_TRUSTED_INSTALLERS = Set.of(
            "com.android.vending",
            "com.google.android.packageinstaller",
            "com.xiaomi.discover",
            "com.xiaomi.mipicks",
            "com.sec.android.app.samsungapps",
            "com.amazon.venezia",
            "org.fdroid.fdroid"
    );

    private static final Set<String> NATIVE_DAEMON_NAMES = Set.of(
            "logd",
            "netd",
            "lmkd",
            "vold",
            "init",
            "ueventd",
            "servicemanager",
            "hwservicemanager",
            "vndservicemanager",
            "zygote",
            "zygote64",
            "surfaceflinger",
            "audioserver",
            "cameraserver",
            "mediaserver",
            "installd",
            "statsd",
            "adbd",
            "keystore2",
            "tombstoned"
    );

    private SafetyClassifier() {}

    /** Returns true if installerPackage is in the trusted store allowlist. */
    public static boolean isTrustedInstaller(String installerPackage) {
        return installerPackage != null && KNOWN_TRUSTED_INSTALLERS.contains(installerPackage);
    }

    /** Extracts base Android package name from a process name (strips ':subprocess'). */
    public static String extractBasePackage(String processName) {
        if (processName == null || processName.isBlank()) {
            return "";
        }
        String trimmed = processName.trim();
        int colonIdx = trimmed.indexOf(':');
        return colonIdx >= 0 ? trimmed.substring(0, colonIdx) : trimmed;
    }

    public static ProcessKind classifyKind(String processName, String basePackage, int uid, boolean isSystemApp) {
        if ("system_server".equals(processName) || "system".equals(processName)) {
            return ProcessKind.CORE_SYSTEM;
        }
        if (CORE_PROTECTED_PACKAGES.contains(basePackage)
                || basePackage.startsWith("com.android.networkstack.")
                || basePackage.startsWith("com.google.android.networkstack.")
                || basePackage.startsWith("android.process.")
                || basePackage.startsWith("com.google.process.")) {
            return ProcessKind.CORE_SYSTEM;
        }
        if (isKernelThread(processName)) {
            return ProcessKind.KERNEL;
        }
        if (isNativeDaemon(processName, basePackage, uid)) {
            return ProcessKind.NATIVE_DAEMON;
        }
        if (isSystemApp || (uid >= 0 && uid < 10000 && basePackage.contains("."))) {
            return ProcessKind.SYSTEM_APP;
        }
        if (basePackage.contains(".")) {
            return ProcessKind.USER_APP;
        }
        return ProcessKind.NATIVE_DAEMON;
    }

    public static SafetyLevel classifySafety(ProcessKind kind, String basePackage, boolean isSystemApp) {
        if (kind == ProcessKind.KERNEL
                || kind == ProcessKind.NATIVE_DAEMON
                || kind == ProcessKind.CORE_SYSTEM
                || CORE_PROTECTED_PACKAGES.contains(basePackage)
                || basePackage.startsWith("com.android.networkstack.")
                || basePackage.startsWith("com.google.android.networkstack.")
                || basePackage.startsWith("android.process.")
                || basePackage.startsWith("com.google.process.")) {
            return SafetyLevel.PROTECTED;
        }
        if (kind == ProcessKind.SYSTEM_APP || isSystemApp) {
            return SafetyLevel.WARN_BEFORE_STOP;
        }
        return SafetyLevel.STOPPABLE;
    }

    public static Set<RiskFlag> evaluateRiskFlags(
            ProcessKind kind,
            int uid,
            boolean isSystemApp,
            boolean isForeground,
            String installerPackage,
            double cpuPercent,
            double cpuUserPercent,
            double cpuKernelPercent,
            long rssKb
    ) {
        EnumSet<RiskFlag> flags = EnumSet.noneOf(RiskFlag.class);

        boolean isApp = kind == ProcessKind.USER_APP || kind == ProcessKind.SYSTEM_APP;
        if (isApp && !isForeground && cpuPercent >= HIGH_CPU_BG_THRESHOLD) {
            flags.add(RiskFlag.HIGH_CPU_BACKGROUND);
        }
        if (isApp && rssKb >= HIGH_RAM_KB_THRESHOLD) {
            flags.add(RiskFlag.HIGH_RAM);
        }
        if (kind == ProcessKind.USER_APP && !isSystemApp && uid >= 10000) {
            if (installerPackage == null || installerPackage.isBlank()
                    || "null".equalsIgnoreCase(installerPackage)
                    || !KNOWN_TRUSTED_INSTALLERS.contains(installerPackage)) {
                flags.add(RiskFlag.UNKNOWN_INSTALLER);
            }
        }
        if (isApp && cpuKernelPercent >= ELEVATED_KERNEL_TOTAL_THRESHOLD
                && cpuKernelPercent >= (cpuUserPercent * 2.0)) {
            flags.add(RiskFlag.ELEVATED_KERNEL_CPU);
        }
        return flags;
    }

    private static boolean isKernelThread(String processName) {
        if (processName == null) {
            return false;
        }
        return processName.startsWith("kworker/")
                || processName.startsWith("ksoftirqd/")
                || processName.startsWith("rcu_")
                || processName.startsWith("migration/")
                || processName.startsWith("chre_kthread")
                || processName.startsWith("irq/")
                || processName.startsWith("mmcqd/")
                || processName.endsWith("_kthread");
    }

    private static boolean isNativeDaemon(String processName, String basePackage, int uid) {
        if (NATIVE_DAEMON_NAMES.contains(processName) || NATIVE_DAEMON_NAMES.contains(basePackage)) {
            return true;
        }
        if (basePackage.startsWith("android.hardware.") || basePackage.startsWith("vendor.")
                || basePackage.startsWith("media.")
                || processName.contains("@") || basePackage.contains("@")
                || processName.endsWith(".so") || basePackage.endsWith(".so")) {
            return true;
        }
        return uid == 0 || (!basePackage.contains(".") && !basePackage.equals("system"));
    }
}
