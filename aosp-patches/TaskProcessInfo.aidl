// DRAFT — Uncompiled AOSP AIDL contract for reference / future Linux build.
// Target path in AOSP: frameworks/base/core/java/android/app/taskmanager/TaskProcessInfo.aidl
package android.app.taskmanager;

/**
 * Snapshot entry for a single running app or OS process.
 * Exposed only to callers holding android.permission.MONITOR_TASKS (signature|privileged).
 */
parcelable TaskProcessInfo {
    int pid;
    int uid;
    String processName;
    /** Owning package after tracing subprocesses and sandboxed helpers (e.g., WebView). */
    String packageName;
    String installerPackage;

    /** Cumulative CPU% over the most recent ProcessCpuTracker sampling window. */
    float cpuPercent;
    /** User-space CPU% component. */
    float cpuUserPercent;
    /** Kernel-space CPU% component. */
    float cpuKernelPercent;
    /** Total Resident Set Size in KiB (or PSS when sampled with higher detail). */
    long ramKb;
    /** Share of total device RAM (0.0 - 100.0). */
    float ramPercent;

    /** Number of active background/foreground services owned by this package. */
    int activeServiceCount;
    /** Number of scheduled JobScheduler jobs owned by this package. */
    int scheduledJobCount;
    /** Number of currently executing JobScheduler jobs owned by this package. */
    int activeJobCount;

    /** True if the process belongs to a preinstalled system package (FLAG_SYSTEM). */
    boolean isSystemApp;
    /** True if the app currently hosts a visible foreground activity or foreground service. */
    boolean isForeground;
    /** Process kind: KERNEL, NATIVE_DAEMON, CORE_SYSTEM, SYSTEM_APP, USER_APP. */
    int processKind;
    /** Safety level: PROTECTED, WARN_BEFORE_STOP, STOPPABLE. */
    int safetyLevel;
    /** Bitmask of security/performance risk flags. */
    int riskFlags;
}
