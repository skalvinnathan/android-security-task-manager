// DRAFT — Uncompiled AOSP system_server implementation reference.
// Target path in AOSP:
//   frameworks/base/services/core/java/com/android/server/taskmanager/TaskManagerService.java
//
// NOTE: Must be compiled with Soong (`m services`) and verified with `atest`
//       and Cuttlefish on a Linux AOSP checkout before uploading to Gerrit.
package com.android.server.taskmanager;

import android.Manifest;
import android.annotation.NonNull;
import android.app.ActivityManager;
import android.app.ActivityManager.RunningAppProcessInfo;
import android.app.ActivityManager.RunningServiceInfo;
import android.app.ActivityManagerInternal;
import android.app.AppOpsManager;
import android.app.admin.DevicePolicyManager;
import android.app.usage.NetworkStats;
import android.app.usage.NetworkStatsManager;
import android.app.taskmanager.ITaskManagerService;
import android.app.taskmanager.TaskProcessInfo;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.InstallSourceInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Binder;
import android.os.Debug;
import android.os.Process;
import android.os.SystemClock;
import android.os.UserHandle;
import android.provider.Settings;
import android.util.Slog;

import com.android.internal.annotations.GuardedBy;
import com.android.internal.annotations.VisibleForTesting;
import com.android.internal.os.ProcessCpuTracker;
import com.android.internal.util.DumpUtils;
import com.android.server.LocalServices;
import com.android.server.SystemService;
import com.android.server.job.JobSchedulerInternal;

import java.io.FileDescriptor;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Privileged system service backing Android's native Security Task Manager.
 * Runs inside system_server and exposes read-only telemetry only to
 * signature|privileged callers holding {@code android.permission.MONITOR_TASKS}.
 */
public final class TaskManagerService extends SystemService {
    private static final String TAG = "TaskManagerService";
    static final String PERMISSION_MONITOR_TASKS = "android.permission.MONITOR_TASKS";
    private static final long MIN_SAMPLE_INTERVAL_MS = 1_500L;
    private static final int MAX_RUNNING_SERVICES = 200;

    // Safety levels (mirrors core TaskModels.SafetyLevel)
    public static final int SAFETY_PROTECTED = 0;
    public static final int SAFETY_WARN_BEFORE_STOP = 1;
    public static final int SAFETY_STOPPABLE = 2;

    // Process kinds (mirrors core TaskModels.ProcessKind)
    public static final int KIND_KERNEL = 0;
    public static final int KIND_NATIVE_DAEMON = 1;
    public static final int KIND_CORE_SYSTEM = 2;
    public static final int KIND_SYSTEM_APP = 3;
    public static final int KIND_USER_APP = 4;

    // Risk flag bitmask (mirrors core TaskModels.RiskFlag)
    public static final int RISK_HIGH_CPU_BACKGROUND = 1 << 0;
    public static final int RISK_HIGH_RAM = 1 << 1;
    public static final int RISK_UNKNOWN_INSTALLER = 1 << 2;
    public static final int RISK_ELEVATED_KERNEL_CPU = 1 << 3;
    public static final int RISK_MANY_BACKGROUND_JOBS = 1 << 4;
    public static final int RISK_ACCESSIBILITY_ACTIVE = 1 << 5;
    public static final int RISK_NOTIFICATION_LISTENER_ACTIVE = 1 << 6;
    public static final int RISK_DEVICE_ADMIN_ACTIVE = 1 << 7;
    public static final int RISK_OVERLAY_ALLOWED = 1 << 8;
    public static final int RISK_SENSITIVE_APPOPS = 1 << 9;
    public static final int RISK_CAN_INSTALL_APPS = 1 << 10;
    public static final int RISK_INSTALLED_OTHER_APPS = 1 << 11;
    public static final int RISK_ORPHANED_INSTALLER = 1 << 12;

    private static final float HIGH_CPU_BG_THRESHOLD = 5.0f;
    private static final long HIGH_RAM_KB_THRESHOLD = 250L * 1024L;

    // In production AOSP, move to an OEM-overlayable string-array resource:
    //   R.array.config_trustedTaskInstallers
    private static final Set<String> TRUSTED_INSTALLERS = Set.of(
            "com.android.vending",
            "com.google.android.packageinstaller",
            "org.fdroid.fdroid"
    );

    private static final Set<String> CORE_PROTECTED_PACKAGES = Set.of(
            "android",
            "system",
            "system_server",
            "com.android.systemui",
            "com.android.phone",
            "com.android.settings",
            "com.android.shell",
            "com.android.permissioncontroller",
            "com.google.android.permissioncontroller",
            "com.android.packageinstaller",
            "com.google.android.packageinstaller",
            "com.android.providers.settings",
            "com.android.providers.telephony",
            "com.android.providers.contacts",
            "com.android.providers.media",
            "com.android.providers.media.module",
            "com.google.android.providers.media.module",
            "com.android.networkstack",
            "com.android.networkstack.process",
            "com.google.android.networkstack",
            "com.google.android.networkstack.tethering",
            "com.android.server.telecom",
            "com.android.dialer",
            "com.google.android.dialer",
            "com.android.cellbroadcastreceiver",
            "com.google.android.cellbroadcastreceiver",
            "com.android.bluetooth",
            "com.android.nfc",
            "com.android.se",
            "com.android.keychain",
            "com.android.ims",
            "com.google.android.ims",
            "com.android.emergency",
            "com.android.ext.services",
            "com.google.android.ext.services"
    );

    private final Context mContext;
    private final Object mLock = new Object();

    @GuardedBy("mLock")
    private final ProcessCpuTracker mCpuTracker = new ProcessCpuTracker(false);
    @GuardedBy("mLock")
    private long mLastSampleUptimeMs = 0L;

    private ActivityManager mActivityManager;
    @SuppressWarnings("unused")
    private ActivityManagerInternal mAmInternal;
    @SuppressWarnings("unused")
    private JobSchedulerInternal mJobInternal;
    private PackageManager mPackageManager;
    private AppOpsManager mAppOpsManager;
    private DevicePolicyManager mDevicePolicyManager;
    private NetworkStatsManager mNetworkStatsManager;

    private final IBinderService mBinder = new IBinderService();

    public TaskManagerService(@NonNull Context context) {
        super(context);
        mContext = context;
    }

    @Override
    public void onStart() {
        mActivityManager = mContext.getSystemService(ActivityManager.class);
        mPackageManager = mContext.getPackageManager();
        mAppOpsManager = mContext.getSystemService(AppOpsManager.class);
        mDevicePolicyManager = mContext.getSystemService(DevicePolicyManager.class);
        mNetworkStatsManager = mContext.getSystemService(NetworkStatsManager.class);
        mAmInternal = LocalServices.getService(ActivityManagerInternal.class);
        mJobInternal = LocalServices.getService(JobSchedulerInternal.class);
        publishBinderService("taskmanager", mBinder);
    }

    @VisibleForTesting
    IBinderService getBinderServiceForTest() {
        return mBinder;
    }

    private void enforceMonitorPermission() {
        mContext.enforceCallingOrSelfPermission(
                PERMISSION_MONITOR_TASKS,
                "Caller must hold signature|privileged permission " + PERMISSION_MONITOR_TASKS);
    }

    private void enforceStopPermission() {
        enforceMonitorPermission();
        mContext.enforceCallingOrSelfPermission(
                Manifest.permission.FORCE_STOP_PACKAGES,
                "Caller must hold FORCE_STOP_PACKAGES");
    }

    private void enforceUserAccess(int targetUserId) {
        final int callingUid = Binder.getCallingUid();
        final int callingUser = UserHandle.getUserId(callingUid);
        if (targetUserId != callingUser) {
            mContext.enforceCallingOrSelfPermission(
                    Manifest.permission.INTERACT_ACROSS_USERS_FULL,
                    "Cross-user task access requires INTERACT_ACROSS_USERS_FULL");
        }
    }

    private record CpuSlice(float total, float user, float kernel) {}

    private final class IBinderService extends ITaskManagerService.Stub {
        @Override
        public List<TaskProcessInfo> getSnapshot(int userId, boolean includeSystemInternals) {
            enforceMonitorPermission();
            enforceUserAccess(userId);
            final long token = Binder.clearCallingIdentity();
            try {
                return buildSnapshotLocked(userId, includeSystemInternals);
            } finally {
                Binder.restoreCallingIdentity(token);
            }
        }

        @Override
        public List<String> tracePackageActivity(String packageName, int userId) {
            enforceMonitorPermission();
            enforceUserAccess(userId);
            if (packageName == null || packageName.isBlank()) {
                return Collections.emptyList();
            }
            final int effectiveUser = userId == UserHandle.USER_ALL ? UserHandle.USER_SYSTEM : userId;
            final long token = Binder.clearCallingIdentity();
            try {
                List<String> lines = new ArrayList<>();
                lines.add("package=" + packageName + " user=" + userId);

                final String installer = resolveInstallerPackage(packageName);
                lines.add("installer=" + (installer != null ? installer : "none/unknown"));

                List<RunningAppProcessInfo> running = mActivityManager.getRunningAppProcesses();
                if (running != null) {
                    for (RunningAppProcessInfo p : running) {
                        if (containsPackage(p.pkgList, packageName)
                                && (userId == UserHandle.USER_ALL || UserHandle.getUserId(p.uid) == userId)) {
                            lines.add("process pid=" + p.pid + " uid=" + p.uid + " name=" + p.processName);
                        }
                    }
                }

                List<RunningServiceInfo> services = mActivityManager.getRunningServices(MAX_RUNNING_SERVICES);
                if (services != null) {
                    for (RunningServiceInfo s : services) {
                        if (s.service != null && packageName.equals(s.service.getPackageName())) {
                            lines.add("service fg=" + s.foreground + " pid=" + s.pid
                                    + " component=" + s.service.flattenToShortString());
                        }
                    }
                }

                InstalledPackageIndex pkgIndex = buildInstalledPackageIndex(effectiveUser);
                Set<String> children = pkgIndex.childrenByInstaller().getOrDefault(packageName, Set.of());
                if (!children.isEmpty()) {
                    lines.add("installedChildren=" + String.join(",", children));
                }
                return lines;
            } finally {
                Binder.restoreCallingIdentity(token);
            }
        }

        @Override
        public boolean stopPackageSafely(String packageName, int userId) {
            enforceStopPermission();
            enforceUserAccess(userId);
            if (packageName == null || packageName.isBlank() || userId == UserHandle.USER_ALL) {
                return false;
            }
            if (isProtectedPackage(packageName)) {
                Slog.w(TAG, "Blocked safe-stop attempt on protected package: " + packageName);
                return false;
            }
            final long token = Binder.clearCallingIdentity();
            try {
                final ApplicationInfo info = mPackageManager.getApplicationInfoAsUser(
                        packageName, 0, userId);
                if (info.uid == Process.ROOT_UID || info.uid == Process.SYSTEM_UID) {
                    Slog.w(TAG, "Blocked safe-stop attempt on privileged UID " + info.uid);
                    return false;
                }
                // Matches SystemUI FgsManagerController.kt stop path.
                mActivityManager.stopAppForUser(packageName, userId);
                return true;
            } catch (PackageManager.NameNotFoundException e) {
                return false;
            } finally {
                Binder.restoreCallingIdentity(token);
            }
        }

        @Override
        protected void dump(@NonNull FileDescriptor fd, @NonNull PrintWriter pw, String[] args) {
            if (!DumpUtils.checkDumpPermission(mContext, TAG, pw)) {
                return;
            }
            pw.println("TaskManagerService (native security task manager)");
            pw.println("Protected package count: " + CORE_PROTECTED_PACKAGES.size());
            pw.println("Min sample interval (ms): " + MIN_SAMPLE_INTERVAL_MS);
        }
    }

    private List<TaskProcessInfo> buildSnapshotLocked(int userId, boolean includeSystemInternals) {
        final Map<Integer, CpuSlice> cpuByPid = sampleCpuByPid();
        final ActivityManager.MemoryInfo totalMem = new ActivityManager.MemoryInfo();
        mActivityManager.getMemoryInfo(totalMem);
        final long totalRamKb = Math.max(1L, totalMem.totalMem / 1024L);

        final int settingsUser = userId == UserHandle.USER_ALL ? UserHandle.USER_SYSTEM : userId;
        final Set<String> a11yPkgs = readEnabledComponentPackages(
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES, settingsUser);
        final Set<String> notifPkgs = readEnabledComponentPackages(
                Settings.Secure.ENABLED_NOTIFICATION_LISTENERS, settingsUser);
        final Set<String> adminPkgs = readActiveDeviceAdmins();
        final Map<Integer, long[]> netByUid = queryRecentUidNetworkBytes();
        final InstalledPackageIndex pkgIndex = buildInstalledPackageIndex(settingsUser);
        final Map<String, Set<String>> lineage = pkgIndex.childrenByInstaller();
        final Set<String> installedPkgs = pkgIndex.installedPackages();

        final Map<String, Integer> serviceCountByPkg = new HashMap<>();
        List<RunningServiceInfo> services = mActivityManager.getRunningServices(MAX_RUNNING_SERVICES);
        if (services != null) {
            for (RunningServiceInfo s : services) {
                if (s.service != null) {
                    serviceCountByPkg.merge(s.service.getPackageName(), 1, Integer::sum);
                }
            }
        }

        final List<RunningAppProcessInfo> running = mActivityManager.getRunningAppProcesses();
        if (running == null || running.isEmpty()) {
            return Collections.emptyList();
        }

        final int[] pids = new int[running.size()];
        for (int i = 0; i < running.size(); i++) {
            pids[i] = running.get(i).pid;
        }
        final Debug.MemoryInfo[] memInfos = mActivityManager.getProcessMemoryInfo(pids);

        final List<TaskProcessInfo> out = new ArrayList<>(running.size());
        for (int i = 0; i < running.size(); i++) {
            final RunningAppProcessInfo proc = running.get(i);
            final int procUser = UserHandle.getUserId(proc.uid);
            if (userId != UserHandle.USER_ALL && procUser != userId) {
                continue;
            }
            // Authoritative package resolution via RunningAppProcessInfo.pkgList.
            final String pkg = (proc.pkgList != null && proc.pkgList.length > 0)
                    ? proc.pkgList[0] : proc.processName;
            final boolean isProtected = isProtectedPackage(pkg)
                    || proc.uid == Process.ROOT_UID
                    || proc.uid == Process.SYSTEM_UID;
            if (!includeSystemInternals && isProtected && !pkg.contains(".")) {
                continue;
            }

            CpuSlice cpu = cpuByPid.getOrDefault(proc.pid, new CpuSlice(0f, 0f, 0f));
            long ramKb = memInfos[i] != null ? memInfos[i].getTotalPss() : 0L;
            String installer = pkgIndex.installerByPackage().getOrDefault(pkg, resolveInstallerPackage(pkg));
            boolean installerInstalled = installer != null && installedPkgs.contains(installer);
            int childCount = lineage.getOrDefault(pkg, Set.of()).size();
            boolean isSystem = isSystemPackage(pkg, procUser);
            boolean isFg = proc.importance <= RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE;

            int kind = isProtected ? KIND_CORE_SYSTEM : (isSystem ? KIND_SYSTEM_APP : KIND_USER_APP);
            int safety = isProtected ? SAFETY_PROTECTED : (isSystem ? SAFETY_WARN_BEFORE_STOP : SAFETY_STOPPABLE);

            int flags = 0;
            if (!isProtected && !isFg && cpu.total() >= HIGH_CPU_BG_THRESHOLD) flags |= RISK_HIGH_CPU_BACKGROUND;
            if (!isProtected && ramKb >= HIGH_RAM_KB_THRESHOLD) flags |= RISK_HIGH_RAM;
            if (kind == KIND_USER_APP && !isSystem && !TRUSTED_INSTALLERS.contains(installer)) {
                flags |= RISK_UNKNOWN_INSTALLER;
            }
            if (!isProtected && cpu.kernel() >= 2.0f && cpu.kernel() >= cpu.user() * 2.0f) {
                flags |= RISK_ELEVATED_KERNEL_CPU;
            }
            if (a11yPkgs.contains(pkg)) flags |= RISK_ACCESSIBILITY_ACTIVE;
            if (notifPkgs.contains(pkg)) flags |= RISK_NOTIFICATION_LISTENER_ACTIVE;
            if (adminPkgs.contains(pkg)) flags |= RISK_DEVICE_ADMIN_ACTIVE;
            if (isOpAllowed(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, proc.uid, pkg)) flags |= RISK_OVERLAY_ALLOWED;
            if (isOpAllowed(AppOpsManager.OPSTR_REQUEST_INSTALL_PACKAGES, proc.uid, pkg)) flags |= RISK_CAN_INSTALL_APPS;
            if (isOpAllowed(AppOpsManager.OPSTR_CAMERA, proc.uid, pkg)
                    || isOpAllowed(AppOpsManager.OPSTR_RECORD_AUDIO, proc.uid, pkg)
                    || isOpAllowed(AppOpsManager.OPSTR_READ_SMS, proc.uid, pkg)) {
                flags |= RISK_SENSITIVE_APPOPS;
            }
            if (!TRUSTED_INSTALLERS.contains(pkg) && childCount > 0) flags |= RISK_INSTALLED_OTHER_APPS;
            if (kind == KIND_USER_APP && !isSystem && installer != null
                    && !TRUSTED_INSTALLERS.contains(installer) && !installerInstalled) {
                flags |= RISK_ORPHANED_INSTALLER;
            }

            TaskProcessInfo info = new TaskProcessInfo();
            info.pid = proc.pid;
            info.uid = proc.uid;
            info.userId = procUser;
            info.processName = proc.processName;
            info.packageName = pkg;
            info.installerPackage = installer;
            info.installerStillInstalled = installerInstalled;
            info.installedChildCount = childCount;
            info.cpuPercent = cpu.total();
            info.cpuUserPercent = cpu.user();
            info.cpuKernelPercent = cpu.kernel();
            info.ramKb = ramKb;
            info.ramPercent = (100f * ramKb) / totalRamKb;
            long[] rxTx = netByUid.get(proc.uid);
            info.netRxBytes = rxTx != null ? rxTx[0] : 0L;
            info.netTxBytes = rxTx != null ? rxTx[1] : 0L;
            info.activeServiceCount = serviceCountByPkg.getOrDefault(pkg, 0);
            info.isSystemApp = isSystem;
            info.isForeground = isFg;
            info.processKind = kind;
            info.safetyLevel = safety;
            info.riskFlags = flags;
            info.riskScore = computeRiskScore(isProtected, isSystem, flags);
            out.add(info);
        }
        return out;
    }

    private Map<Integer, CpuSlice> sampleCpuByPid() {
        final Map<Integer, CpuSlice> cpuByPid = new HashMap<>();
        synchronized (mLock) {
            final long now = SystemClock.uptimeMillis();
            if (mLastSampleUptimeMs == 0L || (now - mLastSampleUptimeMs) >= MIN_SAMPLE_INTERVAL_MS) {
                mCpuTracker.update();
                mLastSampleUptimeMs = now;
            }
            final int totalTime = Math.max(1,
                    mCpuTracker.getLastUserTime() + mCpuTracker.getLastSystemTime()
                            + mCpuTracker.getLastIoWaitTime() + mCpuTracker.getLastIrqTime()
                            + mCpuTracker.getLastSoftIrqTime() + mCpuTracker.getLastIdleTime());
            final int count = mCpuTracker.countStats();
            for (int i = 0; i < count; i++) {
                ProcessCpuTracker.Stats st = mCpuTracker.getStats(i);
                if (st != null && st.working) {
                    float user = (100f * st.rel_utime) / totalTime;
                    float kernel = (100f * st.rel_stime) / totalTime;
                    cpuByPid.put(st.pid, new CpuSlice(user + kernel, user, kernel));
                }
            }
        }
        return cpuByPid;
    }

    @VisibleForTesting
    static int computeRiskScore(boolean isProtected, boolean isSystem, int flags) {
        if (isProtected) return 0;
        int score = 0;
        if ((flags & RISK_UNKNOWN_INSTALLER) != 0) score += 20;
        if ((flags & RISK_ACCESSIBILITY_ACTIVE) != 0) score += isSystem ? 5 : 30;
        if ((flags & RISK_NOTIFICATION_LISTENER_ACTIVE) != 0) score += isSystem ? 5 : 22;
        if ((flags & RISK_DEVICE_ADMIN_ACTIVE) != 0) score += isSystem ? 5 : 25;
        if ((flags & RISK_OVERLAY_ALLOWED) != 0) score += isSystem ? 2 : 12;
        if ((flags & RISK_CAN_INSTALL_APPS) != 0) score += isSystem ? 2 : 12;
        if ((flags & RISK_INSTALLED_OTHER_APPS) != 0) score += isSystem ? 4 : 20;
        if ((flags & RISK_ORPHANED_INSTALLER) != 0) score += 18;
        if ((flags & RISK_HIGH_CPU_BACKGROUND) != 0) score += 18;
        if ((flags & RISK_ELEVATED_KERNEL_CPU) != 0) score += 10;
        if ((flags & RISK_SENSITIVE_APPOPS) != 0 && !isSystem) score += 8;
        if ((flags & RISK_HIGH_RAM) != 0) score += isSystem ? 2 : 5;
        if (!isSystem && (flags & RISK_UNKNOWN_INSTALLER) != 0
                && (flags & (RISK_ACCESSIBILITY_ACTIVE | RISK_NOTIFICATION_LISTENER_ACTIVE | RISK_DEVICE_ADMIN_ACTIVE)) != 0) {
            score += 20;
        }
        if (!isSystem && (flags & RISK_CAN_INSTALL_APPS) != 0
                && (flags & (RISK_UNKNOWN_INSTALLER | RISK_INSTALLED_OTHER_APPS | RISK_ACCESSIBILITY_ACTIVE | RISK_DEVICE_ADMIN_ACTIVE)) != 0) {
            score += 20;
        }
        return Math.min(100, score);
    }

    /** Sums last 24h Wi-Fi + Cellular Rx/Tx bytes per UID via NetworkStatsManager. */
    private Map<Integer, long[]> queryRecentUidNetworkBytes() {
        final Map<Integer, long[]> out = new HashMap<>();
        if (mNetworkStatsManager == null) {
            return out;
        }
        final long end = System.currentTimeMillis();
        final long start = end - 86_400_000L;
        final NetworkStats.Bucket bucket = new NetworkStats.Bucket();
        for (int netType : new int[] {
                android.net.ConnectivityManager.TYPE_WIFI,
                android.net.ConnectivityManager.TYPE_MOBILE }) {
            try (NetworkStats stats = mNetworkStatsManager.querySummary(netType, null, start, end)) {
                while (stats != null && stats.hasNextBucket()) {
                    stats.getNextBucket(bucket);
                    long[] acc = out.computeIfAbsent(bucket.getUid(), ignored -> new long[2]);
                    acc[0] += bucket.getRxBytes();
                    acc[1] += bucket.getTxBytes();
                }
            } catch (RuntimeException | android.os.RemoteException ignored) {
                // Skip unavailable transport gracefully (e.g., Wi-Fi-only device).
            }
        }
        return out;
    }

    private boolean isOpAllowed(String opStr, int uid, String pkg) {
        if (mAppOpsManager == null) return false;
        try {
            return mAppOpsManager.unsafeCheckOpNoThrow(opStr, uid, pkg) == AppOpsManager.MODE_ALLOWED;
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private record InstalledPackageIndex(
            Set<String> installedPackages,
            Map<String, String> installerByPackage,
            Map<String, Set<String>> childrenByInstaller
    ) {}

    private InstalledPackageIndex buildInstalledPackageIndex(int userId) {
        Set<String> installedSet = new HashSet<>();
        Map<String, String> installerMap = new HashMap<>();
        Map<String, Set<String>> children = new HashMap<>();
        List<PackageInfo> installed = mPackageManager.getInstalledPackagesAsUser(0, userId);
        if (installed != null) {
            for (PackageInfo pi : installed) {
                installedSet.add(pi.packageName);
                String installer = resolveInstallerPackage(pi.packageName);
                if (installer != null && !installer.isBlank()) {
                    installerMap.put(pi.packageName, installer);
                    children.computeIfAbsent(installer, ignored -> new TreeSet<>()).add(pi.packageName);
                }
            }
        }
        return new InstalledPackageIndex(installedSet, installerMap, children);
    }

    @VisibleForTesting
    static boolean isProtectedPackage(String pkg) {
        return CORE_PROTECTED_PACKAGES.contains(pkg)
                || pkg.startsWith("com.android.networkstack.")
                || pkg.startsWith("com.google.android.networkstack.")
                || pkg.startsWith("android.process.")
                || pkg.startsWith("com.google.process.");
    }

    private boolean isSystemPackage(String pkg, int userId) {
        try {
            ApplicationInfo ai = mPackageManager.getApplicationInfoAsUser(pkg, 0, userId);
            return (ai.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    private String resolveInstallerPackage(String pkg) {
        try {
            InstallSourceInfo src = mPackageManager.getInstallSourceInfo(pkg);
            return src.getInstallingPackageName();
        } catch (PackageManager.NameNotFoundException | IllegalArgumentException e) {
            return null;
        }
    }

    private Set<String> readEnabledComponentPackages(String secureKey, int userId) {
        final Set<String> result = new HashSet<>();
        final String raw = Settings.Secure.getStringForUser(
                mContext.getContentResolver(), secureKey, userId);
        if (raw == null || raw.isBlank()) {
            return result;
        }
        for (String entry : raw.split(":")) {
            ComponentName cn = ComponentName.unflattenFromString(entry.trim());
            if (cn != null) {
                result.add(cn.getPackageName());
            }
        }
        return result;
    }

    private Set<String> readActiveDeviceAdmins() {
        final Set<String> result = new HashSet<>();
        if (mDevicePolicyManager == null) {
            return result;
        }
        List<ComponentName> admins = mDevicePolicyManager.getActiveAdmins();
        if (admins != null) {
            for (ComponentName admin : admins) {
                result.add(admin.getPackageName());
            }
        }
        return result;
    }

    private static boolean containsPackage(String[] pkgList, String target) {
        if (pkgList == null) {
            return false;
        }
        for (String p : pkgList) {
            if (target.equals(p)) {
                return true;
            }
        }
        return false;
    }
}
