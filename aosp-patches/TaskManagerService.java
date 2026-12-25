// DRAFT — Uncompiled AOSP system_server implementation reference.
// Target path in AOSP:
//   frameworks/base/services/core/java/com/android/server/taskmanager/TaskManagerService.java
//
// NOTE: Must be compiled with Soong (`m services`) and verified with `atest`
//       and Cuttlefish on a Linux AOSP checkout before uploading to Gerrit.
//
// Design highlights:
//   - Zero continuous background polling: samples ProcessCpuTracker strictly on demand.
//   - Uses RunningAppProcessInfo.pkgList + UID (fixes Mainline/custom process names
//     such as com.android.networkstack.process and com.miui.securitycenter.remote).
//   - Reuses ActivityManager.stopAppForUser(packageName, userId), matching SystemUI's
//     FgsManagerController.kt.
//   - Enforces android.permission.MONITOR_TASKS (signature|privileged) on reads
//     and FORCE_STOP_PACKAGES + UID 0/1000 + core deny-list on stops.
package com.android.server.taskmanager;

import android.Manifest;
import android.annotation.NonNull;
import android.app.ActivityManager;
import android.app.ActivityManager.RunningAppProcessInfo;
import android.app.ActivityManagerInternal;
import android.app.AppOpsManager;
import android.app.admin.DevicePolicyManager;
import android.app.taskmanager.ITaskManagerService;
import android.app.taskmanager.TaskProcessInfo;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.InstallSourceInfo;
import android.content.pm.PackageManager;
import android.os.Binder;
import android.os.Debug;
import android.os.Process;
import android.os.SystemClock;
import android.os.UserHandle;
import android.provider.Settings;
import android.util.Slog;

import com.android.internal.annotations.GuardedBy;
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

/**
 * Privileged system service backing Android's native Security Task Manager.
 * Runs inside system_server and exposes read-only telemetry only to
 * signature|privileged callers holding {@code android.permission.MONITOR_TASKS}.
 */
public final class TaskManagerService extends SystemService {
    private static final String TAG = "TaskManagerService";
    private static final String PERMISSION_MONITOR_TASKS = "android.permission.MONITOR_TASKS";
    private static final long MIN_SAMPLE_INTERVAL_MS = 1_500L;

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
    private ActivityManagerInternal mAmInternal;
    private JobSchedulerInternal mJobInternal;
    private PackageManager mPackageManager;
    private AppOpsManager mAppOpsManager;
    private DevicePolicyManager mDevicePolicyManager;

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
        mAmInternal = LocalServices.getService(ActivityManagerInternal.class);
        mJobInternal = LocalServices.getService(JobSchedulerInternal.class);
        publishBinderService("taskmanager", mBinder);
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
        if (targetUserId != callingUser && targetUserId != UserHandle.USER_ALL) {
            mContext.enforceCallingOrSelfPermission(
                    Manifest.permission.INTERACT_ACROSS_USERS_FULL,
                    "Cross-user task access requires INTERACT_ACROSS_USERS_FULL");
        }
    }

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
            final long token = Binder.clearCallingIdentity();
            try {
                List<String> lines = new ArrayList<>();
                lines.add("package=" + packageName + " user=" + userId);
                List<RunningAppProcessInfo> running = mActivityManager.getRunningAppProcesses();
                if (running != null) {
                    for (RunningAppProcessInfo p : running) {
                        if (containsPackage(p.pkgList, packageName)
                                && (userId == UserHandle.USER_ALL || UserHandle.getUserId(p.uid) == userId)) {
                            lines.add("process pid=" + p.pid + " uid=" + p.uid + " name=" + p.processName);
                        }
                    }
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
            if (packageName == null || packageName.isBlank()) {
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
        }
    }

    private List<TaskProcessInfo> buildSnapshotLocked(int userId, boolean includeSystemInternals) {
        final Map<Integer, Float> cpuByPid = new HashMap<>();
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
                    float pct = (100f * (st.rel_utime + st.rel_stime)) / totalTime;
                    cpuByPid.put(st.pid, pct);
                }
            }
        }

        final Set<String> a11yPkgs = readEnabledComponentPackages(
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES, userId);
        final Set<String> notifPkgs = readEnabledComponentPackages(
                Settings.Secure.ENABLED_NOTIFICATION_LISTENERS, userId);
        final Set<String> adminPkgs = readActiveDeviceAdmins();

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
            if (userId != UserHandle.USER_ALL && UserHandle.getUserId(proc.uid) != userId) {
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

            TaskProcessInfo info = new TaskProcessInfo();
            info.pid = proc.pid;
            info.uid = proc.uid;
            info.processName = proc.processName;
            info.packageName = pkg;
            info.cpuPercent = cpuByPid.getOrDefault(proc.pid, 0f);
            info.ramKb = memInfos[i] != null ? memInfos[i].getTotalPss() : 0L;
            info.installerPackage = resolveInstallerPackage(pkg);
            info.isSystemApp = isSystemPackage(pkg, userId);
            info.isForeground = proc.importance <= RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE;
            info.safetyLevel = isProtected ? 0 /* PROTECTED */ : (info.isSystemApp ? 1 /* WARN */ : 2 /* STOPPABLE */);
            // Risk bitmask mirrors RiskScorer / TaskModels.RiskFlag in core/.
            int flags = 0;
            if (a11yPkgs.contains(pkg)) flags |= (1 << 5);
            if (notifPkgs.contains(pkg)) flags |= (1 << 6);
            if (adminPkgs.contains(pkg)) flags |= (1 << 7);
            info.riskFlags = flags;
            out.add(info);
        }
        return out;
    }

    private boolean isProtectedPackage(String pkg) {
        return CORE_PROTECTED_PACKAGES.contains(pkg)
                || pkg.startsWith("com.android.networkstack.")
                || pkg.startsWith("com.google.android.networkstack.");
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
