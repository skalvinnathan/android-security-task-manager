// DRAFT — Uncompiled AOSP AIDL contract for reference / future Linux build.
// Target path in AOSP: frameworks/base/core/java/android/app/taskmanager/ITaskManagerService.aidl
//
// Alignment with existing AOSP:
//   - Reuses ActivityManager.stopAppForUser(packageName, userId) (same API used by
//     packages/SystemUI/src/com/android/systemui/qs/FgsManagerController.kt).
//   - Reuses ProcessCpuTracker, ActivityManagerInternal, JobSchedulerInternal, and
//     RunningAppProcessInfo.pkgList inside system_server.
//   - Requires new narrow signature|privileged permission android.permission.MONITOR_TASKS
//     (safer than granting android.permission.DUMP, which is signature|privileged|development).
//   - Stop actions additionally enforce FORCE_STOP_PACKAGES + server-side deny-list & UID checks.
package android.app.taskmanager;

import android.app.taskmanager.TaskProcessInfo;

/**
 * System service interface hosted inside system_server.
 *
 * {@hide}
 */
interface ITaskManagerService {
    /**
     * Captures a fresh snapshot of active processes (CPU delta + memory +
     * active services + JobScheduler job counts + security metadata).
     * Intended to be polled ONLY while the Task Manager UI is visible.
     */
    List<TaskProcessInfo> getSnapshot(int userId, boolean includeSystemInternals);

    /**
     * Returns detailed attribution for a single package: subprocesses (including
     * sandboxed WebView helpers hosted on its behalf), active services, and
     * redacted JobScheduler job components so users can trace hidden jobs back
     * to the owning app.
     */
    List<String> tracePackageActivity(String packageName, int userId);

    /**
     * Safely stops a package via ActivityManager.stopAppForUser() after verifying
     * server-side safety rules (blocks UID 0, UID 1000, kernel/native daemons,
     * CORE_SYSTEM / Mainline packages).
     * Returns true if stop was executed, false if blocked.
     */
    boolean stopPackageSafely(String packageName, int userId);
}
