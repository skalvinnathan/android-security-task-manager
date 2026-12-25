package com.ai2th.taskmanager.core;

import com.ai2th.taskmanager.core.TaskModels.AppTaskSummary;
import com.ai2th.taskmanager.core.TaskModels.ProcessKind;
import com.ai2th.taskmanager.core.TaskModels.SafetyLevel;

/**
 * Authoritative stop-decision policy mirroring what system_server must enforce
 * in ITaskManagerService.stopPackageSafely().
 */
public final class SafeStopPolicy {
    public enum Decision {
        ALLOWED,
        NEEDS_CONFIRMATION,
        BLOCKED
    }

    public record StopCheck(Decision decision, String reason) {
        public boolean canExecute() {
            return decision != Decision.BLOCKED;
        }
    }

    private SafeStopPolicy() {}

    public static StopCheck evaluate(AppTaskSummary app) {
        if (app == null) {
            return new StopCheck(Decision.BLOCKED, "Package not currently running or not found.");
        }
        // Defense in depth: never stop root (UID 0) or system_server (UID 1000)
        // even if a process name is absent from the deny-list.
        if (app.uid() == 0 || app.uid() == 1000) {
            return new StopCheck(Decision.BLOCKED,
                    "Protected privileged UID (" + app.uid() + "). Stopping it can destabilize Android.");
        }
        if (app.safetyLevel() == SafetyLevel.PROTECTED
                || app.kind() == ProcessKind.CORE_SYSTEM
                || app.kind() == ProcessKind.KERNEL
                || app.kind() == ProcessKind.NATIVE_DAEMON) {
            return new StopCheck(Decision.BLOCKED,
                    "Protected OS component (" + app.kind() + "). Stopping it can destabilize Android.");
        }
        if (app.safetyLevel() == SafetyLevel.WARN_BEFORE_STOP || app.isSystemApp()) {
            return new StopCheck(Decision.NEEDS_CONFIRMATION,
                    "Preinstalled/system app. Stopping it may affect device features until relaunched.");
        }
        if (app.isForeground()) {
            return new StopCheck(Decision.NEEDS_CONFIRMATION,
                    "App currently appears active in the foreground.");
        }
        return new StopCheck(Decision.ALLOWED,
                "User app with " + app.processCount() + " process(es), "
                        + app.activeServices().size() + " active service(s), and "
                        + app.scheduledJobs().size() + " scheduled job(s).");
    }
}
