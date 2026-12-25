package com.ai2th.taskmanager.core;

import com.ai2th.taskmanager.core.TaskModels.ProcessKind;
import com.ai2th.taskmanager.core.TaskModels.RiskAssessment;
import com.ai2th.taskmanager.core.TaskModels.RiskFlag;
import com.ai2th.taskmanager.core.TaskModels.RiskSeverity;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Explainable 0–100 threat/risk scoring engine combining resource telemetry with
 * Android security abuse vectors (Accessibility, Notification Listener, Device Admin,
 * Overlays, WakeLocks, Alarm wakeups, and unknown installer origin).
 */
public final class RiskScorer {
    private RiskScorer() {}

    public static RiskAssessment score(ProcessKind kind, boolean isSystemApp, Set<RiskFlag> flags) {
        if (kind == ProcessKind.KERNEL || kind == ProcessKind.NATIVE_DAEMON || kind == ProcessKind.CORE_SYSTEM) {
            return new RiskAssessment(0, RiskSeverity.CLEAN, List.of());
        }
        int score = 0;
        List<String> reasons = new ArrayList<>();

        if (flags.contains(RiskFlag.UNKNOWN_INSTALLER)) {
            score += 20;
            reasons.add("+20 non-system app without recognized store installer");
        }
        if (flags.contains(RiskFlag.ACCESSIBILITY_SERVICE_ACTIVE)) {
            int pts = isSystemApp ? 5 : 30;
            score += pts;
            reasons.add("+" + pts + " active Accessibility Service (screen read/input control)");
        }
        if (flags.contains(RiskFlag.NOTIFICATION_LISTENER_ACTIVE)) {
            int pts = isSystemApp ? 5 : 22;
            score += pts;
            reasons.add("+" + pts + " Notification Listener active (can read OTPs/messages)");
        }
        if (flags.contains(RiskFlag.DEVICE_ADMIN_ACTIVE)) {
            int pts = isSystemApp ? 5 : 25;
            score += pts;
            reasons.add("+" + pts + " Device Admin active (can block uninstall)");
        }
        if (flags.contains(RiskFlag.OVERLAY_ALLOWED)) {
            int pts = isSystemApp ? 2 : 12;
            score += pts;
            reasons.add("+" + pts + " overlay (SYSTEM_ALERT_WINDOW) allowed");
        }
        if (flags.contains(RiskFlag.HIGH_CPU_BACKGROUND)) {
            score += 18;
            reasons.add("+18 elevated background CPU usage");
        }
        if (flags.contains(RiskFlag.ELEVATED_KERNEL_CPU)) {
            score += 10;
            reasons.add("+10 disproportionate kernel-mode CPU");
        }
        if (flags.contains(RiskFlag.HOLDING_WAKELOCK)) {
            int pts = isSystemApp ? 2 : 10;
            score += pts;
            reasons.add("+" + pts + " holding CPU WakeLock");
        }
        if (flags.contains(RiskFlag.EXCESSIVE_WAKEUP_ALARMS)) {
            int pts = isSystemApp ? 3 : 12;
            score += pts;
            reasons.add("+" + pts + " excessive wakeup/pending alarms");
        }
        if (flags.contains(RiskFlag.SENSITIVE_APPOPS_GRANTED)) {
            score += 8;
            reasons.add("+8 sensitive AppOps granted (camera/mic/SMS)");
        }
        if (flags.contains(RiskFlag.CAN_INSTALL_APPS)) {
            int pts = isSystemApp ? 2 : 12;
            score += pts;
            reasons.add("+" + pts + " allowed to install other APKs (REQUEST_INSTALL_PACKAGES)");
        }
        if (flags.contains(RiskFlag.INSTALLED_OTHER_APPS)) {
            int pts = isSystemApp ? 4 : 20;
            score += pts;
            reasons.add("+" + pts + " non-store app installed other package(s) on this device");
        }
        if (flags.contains(RiskFlag.ORPHANED_INSTALLER)) {
            score += 18;
            reasons.add("+18 installer package is no longer installed (possible leftover payload)");
        }
        if (flags.contains(RiskFlag.MANY_BACKGROUND_JOBS)) {
            int pts = isSystemApp ? 3 : 8;
            score += pts;
            reasons.add("+" + pts + " many scheduled background jobs");
        }
        if (flags.contains(RiskFlag.HIGH_RAM)) {
            int pts = isSystemApp ? 2 : 5;
            score += pts;
            reasons.add("+" + pts + " high RAM footprint (>= 250 MB)");
        }

        // Compound threat bonuses for classic Android malware/abuse patterns.
        if (!isSystemApp && flags.contains(RiskFlag.UNKNOWN_INSTALLER)
                && (flags.contains(RiskFlag.ACCESSIBILITY_SERVICE_ACTIVE)
                || flags.contains(RiskFlag.NOTIFICATION_LISTENER_ACTIVE)
                || flags.contains(RiskFlag.DEVICE_ADMIN_ACTIVE))) {
            score += 20;
            reasons.add("+20 COMBO: sideloaded/unknown app with privileged persistence hook");
        }
        if (!isSystemApp && flags.contains(RiskFlag.HIGH_CPU_BACKGROUND)
                && (flags.contains(RiskFlag.HOLDING_WAKELOCK)
                || flags.contains(RiskFlag.EXCESSIVE_WAKEUP_ALARMS))) {
            score += 15;
            reasons.add("+15 COMBO: background CPU drain paired with wakelock/wakeup alarms");
        }
        if (!isSystemApp && flags.contains(RiskFlag.OVERLAY_ALLOWED)
                && (flags.contains(RiskFlag.UNKNOWN_INSTALLER)
                || flags.contains(RiskFlag.HIGH_CPU_BACKGROUND))) {
            score += 10;
            reasons.add("+10 COMBO: overlay permission on unknown or background-active app");
        }
        if (!isSystemApp && flags.contains(RiskFlag.CAN_INSTALL_APPS)
                && (flags.contains(RiskFlag.UNKNOWN_INSTALLER)
                || flags.contains(RiskFlag.INSTALLED_OTHER_APPS)
                || flags.contains(RiskFlag.ACCESSIBILITY_SERVICE_ACTIVE)
                || flags.contains(RiskFlag.DEVICE_ADMIN_ACTIVE))) {
            score += 20;
            reasons.add("+20 COMBO: dropper pattern (can install APKs + unknown/hook/installed child app)");
        }

        int capped = Math.min(100, score);
        return new RiskAssessment(capped, severityFor(capped), reasons);
    }

    public static RiskSeverity severityFor(int score) {
        if (score >= 70) {
            return RiskSeverity.CRITICAL;
        }
        if (score >= 45) {
            return RiskSeverity.HIGH;
        }
        if (score >= 20) {
            return RiskSeverity.MEDIUM;
        }
        if (score > 0) {
            return RiskSeverity.LOW;
        }
        return RiskSeverity.CLEAN;
    }
}
