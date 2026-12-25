package com.ai2th.taskmanager.core;

import com.ai2th.taskmanager.core.TaskModels.DeviceSecurityPosture;
import com.ai2th.taskmanager.core.TaskModels.PackageMetadata;
import com.ai2th.taskmanager.core.TaskModels.ProcessKind;
import com.ai2th.taskmanager.core.TaskModels.SafetyLevel;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Tracks app-installation lineage (who installed what), detects leftover
 * payloads whose dropper installer was uninstalled, and builds a safe,
 * step-by-step uninstall remediation plan when malware tries to block removal.
 */
public final class InstallerLineage {
    public record LineageReport(
            Map<String, List<String>> childrenByInstaller,
            List<String> orphanedPayloads,
            List<String> nonStoreInstallChains
    ) {
        public LineageReport {
            childrenByInstaller = Map.copyOf(childrenByInstaller);
            orphanedPayloads = List.copyOf(orphanedPayloads);
            nonStoreInstallChains = List.copyOf(nonStoreInstallChains);
        }

        public List<String> childrenOf(String installerPackage) {
            return childrenByInstaller.getOrDefault(installerPackage, List.of());
        }
    }

    public enum UninstallStatus {
        READY,
        NEEDS_REMEDIATION,
        BLOCKED
    }

    public record UninstallPlan(
            String packageName,
            UninstallStatus status,
            String upstreamInstaller,
            boolean upstreamStillInstalled,
            List<String> childPackages,
            List<String> blockers,
            List<String> steps
    ) {
        public UninstallPlan {
            childPackages = List.copyOf(childPackages);
            blockers = List.copyOf(blockers);
            steps = List.copyOf(steps);
        }

        public boolean canUninstallNow() {
            return status == UninstallStatus.READY;
        }
    }

    private InstallerLineage() {}

    public static LineageReport analyze(Map<String, PackageMetadata> packages) {
        Map<String, TreeSet<String>> grouped = new LinkedHashMap<>();
        List<String> orphaned = new ArrayList<>();

        for (PackageMetadata meta : packages.values()) {
            String installer = meta.installerPackage();
            if (installer == null || installer.isBlank()) {
                continue;
            }
            grouped.computeIfAbsent(installer, ignored -> new TreeSet<>()).add(meta.packageName());

            // Non-system app whose recorded installer is not a recognized store
            // and is no longer installed (classic leftover payload after dropper uninstall).
            if (!meta.isSystemApp()
                    && !SafetyClassifier.isTrustedInstaller(installer)
                    && !packages.containsKey(installer)) {
                orphaned.add(meta.packageName());
            }
        }

        Map<String, List<String>> immutableChildren = new LinkedHashMap<>();
        List<String> nonStoreChains = new ArrayList<>();
        for (Map.Entry<String, TreeSet<String>> e : grouped.entrySet()) {
            List<String> kids = List.copyOf(e.getValue());
            immutableChildren.put(e.getKey(), kids);
            if (!SafetyClassifier.isTrustedInstaller(e.getKey())) {
                nonStoreChains.add(e.getKey());
            }
        }
        Collections.sort(orphaned);
        Collections.sort(nonStoreChains);
        return new LineageReport(immutableChildren, orphaned, nonStoreChains);
    }

    public static boolean isInstallerStillInstalled(
            PackageMetadata meta,
            Map<String, PackageMetadata> packages
    ) {
        if (meta == null || meta.installerPackage() == null || meta.installerPackage().isBlank()) {
            return false;
        }
        return packages.containsKey(meta.installerPackage());
    }

    /**
     * Produces a clear, ordered remediation plan to disable persistence hooks
     * and safely uninstall an app — including warning about any child apps it installed.
     */
    public static UninstallPlan buildUninstallPlan(
            String packageName,
            Map<String, PackageMetadata> packages,
            LineageReport lineage,
            DeviceSecurityPosture posture
    ) {
        PackageMetadata meta = packages.get(packageName);
        int uid = meta != null ? meta.uid() : -1;
        boolean isSystem = meta != null && meta.isSystemApp();
        ProcessKind kind = SafetyClassifier.classifyKind(packageName, packageName, uid, isSystem);
        SafetyLevel safety = SafetyClassifier.classifySafety(kind, packageName, isSystem);

        String upstream = meta != null ? meta.installerPackage() : null;
        boolean upstreamInstalled = meta != null && isInstallerStillInstalled(meta, packages);
        List<String> children = lineage != null ? lineage.childrenOf(packageName) : List.of();
        DeviceSecurityPosture safePosture = posture != null ? posture : DeviceSecurityPosture.empty();

        List<String> blockers = new ArrayList<>();
        List<String> steps = new ArrayList<>();

        if (safety == SafetyLevel.PROTECTED
                || kind == ProcessKind.CORE_SYSTEM
                || kind == ProcessKind.KERNEL
                || kind == ProcessKind.NATIVE_DAEMON
                || uid == 0 || uid == 1000) {
            blockers.add("Protected Android OS component (" + kind + ")");
            steps.add("Do NOT uninstall this component; doing so can break or bootloop Android.");
            return new UninstallPlan(packageName, UninstallStatus.BLOCKED,
                    upstream, upstreamInstalled, children, blockers, steps);
        }

        if (meta == null) {
            blockers.add("Package is not currently installed for the active user.");
            return new UninstallPlan(packageName, UninstallStatus.BLOCKED,
                    null, false, children, blockers, steps);
        }

        if (isSystem) {
            blockers.add("Preinstalled system app (cannot be fully removed without root).");
            steps.add("Open Settings -> Apps -> " + packageName + " -> Disable (or Uninstall updates).");
            steps.add("Optional via ADB: adb shell pm disable-user --user 0 " + packageName);
            return new UninstallPlan(packageName, UninstallStatus.BLOCKED,
                    upstream, upstreamInstalled, children, blockers, steps);
        }

        boolean needsRemediation = false;
        steps.add("Force-stop the app first: adb shell am force-stop " + packageName);

        if (safePosture.installUnknownPackages().contains(packageName)) {
            blockers.add("Allowed to install other apps (REQUEST_INSTALL_PACKAGES).");
            steps.add("Revoke install permission: adb shell cmd appops set " + packageName + " REQUEST_INSTALL_PACKAGES ignore");
            needsRemediation = true;
        }
        if (safePosture.accessibilityPackages().contains(packageName)) {
            blockers.add("Active Accessibility Service (can auto-close Settings / block uninstall).");
            steps.add("Disable Accessibility Service in Settings -> Accessibility (or after force-stop).");
            needsRemediation = true;
        }
        if (safePosture.deviceAdminPackages().contains(packageName)) {
            blockers.add("Active Device Admin (Android disables Uninstall button until deactivated).");
            steps.add("Deactivate Device Admin: Settings -> Security -> Device admin apps -> " + packageName);
            needsRemediation = true;
        }
        if (safePosture.notificationListenerPackages().contains(packageName)) {
            blockers.add("Active Notification Listener (can read OTP codes / intercept alerts).");
            steps.add("Revoke Notification Access: Settings -> Apps -> Special app access -> Notification access.");
            needsRemediation = true;
        }
        if (safePosture.overlayPackages().contains(packageName)) {
            blockers.add("Overlay allowed (SYSTEM_ALERT_WINDOW can cover uninstall dialogs).");
            steps.add("Revoke overlay: adb shell cmd appops set " + packageName + " SYSTEM_ALERT_WINDOW ignore");
            needsRemediation = true;
        }

        steps.add("Uninstall package: adb shell pm uninstall --user 0 " + packageName);
        if (!children.isEmpty()) {
            steps.add("IMPORTANT: Inspect & remove " + children.size()
                    + " child app(s) installed by this package: " + String.join(", ", children));
        }
        if (upstream != null && !SafetyClassifier.isTrustedInstaller(upstream) && !upstreamInstalled) {
            steps.add("NOTE: Original installer (" + upstream
                    + ") is already uninstalled — this app may be a leftover dropper payload.");
        }

        boolean hardBlockedByAdmin = safePosture.deviceAdminPackages().contains(packageName);
        UninstallStatus status = hardBlockedByAdmin
                ? UninstallStatus.BLOCKED
                : (needsRemediation ? UninstallStatus.NEEDS_REMEDIATION : UninstallStatus.READY);

        return new UninstallPlan(packageName, status,
                upstream, upstreamInstalled, children, blockers, steps);
    }

    public static Set<String> findOrphanedSet(LineageReport report) {
        return Set.copyOf(report.orphanedPayloads());
    }
}
