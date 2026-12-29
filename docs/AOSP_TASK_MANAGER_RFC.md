# RFC: Native User-Facing Task Manager for Android (AOSP)

- **Status:** Proposed upstream (Issue Tracker [#601202619](https://issuetracker.google.com/issues/601202619))
- **Targets:** AOSP (`android-latest-release` via Gerrit, trunk-stable) and/or open-source AOSP forks (GrapheneOS, LineageOS, crDroid)
- **Core Modules:** `frameworks/base`, `packages/SystemUI`, `packages/apps/Settings`

## 1. Problem Statement

Users lack a single, out-of-the-box screen in stock Android that shows:
1. **Live CPU% and RAM usage** per running app/process.
2. **Who is running and where it came from** (package name, UID, installer source, system vs. user app).
3. **A safe one-tap Stop control** for unwanted non-critical processes.

Today this information is fragmented across:
- **SystemUI "Active apps" (`packages/SystemUI/src/com/android/systemui/qs/FgsManagerController.kt`):** Already tracks active foreground services via `IForegroundServiceObserver` and user-visible jobs via `IUserVisibleJobObserver`, uses `UIControl.HIDE_BUTTON` to restrict stopping protected apps, and calls `activityManager.stopAppForUser(packageName, userId)` — *but* shows no live CPU/RAM usage, no non-FGS background processes, and no installer/origin metadata.
- **Developer options → Running services (`packages/apps/Settings/src/com/android/settings/applications/RunningServices.java` / `RunningState.java`):** Shows RAM + Stop, but is buried behind Developer options and has no live CPU%.
- **ADB / Perfetto (`dumpsys cpuinfo`, `top`):** Developer-only tools.

Third-party Play Store task managers cannot replace a native tool because Android intentionally blocks untrusted apps from reading `/proc` per-process CPU stats and calling privileged stop APIs for security/privacy reasons.

## 2. Goals & Non-Goals

### Goals (Core v0.2 — Windows/Mac Task Manager Parity)
- Device-level **RAM summary** (Total, Used, Free, Cached, ZRAM/Swap) and sortable app list (**CPU**, **RAM**, **Jobs**, **Risk**).
- Accurate per-app **CPU%** and **RAM (PSS/RSS + % of total)**.
- **Hidden-job tracing back to the owning app**: active foreground/background services (`ActivityManagerService`), sandboxed WebView/helper PIDs attributed via `ServiceRecord`, and `JobScheduler` jobs (`Source: pkg=...`) with **account emails redacted** for privacy.
- Clear **security identity**: package name, UID, process kind, system vs. user flag, and installer package.
- Actionable **risk indicators** (`HIGH_CPU_BACKGROUND`, `HIGH_RAM`, `UNKNOWN_INSTALLER`, `ELEVATED_KERNEL_CPU`, `MANY_BACKGROUND_JOBS`).
- **Authoritative Safe Stop guardrails** preventing users from killing critical OS/Mainline processes.
- **Zero security regression**: third-party apps gain no new privileges or visibility.
- **Zero idle battery cost**: polling occurs only while the Task Manager UI is actively visible.

### Non-Goals
- Automatic background "RAM booster" / task killer (Android's LMKD already manages memory; aggressive auto-killing harms battery and stability).
- Kernel/rootkit detection (userspace telemetry cannot guarantee visibility into a compromised kernel or root-level malware).
- Exposing raw cross-app `/proc` or CPU telemetry to regular third-party apps.

## 3. Architecture

```text
[SystemUI Active Apps / Settings Task Manager UI]
        │  (signature|privileged permission: MONITOR_TASKS)
        ▼
[ITaskManagerService (Binder / AIDL in system_server)]
        ├── ProcessCpuTracker (delta CPU% from /proc/stat & /proc/[pid]/stat)
        ├── ActivityManagerService (running processes, PSS/RSS, forceStopPackage)
        ├── PackageManagerInternal (FLAG_SYSTEM, installer package, app label, UID)
        └── SafetyClassifier (protects core UIDs/packages, computes risk flags)
```

### Key AOSP Files & Existing APIs Reused
- `frameworks/base/core/java/com/android/internal/os/ProcessCpuTracker.java` (reused, not duplicated)
- `frameworks/base/services/core/java/com/android/server/am/` (`ActivityManagerInternal`, `RunningAppProcessInfo.pkgList`, `stopAppForUser(packageName, userId)`)
- `com.android.server.job.JobSchedulerInternal` (background job source attribution)
- `frameworks/base/packages/SystemUI/src/com/android/systemui/qs/FgsManagerController.kt` (reuses `IForegroundServiceObserver`, `IUserVisibleJobObserver`, `UIControl`)
- `packages/apps/Settings/src/com/android/settings/applications/RunningServices.java` & `RunningState.java` (Settings entry point)
- New `aconfig` flag: `packages/SystemUI/aconfig/task_manager.aconfig` (`namespace: "systemui"`, `container: "system"`)

## 4. Security & Permission Model

1. **New permission:** `android.permission.MONITOR_TASKS` with `protectionLevel="signature|privileged"` (deliberately narrower than existing `DUMP`, which has `signature|privileged|development` and exposes unrelated internal state).
2. **Stop action:** Delegates to existing `activityManager.stopAppForUser(packageName, userId)` (matching `FgsManagerController.kt`) gated by existing `android.permission.FORCE_STOP_PACKAGES` (`signature|privileged`) **and** server-side safety checks (never rely only on UI button disabling).
3. **Server-side Stop deny-list:**
   - Privileged UIDs `0` (`root`) and `1000` (`system`) unconditionally
   - Kernel threads (`pid` with kernel origin / no package)
   - Native HAL / platform daemons (`logd`, `netd`, `lmkd`, `vold`, `servicemanager`, etc.)
   - `system` / `system_server` (`UID 1000` core)
   - `com.android.systemui`, `com.android.shell`, `com.android.permissioncontroller`, `com.android.providers.media(.module)`
   - Telephony & emergency (`com.android.phone`, Dialer, IMS, CellBroadcastReceiver, Emergency)
   - Mainline networking (`com.android.networkstack*`, `com.google.android.networkstack*`)
   - Core providers & default IME (marked warn-before-stop or protected)
4. **Sideload / unknown installer transparency:**
   - Note that `installer=null` is normal for **preinstalled system apps**, so `FLAG_SYSTEM` **must** be checked alongside installer source. Only **non-system** apps with a missing/unrecognized installer should be flagged `UNKNOWN_INSTALLER`.
   - The trusted store allowlist in `SafetyClassifier.java` is a standalone preview; in AOSP it should be an **OEM-overlayable config resource** (e.g., `config_trustedTaskInstallers`).

## 5. Performance & Battery Guardrails

- Sample `ProcessCpuTracker` **on demand** (e.g., every 2 seconds while UI is in `RESUMED` state).
- Immediately unregister/pause sampling when screen turns off or UI closes.
- Aggregate multi-process apps (e.g., `pkg:background`, `pkg:auth`) under a single app row with expandable subprocess details so the list stays scannable and accurate.

## 6. Upstream CL Split Plan (After Linux AOSP Build Verification)

Keep every Gerrit CL small, single-purpose, and independently testable:

1. **CL 1 — Feature flag:** Add `aconfig` declaration (`aosp-patches/task_manager.aconfig`) + `Android.bp`.
2. **CL 2 — Contracts & permission:** Add `MONITOR_TASKS` permission and `ITaskManagerService.aidl` / `TaskProcessInfo.aidl`.
3. **CL 3 — Server implementation:** Implement `TaskManagerService` in `system_server` with `SafetyClassifier` + `TaskAggregator` unit tests (`atest`).
4. **CL 4 — UI integration:** Extend `RunningServices` in `Settings` (or `FgsManagerController` in `SystemUI`) gated by the `aconfig` flag, with screenshot & Cuttlefish verification.

## 7. Real-Device Edge Cases Observed (Android 13, API 33)

Captured read-only from connected test device (`2201117PI`):
- `cpuinfo` reports `system_server`, while `meminfo` reports `system` (same PID `1757`) — must merge by PID first, then resolve package name.
- Kernel threads (`rcu_preempt`, `ksoftirqd/0`, `kworker/...`) and native services (`logd`, `netd`, HALs) appear in `cpuinfo` with no Android package — must classify as non-stoppable OS internals.
- Subprocesses use colon suffixes (`com.azure.authenticator:auth`, `com.android.vending:background`) — base package is substring before `:`.
- Mainline/custom `android:process` names do **not** always match the installed package name (e.g., `com.android.networkstack.process` belongs to `com.google.android.networkstack`, and OEM process `com.miui.securitycenter.remote` belongs to `com.miui.securitycenter`). Inside `system_server`, always resolve processes using `RunningAppProcessInfo.pkgList` + UID rather than string matching alone.
- Multiple processes can share the `system` process name (e.g., `system_server` PID 1757 and a secondary `system` PID 27157); both must be protected.
- `pm list packages -i -U` returns `installer=null` for system overlays/providers as well as unknown installs — requires system-package differentiation.

## 8. Companion Documents & Reference Implementation

- Formal threat model & privacy guarantees: `docs/SECURITY_MODEL.md`
- Uncompiled AOSP reference files (ready for Linux AOSP build + `atest`):
  - `aosp-patches/task_manager.aconfig`
  - `aosp-patches/Android.bp`
  - `aosp-patches/AndroidManifest-snippet.xml`
  - `aosp-patches/TaskProcessInfo.aidl`
  - `aosp-patches/ITaskManagerService.aidl`
  - `aosp-patches/TaskManagerService.java`
  - `aosp-patches/TaskManagerServiceTest.java`
- Ready-to-paste upstream submission packet: `docs/UPSTREAM_PROPOSAL.md`

## 9. Future Features (Post-v1.0 Roadmap)

- Per-UID background network Rx/Tx bytes (`NetworkStatsManager`)
- Historical CPU/RAM sparklines (last 60s while UI is open)
- One-tap shortcuts to revoke Accessibility / Notification Listener / Overlay / Device Admin access in Settings
- Optional opt-in alert when a non-system app sustains high CPU with screen off
