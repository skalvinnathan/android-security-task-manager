# Security & Threat Model: Android Native Security Task Manager

## 1. Security Objective

Give everyday Android users **zero-setup, trustworthy visibility** into active processes, memory pressure, hidden background persistence, and high-abuse permissions — directly inside the OS — so they can detect and safely stop unwanted spyware, stalkerware, adware, cryptominers, and rogue background jobs **without weakening Android's app sandbox**.

## 2. Threats Addressed (In-Scope)

| Threat / Abuse Pattern | How This Feature Exposes It | Actionable Control |
|---|---|---|
| **Dropper apps & leftover payloads** | Queries `REQUEST_INSTALL_PACKAGES` (`CAN_INSTALL_APPS`), builds full parent→child install lineage (`INSTALLED_OTHER_APPS`), and flags non-system apps whose non-store installer was already removed (`ORPHANED_INSTALLER`). | `--lineage` + compound dropper risk bonus + child-app removal reminder inside `--uninstall`. |
| **Uninstall-blocking malware** | Detects active `DeviceAdmin`, `AccessibilityService`, `NotificationListener`, and `SYSTEM_ALERT_WINDOW` blockers that prevent or hijack removal. | Ordered remediation playbook (`force-stop` → revoke hooks → deactivate admin → uninstall parent + child payloads). |
| **Banking trojans / stalkerware** | Flags active `AccessibilityService`, `NotificationListenerService` (OTP interception), and `DeviceAdmin` hooks — weighted heavily when combined with `UNKNOWN_INSTALLER`. | Forensic trace + safe Stop + shortcut to revoke access in Settings. |
| **Tapjacking / fake overlays** | Flags non-system apps with `SYSTEM_ALERT_WINDOW` (`OVERLAY_ALLOWED`), with compound bonus when paired with unknown installer or background CPU. | Safe Stop + highlight in `--audit` / Security UI. |
| **Hidden background miners / drainers** | Detects `HIGH_CPU_BACKGROUND`, `HOLDING_WAKELOCK`, `EXCESSIVE_WAKEUP_ALARMS`, and disproportionate `ELEVATED_KERNEL_CPU`. | Compound risk bonus + one-tap Stop. |
| **Hidden sandboxed/WebView RAM hogs** | Traces `com.google.android.webview:sandboxed_process*` back to the owning app via `ServiceRecord` / `RunningAppProcessInfo.pkgList`. | Accurate RAM attribution + safe Stop on the owning app. |
| **Excessive background jobs** | Lists `JobScheduler` jobs per owning package and flags `MANY_BACKGROUND_JOBS` (distinguishing actively running slots from idle jobs). | Trace + safe Stop. |
| **Confused-deputy / bricking risk** | Hard-blocks stops against UID `0`, UID `1000`, kernel threads, native daemons, `system_server`, `SystemUI`, `shell`, `permissioncontroller`, `media`, `networkstack`, telephony, dialer, IMS, and emergency packages. | Enforced **server-side** inside `system_server`, never only in UI. |

## 3. Explicit Non-Goals (Honest Security Limits)

- **Kernel exploits / rootkits:** Userspace telemetry inside `system_server` cannot guarantee detection of a compromised kernel or root-level malware.
- **Replacing Play Protect / AV signatures:** Risk scores are transparent, explainable behavioral & capability heuristics — not malware verdicts.
- **Exposing cross-app stats to third-party apps:** `MONITOR_TASKS` is strictly `signature|privileged`. Regular apps remain blocked from reading other apps' CPU, memory, jobs, or packages.
- **Automatic background task killing:** Aggressive auto-killers hurt Android battery/stability (LMKD already handles low memory). Stopping is always user-initiated.

## 4. Privacy Guarantees

- **Zero off-device telemetry:** All collection stays strictly local inside `system_server` / device UI.
- **Email/account redaction:** Sync job tags and wake lock tags containing email addresses are scrubbed to `<account>` before display, export, or logging.
- **Multi-user isolation:** Cross-user queries require `INTERACT_ACROSS_USERS_FULL` inside `TaskManagerService`.

## 5. Attack Surface & Permission Hygiene

- Uses a narrow `android.permission.MONITOR_TASKS` (`signature|privileged`) instead of `android.permission.DUMP` (`signature|privileged|development`).
- `stopPackageSafely()` verifies `MONITOR_TASKS` **and** `FORCE_STOP_PACKAGES` **and** user-profile boundaries **and** UID 0/1000 + core package deny-list before delegating to `ActivityManager.stopAppForUser()`.
- Local CLI harness strictly validates package names against `^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$` before calling `adb shell am force-stop` (preventing shell metacharacter injection).
- Zero external dependencies in `core/` (no third-party supply-chain risk).

## 6. Performance & Battery Budget

- **Zero idle polling:** `ProcessCpuTracker.update()` runs **only** while the Task Manager UI is open and foregrounded, rate-limited to `>= 1500 ms` per sample.
- No background service, no wake lock, no persistent database growth.
