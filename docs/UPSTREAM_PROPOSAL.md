# Upstream RFC Submission Packet

Ready-to-paste proposal templates to get design review from Android engineers **before** spinning up a Linux AOSP build VM.

---

## 1. Android Issue Tracker (AOSP Feature Request)

**Title:** `[Feature Request] Native Security Task Manager in SystemUI/Settings (CPU, RAM, Hidden Jobs, Installer Lineage & Safe Stop)`

**Body:**
> Today, stock Android splits task visibility across three disconnected places:
> 1. SystemUI **Active apps** (`FgsManagerController.kt`): stops active foreground services/user-visible jobs via `stopAppForUser()`, but shows no CPU/RAM, no non-FGS background processes, and no installer/security metadata.
> 2. **Developer options → Running services**: shows RAM + Stop, but is hidden behind Developer options and shows no live CPU% or background job attribution.
> 3. **ADB / Perfetto**: developer-only.
>
> Third-party Play Store task managers cannot fill this gap because Android rightly restricts `/proc`, cross-app telemetry, and privileged stop APIs.
>
> **Proposal:** Add a narrow `signature|privileged` permission (`android.permission.MONITOR_TASKS`, strictly narrower than `DUMP`) backed by an on-demand `TaskManagerService` in `system_server` (reusing `ProcessCpuTracker`, `RunningAppProcessInfo.pkgList`, `AppOpsManager`, `InstallSourceInfo`, and `ActivityManager.stopAppForUser()`), gated behind an `aconfig` flag (`namespace: "systemui"`, `container: "system"`).
>
> **Key capabilities for user security (zero sandbox regression):**
> - True Free vs. Cached RAM + per-app CPU%/RAM% rollup (including sandboxed WebView attribution).
> - High-abuse capability audit: active Accessibility Services, Notification Listeners, Device Admins, `SYSTEM_ALERT_WINDOW`, `REQUEST_INSTALL_PACKAGES`, WakeLocks, and alarm wakeups.
> - **Dropper-chain / installer lineage**: shows parent → child install chains and flags leftover payloads whose non-store installer was uninstalled.
> - **Server-side Safe Stop & Guided Uninstall**: unconditionally protects UID `0`, UID `1000`, kernel/native daemons, Mainline `networkstack`, `system_server`, `SystemUI`, `shell`, `permissioncontroller`, telephony/IMS/emergency.
> - Zero idle battery cost (samples strictly while UI is visible, `>= 1500 ms` rate limit).
>
> **Reference repo (tested core engine, threat model, draft AOSP patches & live UI prototype):**
> https://github.com/skalvinnathan/android-security-task-manager
>
> **Questions for owners before preparing Gerrit CLs:**
> 1. Should the primary UI extend `Settings` (`RunningServices`), `SystemUI` (`FgsManagerController`), or both?
> 2. Would owners prefer `MONITOR_TASKS` as a new `signature|privileged` permission or an extension to an existing privileged permission?

---

## 2. GrapheneOS / crDroid Discussion Post

**Title:** `RFC: Built-in Security Task Manager (CPU/RAM, Installer Lineage, Stealth Background Apps & Guided Uninstall)`

Use the same summary above and highlight:
- **Zero third-party dependencies**, strict `javac -Xlint:all -Werror`, **156+ automated unit assertions** in `core/`.
- Tested live against a physical Android 13 device (`2201117PI`, `arm64-v8a`), catching real-world edge cases (`com.android.networkstack.process`, `com.miui.securitycenter.remote`, WebView sandboxed process attribution, `libqemu.so`, `media.*`, `NOT_VPN`, and email PII redaction in sync job tags).
- Full repo: https://github.com/skalvinnathan/android-security-task-manager

---

## 3. Gerrit Split CL Checklist (Linux Build VM)

1. ~~Sign Individual Google CLA (`https://cla.developers.google.com/`)~~ — Done (`skalvinnathan@gmail.com`).
2. ~~Replace `bug: "000000000"` in `aosp-patches/task_manager.aconfig`~~ — Done: tracking issue [#601202619](https://issuetracker.google.com/issues/601202619).
3. Split into 4 atomic CLs targeting `android-latest-release`:
   - **CL 1:** `task_manager.aconfig` + `Android.bp`
   - **CL 2:** `MONITOR_TASKS` permission + `TaskProcessInfo.aidl` + `ITaskManagerService.aidl`
   - **CL 3:** `TaskManagerService.java` + `TaskManagerServiceTest.java` (`atest TaskManagerServiceTest`)
   - **CL 4:** `Settings` / `SystemUI` UI integration gated behind `Flags.nativeTaskManager()`
4. Every commit message must include `Bug:` and verified `Test:` lines.
