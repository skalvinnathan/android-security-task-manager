# Android Native Security Task Manager (AOSP Contribution Workspace)

A production-grade design, reference AOSP implementation, and live-tested core engine for bringing a **security-first native Task Manager** to Android (**AOSP** and open-source forks such as LineageOS / crDroid / GrapheneOS).

## Why This Matters

Everyday Android users have **no single out-of-the-box screen** that connects **CPU%, RAM%, hidden background jobs, and high-abuse security permissions** (Accessibility, Notification Listener / OTP reading, Device Admin, Overlays, WakeLocks, Wakeup Alarms) back to the owning app — and lets them safely stop it.

Third-party Play Store apps cannot deliver this because Android restricts `/proc`, cross-app telemetry, and privileged stop APIs. Building it **inside `system_server`** gives users trustworthy transparency **with zero sandbox regression**.

## Repository Layout

| Path | Status | Purpose |
|---|---|---|
| `docs/AOSP_TASK_MANAGER_RFC.md` | Ready for review | Upstream-aligned RFC, existing AOSP gaps, CL split plan, real-device findings |
| `docs/SECURITY_MODEL.md` | Ready for review | Formal threat model, non-goals, privacy guarantees, attack surface, battery budget |
| `docs/UPSTREAM_PROPOSAL.md` | Ready to paste | Issue Tracker / GrapheneOS / crDroid RFC templates and Gerrit CL split checklist |
| `aosp-patches/` | **DRAFT (uncompiled)** | `TaskManagerService.java`, `TaskManagerServiceTest.java`, `ITaskManagerService.aidl`, `TaskProcessInfo.aidl`, `task_manager.aconfig`, `Android.bp`, `AndroidManifest-snippet.xml` |
| `core/` | **Compiled & tested (`-Xlint:all -Werror`)** | Pure Java 17 engine (zero external deps): telemetry parsers, security auditor, explainable 0–100 risk scorer, JSON exporter, safe-stop policy, and live `adb` CLI |

## Production Features

1. **Windows/Mac-style RAM & CPU Overview** — Separates `true free` vs. `cached` RAM, ZRAM/swap, multi-process rollup, and sorting by `cpu`, `ram`, `jobs`, `risk`, or `score`.
2. **Hidden-Job Forensic Tracer (`--trace=<pkg>`)** — Links subprocesses, **sandboxed WebView helpers**, active services (with `userId`), `JobScheduler` jobs (active vs. idle, **emails redacted**), held WakeLocks, and alarm wakeups back to the owning app.
3. **Security Posture Audit (`--audit`)** — Surfaces active Accessibility Services, Notification Listeners, Device Admins, Overlay-allowed apps, WakeLocks, and excessive wakeup alarms.
4. **Explainable Threat/Risk Score (0–100)** — Scores apps with explicit reasons and compound bonuses for real malware patterns (e.g., unknown installer + Accessibility/Notification Listener/Device Admin, background CPU + WakeLock/wakeup alarms, overlay + unknown/background).
5. **Installer Lineage & Dropper Chain Detection (`--lineage`)** — Maps every app allowed to install other APKs (`REQUEST_INSTALL_PACKAGES`), tracks **parent → child install chains**, and flags **orphaned payloads** whose original non-store installer was already uninstalled.
6. **Guided Safe Uninstall & Blocker Remediation (`--uninstall=<pkg>`)** — Detects every blocker stopping removal (`Device Admin`, `Accessibility`, `Notification Listener`, `Overlay`, `REQUEST_INSTALL_PACKAGES`, system apps), warns about **child apps installed by it**, prints ordered remediation steps, and supports safe dry-run/confirm uninstall (`--confirm`).
7. **Authoritative Safe Stop (`--stop=<pkg>`)** — Dry-run by default; requires `--confirm` to execute; enforces UID `0` / UID `1000` and core OS/Mainline deny-list plus package-name injection validation.
8. **Live Monitor (`--watch[=N]`) & JSON Export (`--json`)** — Continuous monitoring and RFC 8259 structured output for dashboards/CI/ROM integration.

## Windows-11-Style Live Web UI (`--serve`)

```powershell
# Launch interactive dark-mode Task Manager dashboard bound strictly to 127.0.0.1:8765
java -cp out com.ai2th.taskmanager.core.TaskManagerCli --serve

# No Android phone handy? Explore all 9 tabs with realistic synthetic threat data:
java -cp out com.ai2th.taskmanager.core.TaskManagerCli --demo --serve
```

Tabs mapped 1:1 from desktop Task Manager to Android:
- **Processes** — grouped apps with icon tiles, CPU/RAM heatbars, Svc/Job, Risk Score badge, filter chips, `End task`
- **Performance** — RAM donut ring, RAM composition stacked bar (Used / Cached / Truly free), ZRAM/Swap, Internal Storage, Battery health/temp, Network/Private DNS/VPN status, live CPU sparkline
- **App history** — real `dumpsys usagestats` foreground vs. background service (FS) time, launch count, flags **STEALTH BG** apps running without user launches
- **Security Audit** — Accessibility, Notification Listeners, Device Admins, `REQUEST_INSTALL_PACKAGES`, threat score reasons
- **Startup apps** — `BOOT_COMPLETED` auto-start receivers with priority & origin filter
- **Lineage & Dropper** — parent → child install chains, orphaned leftover payloads, and one-click `Revoke` for `REQUEST_INSTALL_PACKAGES` / `SYSTEM_ALERT_WINDOW`
- **Users** — Android user & work profiles (`pm list users`)
- **Details** — flat table (`Name`, `PID`, `Status`, `UID`, `CPU`, `Memory`, `Arch`, `Owner/Origin`)
- **Services** — active foreground & background services traced to owning packages (with FG/BG filters)

Includes auto-refresh selector, JSON report export, custom in-app confirmation modals, toast feedback, and copyable ADB remediation commands.

## Build, Test & Run Locally (JDK 17, Zero Dependencies)

```powershell
# Compile strictly (zero warnings allowed)
New-Item -ItemType Directory -Force out | Out-Null
$sources = Get-ChildItem -Recurse core\src,core\test -Filter *.java | ForEach-Object { $_.FullName }
javac -Xlint:all -Werror -d out $sources

# Run full unit test suite
java -cp out com.ai2th.taskmanager.core.CoreSelfTest

# Security Posture Audit (ranked by threat score 0-100)
java -cp out com.ai2th.taskmanager.core.TaskManagerCli --audit --limit=15

# Installer Lineage & Dropper Chains (who can install APKs + parent -> child + orphans)
java -cp out com.ai2th.taskmanager.core.TaskManagerCli --lineage

# Check Uninstall Blockers & Remediation Steps (dry-run by default; add --confirm to remove)
java -cp out com.ai2th.taskmanager.core.TaskManagerCli --uninstall=com.whatsapp

# Windows/Mac RAM Overview
java -cp out com.ai2th.taskmanager.core.TaskManagerCli --sort=ram --limit=15

# Forensic Trace of any running app (including hidden WebView/services/jobs/alarms)
java -cp out com.ai2th.taskmanager.core.TaskManagerCli --trace=com.mxtech.videoplayer.ad

# Structured JSON snapshot
java -cp out com.ai2th.taskmanager.core.TaskManagerCli --json --sort=score --limit=10

# Continuous live watch (every 5 seconds)
java -cp out com.ai2th.taskmanager.core.TaskManagerCli --watch=5 --sort=score

# Safe Stop check (dry-run by default; add --confirm to actually stop)
java -cp out com.ai2th.taskmanager.core.TaskManagerCli --stop=com.nothing.smartcenter
```

## Upstream Tracking & Before Uploading to AOSP Gerrit

- **Android Issue Tracker:** https://issuetracker.google.com/issues/601202619 (`b/601202619`)

**Do NOT upload `aosp-patches/` directly to Gerrit untested.** On a Linux AOSP checkout (~64 GB RAM, ~400 GB+ SSD):
1. Sign the Individual Google CLA (`https://cla.developers.google.com/`).
2. Build with `m services` and run `atest TaskManagerServiceTest`.
3. Verify on Cuttlefish or a flashed test device and include `Bug: 601202619` and real `Test:` lines in each CL.
