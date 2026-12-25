# Android Native Task Manager (AOSP Contribution Workspace)

This repository is the starting point for contributing a **native, security-focused Task Manager** directly to **AOSP** (and open-source AOSP-based ROMs such as LineageOS / crDroid).

## Why Native AOSP (Not a Play Store App)

Third-party Play Store apps are restricted by Android's sandbox (`/proc` access limits, no `FORCE_STOP_PACKAGES`, restricted `QUERY_ALL_PACKAGES`), so they cannot reliably show per-process CPU/RAM or safely stop unwanted background apps.

Building this inside the trusted AOSP boundary (`system_server` + `SystemUI` / `Settings`) gives users out-of-the-box visibility **without weakening sandboxing for third-party apps**.

## Repository Layout

| Path | Status | Purpose |
|---|---|---|
| `docs/AOSP_TASK_MANAGER_RFC.md` | Ready for review | Design doc, security model, existing AOSP gaps, CL split plan |
| `aosp-patches/` | **DRAFT (uncompiled)** | AOSP `aconfig` flag & AIDL contracts — must be built/tested with `m` + `atest` + Cuttlefish on Linux before uploading to Gerrit |
| `core/` | **Compilable & tested locally** | Pure Java 17 core model, safety classifier, multi-process aggregator, telemetry parser, and read-only `adb` CLI viewer |

## Core Features (v0.2 Scope — Windows/Mac Task Manager Style)

1. **Device RAM overview** — Total / Used / Free RAM, RAM%, and ZRAM/swap status (`--sort=ram` ranks heaviest memory consumers first).
2. **Per-app CPU% & RAM (RSS/PSS)** — aggregated cleanly across multi-process apps (e.g., `:background`, `:auth`).
3. **Hidden-job tracer (`--trace=<package>`)** — traces active services, **sandboxed WebView/helper processes**, and `JobScheduler` background jobs back to the owning app package (with account emails automatically redacted for privacy).
4. **Process classification** — Kernel thread, Native daemon, Core system, System app, User app.
5. **Security metadata & risk signals** — UID, installer source, `HIGH_CPU_BACKGROUND`, `HIGH_RAM`, `UNKNOWN_INSTALLER`, `ELEVATED_KERNEL_CPU`, `MANY_BACKGROUND_JOBS`.
6. **Authoritative Safe Stop (`--stop=<package>`)** — Dry-run by default; requires `--confirm` to execute `am force-stop`, and strictly refuses protected OS/Mainline components via `SafeStopPolicy`.

## Build & Run Locally (JDK 17, zero external dependencies)

```powershell
# Compile core + tests
New-Item -ItemType Directory -Force out | Out-Null
$sources = Get-ChildItem -Recurse core\src,core\test -Filter *.java | ForEach-Object { $_.FullName }
javac -d out $sources

# Run unit tests
java -cp out com.ai2th.taskmanager.core.CoreSelfTest

# Windows/Mac-style RAM overview (top memory consumers)
java -cp out com.ai2th.taskmanager.core.TaskManagerCli --sort=ram --limit=15

# Trace hidden processes, services, and background jobs back to an app
java -cp out com.ai2th.taskmanager.core.TaskManagerCli --trace=com.mxtech.videoplayer.ad

# Safe Stop check (dry-run by default; refuses protected OS packages)
java -cp out com.ai2th.taskmanager.core.TaskManagerCli --stop=com.nothing.smartcenter
```

## Important: Before Uploading to AOSP Gerrit

**Do NOT upload `aosp-patches/` to Gerrit untested.** Every AOSP CL needs:
1. Google CLA signed and targeting `android-latest-release` (trunk-stable).
2. Feature guarded behind an `aconfig` flag.
3. Full compilation and `atest` unit tests on a Linux build machine (~64 GB RAM, ~400 GB+ SSD) plus verification on Cuttlefish or a real flashed device.
4. Accurate `Test:` and `Bug:` lines in the commit message.
