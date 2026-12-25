## Summary
<!-- Briefly describe what this PR changes. -->

## Reviewer Focus
Please share feedback on any of the following:
- [ ] **Security / permission boundary** (`MONITOR_TASKS` as `signature|privileged`, no third-party sandbox regression)
- [ ] **Stop safety deny-list** (missing critical Android/Mainline packages or processes?)
- [ ] **Hidden-job attribution accuracy** (services, sandboxed WebView helpers, `JobScheduler` source attribution)
- [ ] **Privacy** (redacting account identifiers/emails from sync job descriptions)
- [ ] **AOSP target preference** (`Settings` `RunningServices` vs. `SystemUI` `FgsManagerController`)

## Verification Status
- [ ] `core/` compiles cleanly with JDK 17 and passes `CoreSelfTest` (checked by CI)
- [ ] Live read-only `adb` check performed on physical Android device (note model/API level)
- [ ] **Not yet compiled in full AOSP tree / Cuttlefish** (drafts in `aosp-patches/` remain `DRAFT` until Linux AOSP build + `atest` verification)
