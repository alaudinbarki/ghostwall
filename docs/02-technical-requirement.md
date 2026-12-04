# 02 — Technical Requirement Doc (TRD)

Status: FILLED 2026-11-26 from the code (v0.1.0).

## Stack (measured from `app/build.gradle.kts`, `build.gradle.kts`, `gradle/wrapper`)

| Item | Version |
|---|---|
| Language | Kotlin 2.2.21, JVM target 17 |
| Build | Gradle 8.14, Android Gradle Plugin 8.13.1 |
| SDK | minSdk 26, targetSdk 35, compileSdk 36 |
| Libraries | androidx.core:core-ktx 1.13.1, com.google.android.material:material 1.12.0 (brings AppCompat, RecyclerView) |
| Tests | JUnit 4.13.2, JVM unit tests only |
| Release | R8 minify + resource shrinking, dependency-info blob disabled for F-Droid |

## Architecture

- `core/` is pure Kotlin with no Android imports, so it runs in JVM unit tests: `HashIndex` (sorted LongArray of 64-bit hashes, binary file format `GWBL` v1), `DomainMatcher` (exact + wildcard + allowlist), `HostsParser`, `Packets.kt` (IPv4/UDP parse and reply, DNS question parse, blocked answer), `RiskEngine`, `MemInfo`, `UnlockPolicy`, `Fmt`.
- Android layers call into core: `shield/`, `scan/`, `audit/`, `guard/`, `monitor/`, `ui/`.
- Threads: `Bg` = 2 low-priority daemon threads for all UI-triggered work. The Shield owns 1 packet thread plus a 2–6 thread DNS forwarding pool (queue 256, drop-oldest).
- UI: one `AppCompatActivity`, four `Screen` objects built in code (no fragments, no XML per screen), swapped in a FrameLayout. Bottom nav on phones, nav rail at `w600dp`.

## Shield (DNS filter) — `shield/Shield.kt`

- `VpnService` with address 192.0.2.1/24 and a DNS server + single route to 192.0.2.2 (RFC 5737 TEST-NET-1). Only DNS to that address enters the tun; other traffic is not routed through the app. IPv6 allowed to bypass (`allowFamily(AF_INET6)`); Ghostwall excludes itself.
- Loop: `Os.poll` (1 s timeout) + `Os.read` on the non-blocking tun fd, so stop is clean.
- Blocked name: answer A=0.0.0.0 / AAAA=:: TTL 60, else empty NOERROR. Allowed: forwarded over a `protect()`ed UDP socket to Quad9 (9.9.9.9, 149.112.112.112) or Cloudflare (1.1.1.1, 1.0.0.1), 2.5 s timeout per server.
- Lists: built-in `assets/builtin_blocklist.txt` (75 domains, subdomain match); downloaded/imported hosts list stored as `files/hosts.bin` (exact match); user allowlist in prefs (wins, covers subdomains). Download is HTTPS only, capped at 40 MB.
- Foreground notification with type `systemExempted` on API 34+; `SUPPORTS_ALWAYS_ON` meta-data set.
- Known limits: Private DNS in hostname mode bypasses it (UI warns); DNS-over-HTTPS inside apps (e.g. browsers) bypasses it.

## Shield additions (2026-11-28)

- Lists: `ListSource` = StevenBlack hosts (exact), HaGeZi TIF mini and doh-vpn-proxy-bypass (wildcard), custom import (exact); each stored as `files/list-<key>.bin`, merged at load (`HashIndex.merge`). Old `hosts.bin` renamed to `list-stevenblack.bin`. Stale lists (>7 days) re-downloaded by the watch job on unmetered networks.
- Packet thread only parses and queues; a 2–6 thread pool does owner lookup (`ConnectivityManager.getConnectionOwnerUid`, API 29+), per-app stats (`AppActivity`, ≤256 apps × 12 names, memory only), block decision and upstream.
- Per-app block: refused with A 0.0.0.0 / TTL 0; while any app is blocked all answers are TTL-capped to 0 (`Dns.capTtl`) to defeat Android's shared per-network DNS cache; block-list changes restart the tunnel (`ACTION_RESTART`) for a fresh cache. Found by test 2026-11-28 (blocked app read cached answers; others received its blocked answers).
- Encrypted DNS (`EncryptedDns`): DNS-over-TLS to the resolver IP on 853 with SNI + hostname verification, `protect()`ed sockets, up to 4 pooled connections; DoH POST over HTTP/1.1 fallback (Cloudflare only: Quad9 DoH returns HTTP 505 without HTTP/2, measured 2026-11-28); a failed route pauses 5 min; failure = SERVFAIL, never plain text; UI warning when the last upstream attempt failed. Log line on failure has the error type only, never the domain.

## Hardware attestation and hardening (2026-11-28)

`audit/Hardening.kt`: `HardwareAttestation` (EC key with attestation challenge in AndroidKeyStore, chain verified, root public-key SHA-256 in {RSA root, ECDSA CA1}, `core/Der.kt` parses KeyDescription: verified boot state, lock, boot key, OS version/patch; cached per process). Falls back to `getprop` boot state only when not trusted. `Hardening`: Advanced Protection (API 36, normal-level `QUERY_ADVANCED_PROTECTION_MODE`), uptime > 72 h, NFC on, open Wi-Fi (`WifiInfo.currentSecurityType`), Wi-Fi/BLE always-scanning, screen timeout > 5 min. Audit results cached 2 min (`Store.checksAt`), invalidated when the user taps Open.

## App scan — `scan/AppScanner.kt`, `core/RiskEngine.kt`

Inputs per package: granted permissions (plus requested SYSTEM_ALERT_WINDOW / REQUEST_INSTALL_PACKAGES), installer (`getInstallSourceInfo`), launcher presence, debuggable flag, targetSdk, enabled accessibility services (public `AccessibilityManager` API), enabled notification listeners (secure setting, null if unreadable), active device admins, and optionally SHA-256 of the base APK (user apps only, only when a hash list is imported). Weights and thresholds (REVIEW ≥ 25, HIGH ≥ 60, MALWARE on hash match) are in `RiskEngine.kt`. Since 2026-11-28 overlay and install-other-apps use the real AppOps state (`unsafeCheckOpNoThrow`), falling back to "requested" if Android won't say. Access audit groups granted permissions (`core/PermissionGroups.kt`) and finds apps unused for 45 days still holding sensitive access (`UsageStatsManager` last-used, 90-day window).

## Device audit — `audit/DeviceAuditor.kt`

Screen lock, patch age (>3 months warn, >12 risk), Android < 12, verified boot state via `getprop` (green/yellow/orange/red), USB/wireless debugging, root indicators, user CA certificates (`AndroidCAStore` aliases `user:*`), storage encryption, accessibility/notification/admin holders (system-only holders = info, any third-party = warn), lock-screen notification privacy (skipped if settings unreadable), another active VPN.

## Unlock watch — `guard/UnlockWatch.kt`

Device admin with only `<watch-login/>`, marked `directBootAware`. `onPasswordFailed`/`onPasswordSucceeded` append to the device-protected `no_backup/unlock.log` (last 200), so attempts right after a reboot, before the first unlock (when normal app storage is still encrypted), are recorded too. Found by testing 2026-11-28. Alert on every 3rd consecutive failure, and a summary after a successful unlock that followed failures.

## Monitor — `monitor/SystemSampler.kt`

`ActivityManager.MemoryInfo` + `/proc/meminfo` every 2 s while the tab is visible (rows updated in place, chart on a hardware layer, 120 points = 4 min); own PSS every 30 s, battery and storage every 6 s; CPU freq from `/sys/.../scaling_cur_freq` when readable; thermal status (API 29+); TrafficStats rates. With Usage access: screen time (`UsageStatsManager`) and per-app data (`NetworkStatsManager`) since midnight, refreshed every 60 s.

## Background watch — `watch/Watch.kt`, `core/WatchRules.kt` (added 2026-11-27)

- `WatchJob` (JobScheduler, periodic 15 min, persisted, needs RECEIVE_BOOT_COMPLETED) runs `BackgroundWatch.check` when the user turns the watch on (requires Usage access).
- Uploads: `NetworkStatsManager.querySummary` (Wi-Fi + mobile), tx bytes in non-foreground buckets per app uid. The query window is aligned to Android's 2-hour stats blocks (start = block holding midnight, end = after the current block) because partial blocks are pro-rated; without this a fresh upload was under-counted (found in testing 2026-11-27). Alert at ≥25 MB since the last check or ≥100 MB/day (once per app per day); first check of a day only takes a baseline.
- Background services: `UsageEvents` 19/20 (FOREGROUND_SERVICE_START/STOP, Android 10+) within the window, listed when the screen was on <50% of it; notification when an app not opened today ran ≥30 min.
- Battery: level vs a stored baseline; alert at ≥3 %/hour when the screen was on <10% of ≥45 min and not charging; at most every 3 h.
- Memory: `MemoryInfo.lowMemory` or available < 1.5× threshold; logged at most every 30 min, notified only with the screen off; names apps holding foreground services (per-app RAM is hidden by Android).
- Live (inside the Shield service, `LiveWatch`): `CameraManager.AvailabilityCallback` and `AudioManager.AudioRecordingCallback`, alert when camera/mic start with the screen off (calls excluded via `AudioManager.mode`); memory read every 60 s.
- `BootReceiver` (BOOT_COMPLETED, MY_PACKAGE_REPLACED): re-arms the job and restarts Shield if the user had it on and VPN consent still holds.

## Vault (2026-11-29) — `core/VaultCrypto.kt`, `vault/Vault.kt`, `ui/VaultScreen.kt`

- Master key: random 256-bit; stored as AES-GCM(PBKDF2-HMAC-SHA256(passphrase, 32-byte salt, 600,000 rounds)) and that record again AES-GCM under an AndroidKeyStore key (StrongBox when available, `setUnlockedDeviceRequired(true)`). Requires a secure lock screen (the key can't be created without one).
- Files: per-file key = HKDF-SHA256(master, random salt); AES-256-GCM STREAM in 64 KB chunks, nonce = 7-byte random prefix + 32-bit chunk index + last-chunk flag, header as AAD. Detects bit flips, truncation, reordering. Index (names, sizes, MIME) encrypted the same way. Unit tests incl. RFC 5869 HKDF vector.
- Lockout: after 3 wrong passphrases, 5 s doubling to 1 h (`VaultCrypto.lockoutSeconds`), stored in prefs.
- UI hardening: FLAG_SECURE while visible; locks on leaving the tab or app (except a file-picker trip it started); passphrase fields use IME_FLAG_NO_PERSONALIZED_LEARNING, no autofill, and a custom accessibility delegate that reports only dots (verified: uiautomator saw "•••…" after the fix, plain text before); `filterTouchesWhenObscured` on the vault root.

## App self-protection (2026-11-30) — `guard/SelfDefense.kt`, `core/Tamper.kt`, `MainActivity.protectWindow`

- Window: FLAG_SECURE unless the user allows screenshots (`Prefs.allowScreenshots`, default false); `decorView.filterTouchesWhenObscured = true`; API 34+ `setAccessibilityDataSensitive(YES)` on the decor view (verified: UiAutomator gets "null root node").
- Self-checks (top of the device audit): release signing-cert SHA-256 equals the published one (skipped in debug builds); TracerPid / `Debug.isDebuggerConnected`; hooking libraries in `/proc/self/maps` (frida, gadget, xposed, lsposed, edxposed, substrate, riru, zygisk); default keyboard (`Settings.Secure.DEFAULT_INPUT_METHOD`), SMS (`Telephony.Sms.getDefaultSmsPackage`) and dialer (`TelecomManager.defaultDialerPackage`) must be system or from a trusted store.
- Verified by `SelfDefenseDeviceTest` on the emulator (clean result, no risks).

## Link, message and APK checker (2026-12-01) — `core/LinkCheck.kt`, `check/Checker.kt`, `ui/CheckSheet.kt`

- `core/LinkCheck.kt` is pure Kotlin (unit tested in `LinkCheckTest`, 17 tests): `Url.parse` (forgiving; http/https only; IDN → punycode), `PublicSuffixes` (ICANN section of the Public Suffix List, exact/wildcard/exception rules), `Brands` (`assets/brands.txt`, 70 brands with their own domains), `Lists`/`NamedList` (one `DomainMatcher` per Shield list, dangerous lists win), `LinkChecker.checkLink` / `checkMessage` / `extractLinks`.
- Scoring: findings carry weights (negative = good sign). ≥60 or any dangerous-list hit = DANGEROUS, ≥25 SUSPICIOUS, official brand domain = OFFICIAL, else NO_SIGNS. Message score = scam-wording rules (+15 when wording and a link appear together); verdict = worst of wording and links.
- `check/Checker.kt`: PSL and brands parsed once per process; the list matchers are built per check and released when the result sheet closes (`Checker.release`). `ApkChecker` copies a shared/picked APK to `cacheDir/check.apk`, hashes it, reads it with `getPackageArchiveInfo` (permissions, services, signers), deletes it, and runs `RiskEngine.assess(facts, fromFile = true)` (skips the "sideloaded" and "no icon" reasons) plus file-only findings: same/different signer as the installed app of that package, unsigned, accessibility service.
- Entry points: `MainActivity` intent filters for `SEND text/plain`, `SEND application/vnd.android.package-archive` and `PROCESS_TEXT`; handled in `handleCheck` (onCreate and onNewIntent). Input text is capped at 5,000 characters, APKs at 300 MB. The result sheet sets FLAG_SECURE (unless screenshots are allowed) and filterTouchesWhenObscured on its own window.
- Data: `assets/public_suffix.txt` (MPL 2.0, refreshed by `tools/update-psl.sh`, 6,953 rules on 2026-12-01). New `ListSource.PHISHING` (phishing.army, exact) and `ListSource.SCAM` (HaGeZi fake, wildcard), counted 146,937 and 10,717 domains on 2026-12-01.
- Measured 2026-12-01 on the emulator (debug build): first check ~5 s (class verification + parsing), later checks <2 s.

## Security and privacy controls

`allowBackup=false`, data-extraction rules exclude everything, network security config = HTTPS only + system CAs only, no exported components except the launcher activity, the VPN service (guarded by `BIND_VPN_SERVICE`) and the admin receiver (guarded by `BIND_DEVICE_ADMIN`). Runtime receiver for package installs is `RECEIVER_NOT_EXPORTED`.

## Threading rules (learned 2026-11-28)

- No binder calls on the main thread in lifecycle callbacks: `VpnService.prepare` and `JobScheduler.schedule` run on `Bg`. `prepare` blocked the main thread for >5 s right after boot and caused an ANR.
- Switches changed from code use a `syncing` guard so the change listener does not treat it as a user tap (it used to open the VPN consent dialog by itself).

## Release signing

Optional `keystore.properties` (git-ignored) in the project root makes `assembleRelease` sign with the owner's key; without it the release APK is unsigned (F-Droid / contributors). See README.

## Build and test

`./gradlew testDebugUnitTest assembleDebug assembleRelease`. CI: `.github/workflows/build.yml` (tests, lint, both builds, uploads APKs).
