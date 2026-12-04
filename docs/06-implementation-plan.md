# 06 — Implementation Plan

Status: FILLED 2026-11-26. Records what happened, then what's next.

## Done (2026-11-26, v0.1.0, first build)

- Scaffold: Gradle 8.14 / AGP 8.13.1 / Kotlin 2.2.21, GPL-3.0, CI workflow, README, CONTRIBUTING, SECURITY, PRODUCT.md, DESIGN.md.
- Core + 22 unit tests (all pass): hash index, domain matcher, hosts parser, IPv4/UDP/DNS, risk engine, meminfo, unlock policy, formatting. The tests caught a real bug: Adblock cosmetic rules (`site.com##.ad`) would have blocked `site.com`. Fixed.
- Shield VPN DNS filter, app scanner, device audit, unlock watch, monitor, four screens.
- Verified on an Android 14 Pixel 6 emulator (`gw_test`, `-gpu host`, Google Play Services disabled), release build:
  - Status: audit found the emulator's real weak spots (no lock, 2023-09 patch, USB debugging, lock-screen content).
  - Apps: scanned 223 installed apps; stock image correctly clean.
  - Shield: VPN consent → on; `ad.doubleclick.net`, `googlesyndication.com` → blocked; `example.com`, `wikipedia.org` → real IPs via Quad9. StevenBlack download loaded 81,676 domains (file has 81,677 entries minus the `0.0.0.0 0.0.0.0` self line) and blocked `scomcluster.cxense.com` live. Shield auto-resumed after an app update.
  - Monitor: live RAM chart, swap, low mark, battery, heat, network.
  - Measured with Shield on + 81,676 domains: total PSS 50 MB, Java heap 10 MB, 2% CPU while on screen. Release APK 1.9 MB.
- Fixed during verification: a ValueAnimator cursor blink cost ~25% CPU idle (now a 530 ms timer); system apps holding notification access were over-flagged (now info); CPU speed 0 MHz on the emulator now reads "hidden"; two lint errors (API-28 attribute in a style; FGS type rule suppressed with reason).

## Done (2026-11-27): background watch

- Added background watch (uploads, background services, screen-off drain, memory pressure, live camera/mic) + boot/update receiver + "VPN permission lost" handling. 29 unit tests pass (7 new).
- Verified on the emulator: job registered (`JOB #u0a193/4242`) and runs when forced; a separate app uploaded 30 MB in the background (received 31,457,280 bytes on the host) and Ghostwall logged and notified "uploaded 31.8 MB in the background". Its byte count matched Android's own counter exactly after the fix below.
- Bug found and fixed: network stats come in 2-hour blocks and partial blocks are pro-rated, so querying midnight→now under-counted fresh uploads. The window is now block-aligned.
- `QUERY_ALL_PACKAGES` confirmed in the built APK and granted (scan sees all 223 apps).

## Done (2026-11-28): verification pass and fixes

Verified on the emulator (release build):
- Brute force: PIN 1234 set; 3 real wrong PINs on the lock screen → "3 wrong unlock attempts in a row"; then the right PIN → "3 wrong attempts before you unlocked". Worked before the first unlock after a reboot (after the Direct Boot fix below).
- Reboot (`svc power reboot`, the power-menu path): after unlock, BootReceiver started Shield with no app open (`Vpn: Established by app.ghostwall on tun0`), ad domains blocked; the 15-min watch job survived (`JOB #u0a193/4242`). App update: Shield restarted via MY_PACKAGE_REPLACED.
- Malware hash: imported a list with the real SHA-256 of an installed APK through the system file picker → scan shows "malware 100", detail sheet lists reasons, Uninstall opens the system dialog and removes the app.
- Tablet: navigation rail at 800dp, content centered at 760dp max.

Fixed:
- Unlock watch lost attempts made before the first unlock after a reboot → Direct Boot aware, device-protected log.
- ANR: `VpnService.prepare` on the main thread blocked >5 s after boot → moved to a background thread (also job scheduling and the consent flow).
- Opening the Shield tab while Shield was "wanted" but not running popped the VPN consent dialog by itself (programmatic switch change fired the listener) → guarded.
- If Android revokes VPN permission, the app now turns the switch off and says so instead of showing "starting..." forever.
- Uninstalled apps disappear from the scan list without a rescan; hash matches are called "malware" in the summary and Status.
- Lint: unused icons removed, AppCompatResources for drawables. Optional release signing via keystore.properties.

- Strings: 280 UI strings moved to `res/values/strings.xml` (mechanical move by the builder worker, then checked: 29 tests + lint incl. format checks pass; all four tabs and the scan summary verified on the emulator with identical wording, no crashes).
- Test APK: release build signed with the local debug key, copied to the owner's Desktop as `Ghostwall-0.1.0-test.apk` (2.1 MB).

Note for testers: `adb reboot` skips Android's shutdown, so permissions granted just before it (VPN consent, usage access) may not be saved. Use `adb shell svc power reboot`.

## Done (2026-11-28, later): GrapheneOS-grade pass → v0.2.0 (versionCode 2)

Researched grapheneos.org/features; map in `docs/grapheneos-comparison.md`. Built hardware attestation, per-app network block + per-app lookup view, encrypted DNS (DoT + DoH fallback), HaGeZi threat + bypass lists, weekly list refresh, access audit + unused-app finder, Android 16 Advanced Protection / restart / NFC / open Wi-Fi / scanning / screen-timeout checks, real AppOps state for overlay and install-apps. 45 unit tests pass (DER/attestation parser, TTL capping, framing, merge, activity bounds, permission groups).

Verified on the emulator: open Wi-Fi and scanning detected; attestation correctly "not available" (emulator); Quad9 DoT reset by this network → warning shown, lookups failed safely; Cloudflare DoT works (one reused TLS connection to 1.1.1.1:853, zero plain DNS sockets); per-app block cuts off the test app while other traffic resolves the same domains normally; TIF list 171,368 and bypass list 16,628 domains loaded and blocking (subdomains too).

Bugs found and fixed in this pass: Quad9 DoH needs HTTP/2 (HTTP 505) → DoT; shared DNS cache leaked answers between apps → TTL 0 + tunnel restart; restart race could show Shield "off" while running; Monitor tab 23% CPU (rebuilt rows every second, chart path redrawn on every frame, PSS every 5 s) → in-place rows, hardware layer, 2 s sampling; Status re-ran the full audit on every visit → 2 min cache; cursor blinked forever → 6 s; hash count read the whole file on the main thread → header only.

Measured (emulator, release, Shield on, ~270k domains, encrypted DNS): background 0.03% CPU, 41–48 MB total PSS, Java heap 7–9 MB. Foreground tabs after settling: see the research log.

Test APK: `Ghostwall-0.2.0-test.apk` (2.2 MB, release build signed with the local debug key, installs over 0.1.0) on the owner's Desktop, 2026-11-29.

## Done (2026-11-29): public release

- Public repo https://github.com/alaudinbarki/ghostwall (branch `main`, commits authored with the GitHub noreply address). Release v0.2.0 with `Ghostwall-0.2.0.apk` + `SHA256SUMS`; download re-verified (checksum OK, signer `9ef41c70…0f8cf131`).
- Release key: RSA 4096, `~/.config/ghostwall/ghostwall-release.jks` on the maintainer's Mac only; password in macOS Keychain `ghostwall-release-keystore`; `keystore.properties` git-ignored. Not in GitHub or CI. Must be backed up (see RELEASING.md).
- Repo security: private vulnerability reporting, Dependabot alerts + security fixes, secret scanning + push protection, read-only workflow token, `main` protected from force-push/deletion, actions pinned to commit SHAs, CodeQL (security-extended) weekly.
- Blocked: GitHub Actions don't run because the owner's GitHub account is locked for a billing issue ("The job was not started because your account is locked due to a billing issue", 2026-11-29). CI/CodeQL badges show failure until that is fixed; 8 Dependabot PRs (incl. AGP 9, Kotlin 2.4, Material 1.14, actions v6/v7) wait for CI and must not be merged untested.

## Done (2026-11-29): hardened mode, stalkerware, F-Droid, local checks

- Hardened mode (`guard/HardenedMode.kt`, Status tab) verified on the emulator as device owner: 2G block and unknown-sources block show in `dumpsys user`; USB data signaling off; always-on VPN with lockdown in secure settings; uninstall blocked (`adb uninstall` → DELETE_FAILED); "Leave hardened mode" undid all of it and `dpm list-owners` → "no owners". Auto-reboot armed (18 h) but the reboot itself is untested (needs 18 h locked).
- Stalkerware: 118 families / 929 C2 hosts bundled from Echap (CC BY 4.0), refreshed with `tools/update-stalkerware.py`.
- Encrypted DNS: automatic fallback to the other resolver; backoff now 3 failures → 60 s, never a full outage (found when one failure caused 5 minutes without DNS).
- F-Droid: `fastlane/` store listing + screenshots, `fdroid/app.ghostwall.yml`; two clean builds were byte-identical (reproducible). Local checks: `.githooks/pre-push`.

## Done (2026-11-29): vault → v0.3.0

- Vault verified on the emulator: `VaultDeviceTest` (instrumented, real AndroidKeyStore) passes: create, wrong passphrase rejected, right one decrypts, no plaintext or file name on disk, passphrase change, erase. UI: create flow, add file, lockout message ("Wait 4 seconds") and FLAG_SECURE (screenshots come out black) seen on screen; accessibility now reads only "•••" from passphrase fields (was plain text before the fix). Requires a screen lock (key creation fails without one; the app now says so).
- Emulator note: after many reboots the old emulator's SystemUI/keyguard crashed and input froze apps; a wiped emulator did not reproduce it. Freezes there were in Android's render thread, not app code.

## Done (2026-11-30): self-protection → v0.4.0

App self-protection and surveillance-point checks (see docs/02). Verified on the emulator: screenshot of Ghostwall is black, UiAutomator can't read the window, `SelfDefenseDeviceTest` and `VaultDeviceTest` pass (the vault test fails without a screen lock, by design).

Decided: not cloning/porting GrapheneOS (see plan/RESEARCH-LOG.md 2026-11-30).

## Done (2026-12-01): link, message and APK checker (unreleased)

Owner: "it blocks things but there is no proper checker for good and bad things, it look like some dummy thing". Built the checker (docs/02) and two new Shield lists. Verified on the emulator: shared scam SMS → DANGEROUS with 4 wording reasons and 3 link reasons; paypal.com via "Check with Ghostwall" → OFFICIAL; the real Ghostwall 0.4.0 APK → "Same developer as your installed Ghostwall"; the same APK re-signed with another key → DON'T INSTALL. 75 unit tests, lint clean.

Not done: Shield log showing which list blocked a domain; good signals in the Apps tab verdicts; real-phone test.

## Not yet verified

- Vault on real hardware (StrongBox path, large videos), and the full vault UI flow end to end by hand.
- Real hardware: battery cost of Shield over a day, CPU frequency readout, usage-access lists, hardware attestation on a real Pixel/GrapheneOS phone (emulators have no Google-signed attestation).
- Live camera/mic alerts and the screen-off battery-drain rule (need a real phone; the emulator can't open the camera or mic with the screen off from adb).

## Next

1. Run the full flow on a real phone; record results here.
2. Move UI strings into `strings.xml` so people can translate.
3. Publish: create the public repo, enable private vulnerability reporting, tag v0.1.0, submit to F-Droid (meets their rules: no proprietary deps, no tracking).
4. Reproducible builds and a signing-key fingerprint in the README.
5. Ideas worth a decision: optional DNS-over-HTTPS upstream; IPv6 DNS server for IPv6-only networks; per-app "who did this app contact" log (only in memory, opt-in).
