# Research log

One growing file for this repo's research and decisions, newest entry on top. Append a dated
entry instead of creating a new document per session. Each entry: Trigger (the prompt that
started it), Did (what was touched), Found / decided (pointing to where the durable record lives).

## 2026-12-01 — Real good/bad checker (links, messages, APKs)

**Trigger:** "i want to work on the proper part still many things are not included in app it blocks things but there is no proper checker for good and bad things it look like some dummy thing i need more advance"

**Did:** Audited what the app judged: app permissions only; the malware hash list ships empty; no link/message check; Shield doesn't say why. Checked free feeds with curl: `bazaar.abuse.ch/export/txt/sha256/recent/` and `urlhaus.abuse.ch/downloads/hostfile/` → HTTP 410; `phishing.army` blocklist → 200 (146,937 domains, free for any use per phishing.army/license); HaGeZi `fake-onlydomains` → 200 (10,717). Built `core/LinkCheck.kt` + tests, `check/Checker.kt`, `ui/CheckSheet.kt`, share/select-text entry points, two new list sources, PSL asset.

**Found / decided:** The checker runs fully on the phone (no reputation lookups), which matches the no-server principle. Malware hashes stay user-imported because no keyless source exists. Remaining gaps are listed in docs/06.

## 2026-11-30 — "Clone GrapheneOS and make it work on every Android device"

**Trigger:** "graphene os give people privacy in every way i want to give the same like privacy but for every android device And also please clone the graphene os repo i want to make working for every andriod deivce" · "graphene os works only for the pixel mobile not every mobile" · "you have added the vault i told you make the vault like things make secure means app can itself can be hacked"

**Did:** Measured: GrapheneOS is 200 public repos on GitHub (an AOSP-based OS); its FAQ says each device needs its own support code (firmware, kernel, device trees, vendor code) kept updated. This Mac has 44 GB free disk and 24 GB RAM, while an AOSP-based OS build needs hundreds of GB and runs on Linux. Built app self-protection instead (v0.4.0).

**Found / decided:** Not cloned. A port is per-device work and most non-Pixel phones can't relock the bootloader with a custom OS key or get timely firmware updates, so the GrapheneOS security model can't hold there; the name is also a trademark. The any-device path is Ghostwall: app-level protections plus hardened mode (device owner). Details in docs/grapheneos-comparison.md and docs/06.

## 2026-11-29 — Public release on GitHub

**Trigger:** "push it to github as public repo" · "please make sure you make push and also update everything that needed for such open source repos release, changelong etc like things and secuirty is main things"

**Did:** Added CHANGELOG, CODE_OF_CONDUCT, SECURITY (fingerprint, supported versions, scope), RELEASING, issue/PR templates, Dependabot, CodeQL; pinned actions to SHAs. Created an offline release key. Rewrote the unpushed commit to the noreply email (owner's GitHub email is hidden). Created the public repo, enabled every free security setting, published v0.2.0, re-downloaded and verified it.

**Found / decided:** Signing stays offline (never in CI) so a GitHub compromise can't ship a malicious update. Actions are blocked by an account billing lock, not by the code; details and follow-ups in docs/06.

## 2026-11-28 — GrapheneOS research and "cover every security thing" pass

**Trigger:** "i need proper functionlity for everything please update everything proper / i need please cover everything completely i want this app cover every secuirty things / please this should be work like graphine os if you study those os please research on the graghene os" · "but please make sure the app should be memory and ram and cpu optimze in every directions"

**Did:** Read grapheneos.org/features (fetched 2026-11-28) and Google's key-attestation page (5 root certificates → 2 root public keys). Checked list sources live: URLhaus now needs an Auth-Key (HTTP 410), HaGeZi TIF mini (171,368) and doh-vpn-proxy-bypass (16,628) are keyless GPL-3.0. Tested DoH/DoT from the Mac: Quad9 DoH is HTTP/2-only (HTTP 505 on 1.1); Quad9 DoT reset on this network; Cloudflare DoT and DoH/1.1 work. Built the features listed in docs/06; verified on the emulator; profiled CPU per tab.

**Found / decided:** Feature-by-feature verdicts live in [docs/grapheneos-comparison.md](../docs/grapheneos-comparison.md). Encrypted DNS uses DoT with a DoH/1.1 fallback and never plain text. Per-app blocking needs TTL 0 and a tunnel restart because Android shares one DNS cache across apps. Duress wipe deliberately not built. CPU: background 0.03%; the Monitor tab was the outlier (23%) and was cut by in-place rows, a GPU-cached chart and 2 s sampling.

## 2026-11-28 — Verification pass ("complete everything first", no push)

**Trigger:** "no push please complete everything first"

**Did:** On the emulator: real wrong-PIN brute-force test, reboot and update auto-restart, malware hash import → scan → uninstall, tablet layout. Release signing config, lint cleanup, strings moved to resources (via the builder worker, checked after).

**Found / decided:** Unlock watch must be Direct Boot aware (thief reboots, then guesses); binder calls like `VpnService.prepare` must stay off the main thread (ANR after boot); programmatic switch changes must not fire listeners; `adb reboot` skips the shutdown that saves permissions, so use `svc power reboot` for tests. Details in docs/06 and docs/02.

## 2026-11-27 — Background watch

**Trigger:** "please first complete functionality of the app / please i need app where it detect in rugular during mobile like extra ram usages, uploading and other things working in backgrpund" · "please also add the query all things becuase use need to scan all the apps properly"

**Did:** Added `core/WatchRules.kt` (+7 tests), `watch/Watch.kt` (EventLog, 15-min JobScheduler check, LiveWatch in Shield, BootReceiver), watch UI in Monitor and a Status readout line. Tested on the emulator with a real 30 MB background upload from another app id.

**Found / decided:** Network stats are 2-hour blocks with pro-rating, so the query window must be block-aligned (bug found by the live test, fixed). Per-app RAM is hidden by Android, so memory alerts name the apps holding foreground services instead. `QUERY_ALL_PACKAGES` was already declared; verified in the APK. Details in docs/02 and docs/06.

## 2026-11-26 — First build of Ghostwall

**Trigger:** "please i want you to make proper mobile app for security to prevent mobile from ads maleware, brute force detections, back door like things and also check the ram usage like things a complete moniter system in should be fast and memeory optimzed do work in native langauge i need high memory and performance optimization / please this app should be one thing to manage everything i want this mobile to be open soucre where people can contribute and use for there own" · "please work on it autonomously" · "For me freedom of people are everything please make sure this app maintain those things / please this app should be work like graphineos which is highly secuirty things"

**Did:** Created the repo; owner picked Android-only Kotlin, GPL-3.0, terminal look, name Ghostwall. Built core + 22 unit tests, Shield VPN DNS filter, app scanner, device audit, unlock watch, monitor, 4 screens. Ran on an Android 14 Pixel 6 emulator (`gw_test`).

**Found / decided:**
- iOS cannot host this app (sandbox), so it's out of scope; see docs/01.
- Views + Material instead of Compose for memory; blocklists stored as sorted 64-bit hashes (docs/02).
- Freedom rules (no telemetry, local-only data, HTTPS + system CAs only) are in README and PRODUCT.md.
- "Like GrapheneOS": an app cannot do OS hardening; added GrapheneOS-style audits instead (verified boot state, lock-screen privacy, debugging, user CAs) and recommend GrapheneOS in the README.
- Bugs caught while testing: Adblock cosmetic rules would have blocked whole sites (fixed, tested); a ValueAnimator cursor blink cost 25% CPU idle (replaced by a 530 ms timer); system apps holding notification access were over-flagged (now info).
- Measured (release, emulator): APK 1.9 MB; idle Java heap 4 MB; with Shield on + StevenBlack (81,676 domains) total PSS 50 MB, Java heap 10 MB, 2% CPU. Shield verified blocking end to end; full results in docs/06.
