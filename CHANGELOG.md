# Changelog

All notable changes to Ghostwall. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Check a link, message or app** (Status tab, Share → Ghostwall, or select text → "Check with Ghostwall"): gives a verdict (Dangerous / Suspicious / Official site / No warning signs) with every reason, good and bad, and what to do next. Checks run on the phone; nothing is sent.
  - Links: phishing, scam and malware lists; look-alike spellings of 70 brands (paypa1.com, rnicrosoft.com, Cyrillic letters); brand names hidden in other sites (paypal.com.secure-login.xyz, jazzcash-reward.com); raw IP addresses, `@` tricks, short links, .apk downloads, cheap domain endings, bait words. Knows which part of an address is the real site (Public Suffix List).
  - Messages: asks for a code/PIN, remote-control apps (AnyDesk...), prizes, account-blocked threats, KYC updates, delivery fees, easy-money and job scams, "new number" family scams, BISP/subsidy scams, gift-card or wallet payments, urgency. Real bank messages that say "never share this code" are not flagged.
  - APK files: permissions it will ask for, signer, stalkerware indicators, imported malware hashes, and whether it is a fake copy of an app you have (same name, different signing key).
- Two new Shield lists: phishing sites (Phishing Army, ~147,000) and fake shops/scams (HaGeZi, ~11,000).

## [0.4.0] - 2026-11-30

### Added
- **Ghostwall protects itself**: screenshots, screen recording and the recent-apps preview of Ghostwall are blocked by default (switch in Status → privacy); on Android 14+ its screens are hidden from accessibility services that aren't real accessibility tools (spyware sees nothing, TalkBack still works); taps are ignored while another app draws on top (tap-jacking).
- **Fake-copy detection**: Ghostwall checks its own signing key and warns if it was rebuilt by someone else.
- **Hooking and debugger detection**: warns when Frida, Xposed, LSPosed, Riru, Zygisk or a debugger is attached to Ghostwall.
- **Surveillance points**: warns when the keyboard, SMS app or phone app came from outside an app store (they see passwords, login codes and calls).

## [0.3.0] - 2026-11-29

### Added
- **Encrypted vault** (new Vault tab) for files, photos and notes: AES-256-GCM in 64 KB chunks with per-file keys (HKDF) and tamper/truncation detection; the master key needs both the passphrase (PBKDF2-HMAC-SHA256, 600,000 rounds) and a key in the phone's security chip that only works while the phone is unlocked. Wrong guesses are slowed down (up to 1 hour). Screenshots are blocked, the keyboard is asked not to learn the passphrase, accessibility services see only dots, taps are ignored while another app draws on top, and the vault locks when you leave it. File names and the list are encrypted too. Requires a screen lock.
- **Hardened mode** (device owner, any Android phone): USB data off, block 2G, block installs from unknown sources, Shield always-on with lockdown, automatic reboot after hours locked, protection against removal. Everything is undone when you leave.
- **Known stalkerware detection** by package name and signing certificate (Echap's indicators, CC BY 4.0), and their command-and-control servers are always blocked.
- Encrypted DNS falls back to the other trusted resolver when the chosen one is blocked (never plain text); the Shield tab shows which resolver is in use.
- F-Droid metadata (store texts, screenshots, reproducible-build recipe) and a local pre-push check (tests, lint, secret scan).

### Fixed
- A single failed lookup could pause encrypted DNS for 5 minutes; routes now pause only after 3 failures in a row, for 1 minute, and recover by themselves.
- Notification taps could open the wrong tab when Ghostwall was already open.

## [0.2.0] - 2026-11-29

First public release.

### Added
- **Hardware attestation** (like GrapheneOS's Auditor): asks the phone's TEE/StrongBox for a signed record of verified boot state, bootloader lock, boot key and patch level, verified against Google's attestation root keys. Flags a system that reports a different patch level than the hardware.
- **Per-app internet block** and **"apps online"** view: which app looked up which domain (memory only), with Block/Allow per app.
- **Encrypted DNS**: DNS-over-TLS to Quad9 or Cloudflare, DNS-over-HTTPS fallback, never plain text; warning with one-tap fixes when a network blocks it.
- **Blocklists**: HaGeZi Threat Intelligence Feeds (malware, phishing, scams) and HaGeZi DoH/VPN/proxy bypass list, next to StevenBlack and your own lists. Lists you turn on refresh weekly on Wi-Fi.
- **Access audit**: which apps hold camera, microphone, location, contacts, SMS, files and more; apps unused for 45 days that still hold sensitive access.
- **Hardening checks**: Android 16 Advanced Protection, restart reminder after 72 h, NFC on, open Wi-Fi, Wi-Fi/Bluetooth always-scanning, long screen timeout.
- **Background watch**: every 15 minutes, alerts on background uploads, long background services, screen-off battery drain and memory pressure; with Shield on, alerts when the camera or microphone turns on with the screen off.
- Shield and background watch come back after a reboot or app update.
- UI text in `strings.xml`, ready for translations.

### Changed
- Unlock watch works before the first unlock after a reboot (Direct Boot aware).
- Scanner reads the real "draw over apps" and "install apps" state instead of what the app asked for.
- CPU: live screens update text in place, the RAM chart is cached on the GPU and sampled every 2 s, the device audit is cached for 2 minutes. Measured on an emulator: 0% CPU in the background with ~270,000 blocked domains, ~48 MB total memory.

### Fixed
- Blocking one app's internet could leak cached answers to it, or block the same domain for other apps (Android's shared DNS cache).
- Quad9 encrypted DNS failed over HTTP/1.1 (Quad9's DoH needs HTTP/2); switched to DNS-over-TLS.
- Possible freeze right after boot (a system call ran on the main thread).
- Opening the Shield tab could show the VPN consent dialog by itself.
- Adblock cosmetic rules (`site.com##.ad`) in imported lists no longer block `site.com`.

## [0.1.0] - 2026-11-26

First build (not published): DNS ad/tracker blocker, app risk scanner, device audit, unlock watch, system monitor.

[Unreleased]: https://github.com/alaudinbarki/ghostwall/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/alaudinbarki/ghostwall/releases/tag/v0.4.0
[0.3.0]: https://github.com/alaudinbarki/ghostwall/releases/tag/v0.3.0
[0.2.0]: https://github.com/alaudinbarki/ghostwall/releases/tag/v0.2.0
