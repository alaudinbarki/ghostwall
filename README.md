# Ghostwall

[![build](https://github.com/alaudinbarki/ghostwall/actions/workflows/build.yml/badge.svg)](https://github.com/alaudinbarki/ghostwall/actions/workflows/build.yml)
[![codeql](https://github.com/alaudinbarki/ghostwall/actions/workflows/codeql.yml/badge.svg)](https://github.com/alaudinbarki/ghostwall/actions/workflows/codeql.yml)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-green.svg)](LICENSE)

A free, open-source security app for Android. Fast, small, and it answers to you only.

**Download:** [latest release](https://github.com/alaudinbarki/ghostwall/releases/latest) (Android 8.0+). Verify the signature before installing: see [SECURITY.md](SECURITY.md#verify-your-download).

- **Shield** blocks ads, trackers, malware, phishing and scam domains for every app with a local DNS filter (built-in list + StevenBlack + HaGeZi threat and fake-shop feeds + Phishing Army, up to ~430,000 domains). Lookups are **encrypted** (DNS-over-TLS to Quad9 or Cloudflare) and never fall back to plain text. It shows **which app looked up which site**, and you can **cut any app off the internet**, Ghostwall's take on GrapheneOS's network permission. Only DNS passes through it; the rest of your traffic is untouched.
- **Check a link, message or app**: paste or share any link, SMS, WhatsApp message or APK file (or select text and tap "Check with Ghostwall") and get a verdict with every reason: known phishing and scam sites, look-alike spellings (paypa1.com, Cyrillic letters), brand names hidden in other sites, scam wording (asks for your code, prize, account blocked, delivery fee, "new number"), and APKs that are fake copies of apps you have. Runs on the phone; nothing is sent.
- **Apps** scans every installed app for what malware actually uses: accessibility control, notification reading, device admin, SMS access, overlays, sideloading. It can also match apps against a malware hash list you import.
- **Hardware attestation** asks the phone's secure chip, the same way GrapheneOS's Auditor app does, whether the bootloader is locked and the system is genuine, verified against Google's root keys, so malware can't fake the answer.
- **Access audit** lists which apps can use your camera, microphone, location, contacts, SMS, files and more, and finds apps you haven't opened in weeks that still hold that access.
- **Vault** keeps private files, photos and notes encrypted with AES-256. The key needs your passphrase **and** this phone's security chip, so vault files copied off the phone can't be opened or brute-forced elsewhere. Screenshots blocked, auto-locks, slows down guessing.
- **Status** checks the phone itself for backdoors and weak spots: no screen lock, old security patch, unlocked bootloader, USB or wireless debugging, root, user-installed certificates that can read HTTPS, apps that can read your screen or notifications, and lock-screen privacy.
- **Unlock watch** records every wrong PIN, pattern or password and warns you after 3 in a row (brute-force detection).
- **Background watch** checks the phone every 15 minutes, even with Ghostwall closed, and alerts you when an app uploads data in the background (25 MB at once or 100 MB a day), runs for a long time while the screen is off, drains the battery with the screen off, or memory runs low. With Shield on it also alerts you live when the camera or microphone turns on while the screen is off.
- **Monitor** shows memory (with a live 2-minute graph), CPU, heat, battery, storage, network speed, and which apps used the most screen time and data today.

## Freedom and privacy

These are rules, not features. A pull request that breaks one will not be merged.

1. **No accounts, analytics, ads, crash reporting or telemetry.** Ghostwall has no server.
2. **Your data stays on your phone.** Scan results live in memory. The unlock log and settings are app-private and excluded from cloud and device-to-device backup.
3. **Network only when needed:** forwarding DNS while Shield is on (encrypted, to Quad9 or Cloudflare, your choice), downloading a list when you turn it on, and refreshing those lists weekly on Wi-Fi.
4. **No Google Play Services and no third-party SDKs.** The only libraries are AndroidX Core and Material Components.
5. **Least privilege.** The device admin policy is `watch-login` only: Ghostwall can never lock, wipe or change your phone. HTTPS only, system certificates only.
6. **GPL-3.0.** You can read, change and share the code, and so can everyone you share it with.

See [docs/grapheneos-comparison.md](docs/grapheneos-comparison.md) for every GrapheneOS feature and what Ghostwall does about it.

## What it cannot do

An app runs inside Android's sandbox, so honesty matters here:

- It is not an OS. For OS-level hardening (exploit mitigations, network and sensor permission toggles, auto-reboot), use [GrapheneOS](https://grapheneos.org). Ghostwall works on GrapheneOS too, and its checks recognise its locked custom-key boot.
- It cannot kill or quarantine malware. It shows you the app and opens the uninstall screen.
- Android has hidden other apps' memory use since Android 7, so the monitor shows whole-phone numbers.
- Fingerprint and face failures are not reported to apps; only PIN, pattern and password failures are.
- If Private DNS is set to a specific host, Android bypasses Shield. The app warns you when that happens.
- iOS does not allow any of this, so there is no iOS version.

## Build

```sh
git clone https://github.com/alaudinbarki/ghostwall.git
cd ghostwall
```

Requirements: JDK 17 and the Android SDK (platform 36).

```sh
./gradlew testDebugUnitTest      # unit tests for the core (packets, DNS, blocklist, risk rules)
./gradlew assembleDebug          # app/build/outputs/apk/debug/app-debug.apk
./gradlew assembleRelease        # minified; unsigned unless keystore.properties exists
```

To sign release builds with your own key, create one once and point `keystore.properties` at it (the file is git-ignored; never commit it or the `.jks`):

```sh
keytool -genkeypair -v -keystore ~/ghostwall.jks -alias ghostwall -keyalg RSA -keysize 4096 -validity 10000
cat > keystore.properties <<'KEYS'
storeFile=/Users/you/ghostwall.jks
storePassword=...
keyAlias=ghostwall
keyPassword=...
KEYS
./gradlew assembleRelease        # app/build/outputs/apk/release/app-release.apk
```

Install on a connected phone: `adb install -r app/build/outputs/apk/debug/app-debug.apk`

## How it is built for speed and low memory

- Plain Kotlin and Android Views. No Compose, no coroutines library, no reflection, no dependency injection.
- Blocklists are stored as a sorted array of 64-bit hashes: 8 bytes per domain, loaded from disk in one read, and looked up by binary search with no allocation. All lists together (~270,000 domains) take about 2 MB.
- Screens that refresh update text in place (no views rebuilt per tick); the RAM chart is cached on the GPU; the device audit is cached for 2 minutes; the title cursor blinks for a few seconds only.
- Measured on an Android 14 emulator (2026-11-28, release build, Shield on with ~270k domains, encrypted DNS): background CPU 0.03%, ~41-48 MB total PSS, 7-9 MB Java heap.
- The VPN routes one fake DNS address only, so ordinary traffic never enters the app.
- The only background work is one system job every 15 minutes (batched by Android with other work) and, while Shield is on, camera/mic callbacks plus one memory read a minute.
- Nothing else polls in the background. The monitor samples once a second only while it is on screen. New apps are checked when you open Ghostwall (`getChangedPackages`) and instantly while Shield is on.
- Release builds run R8 with resource shrinking.

## Project layout

```
app/src/main/java/app/ghostwall/
  core/     pure Kotlin, unit tested: HashIndex, DomainMatcher, HostsParser, Packets (IPv4/UDP/DNS), RiskEngine
  shield/   ShieldVpnService (DNS filter), Blocklist, ShieldStats
  scan/     AppScanner (installed apps -> AppFacts)
  audit/    DeviceAuditor (whole-phone checks)
  guard/    UnlockWatchAdmin (watch-login device admin), UnlockLog
  monitor/  SystemSampler (RAM, CPU, battery, storage, network, usage)
  ui/       the four screens, view builders, RAM chart
docs/       product, technical, flow, design, data and plan documents
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). Security problems: see [SECURITY.md](SECURITY.md) and report them privately. What changed in each version: [CHANGELOG.md](CHANGELOG.md).

## License

GPL-3.0-or-later, see [LICENSE](LICENSE). The JetBrains Mono font is under the SIL Open Font License, see [FONT-LICENSE-OFL.txt](FONT-LICENSE-OFL.txt). Icons are Material Symbols (Apache-2.0).

Bundled data: the Public Suffix List (`app/src/main/assets/public_suffix.txt`) is under the Mozilla Public License 2.0, from publicsuffix.org. Stalkerware indicators are from Echap's stalkerware-indicators (CC BY 4.0). Blocklists are downloaded by each phone from their authors only when the user turns them on.
