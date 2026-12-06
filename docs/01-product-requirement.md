# 01 — Product Requirement Doc (PRD)

Status: FILLED 2026-11-26 from the code at first build (v0.1.0) and the owner's brief.

## 1. What this is

Ghostwall is a free, open-source (GPL-3.0) Android app that monitors and hardens one phone. It blocks ad, tracker and malware domains, scores installed apps by the powers malware relies on, audits the device for backdoors and weak settings, detects brute-force unlock attempts, and shows live system resources. Nobody pays; it has no server, no account and no telemetry. It replaces the mix of ad-blocker, "antivirus" and RAM-cleaner apps that usually track their own users.

## 2. Who it is for (personas)

| Persona | Their job | What they need from this | What they must never have to do |
|---|---|---|---|
| Worried owner | Find out if the phone is compromised | One screen that says what needs action, with the fix one tap away | Read jargon or trust a cloud lookup |
| Privacy power user (incl. GrapheneOS) | Keep a hardened phone hardened | Auditable, telemetry-free checks and DNS filtering | Give the tool network or data access it doesn't need |
| Contributor | Add checks, rules, translations | Small codebase, unit-tested core, clear docs | Pull in SDKs or servers |

## 3. Problems it solves

| User's words | Feature |
|---|---|
| "Too many ads / tracking" | Shield (local DNS VPN filter), `shield/Shield.kt` |
| "Is there malware or spyware on my phone?" | Apps scan + risk engine, `scan/AppScanner.kt`, `core/RiskEngine.kt`; optional hash list import |
| "Is there a backdoor?" | Device audit: debugging, root, bootloader, user CA certs, accessibility/notification/admin holders, `audit/DeviceAuditor.kt` |
| "Someone tried to get into my phone" | Unlock watch (watch-login device admin), `guard/UnlockWatch.kt` |
| "Why is my phone slow / hot / using RAM?" | Monitor tab, `monitor/SystemSampler.kt` |
| "Something runs/uploads in the background, RAM fills up, battery drains" | Background watch, `watch/Watch.kt`, `core/WatchRules.kt` |
| "I installed something sketchy" | New-install check on app open (`getChangedPackages`) and live while Shield runs |

## 4. Goals and metrics

| Goal | Metric | Measured where | Current value (date) |
|---|---|---|---|
| Light on memory | Total PSS of the running app | `adb shell dumpsys meminfo` | 55 MB debug build, Java heap 9 MB, Android 14 emulator (2026-11-26) |
| Small install | APK size | `app/build/outputs/apk` | debug 6.0 MB (2026-11-26); release see 06 |
| Core correctness | Unit tests passing | `./gradlew testDebugUnitTest` | 22/22 (2026-11-26) |
| Users | Installs | none yet | 0, not released |

## 5. In scope / out of scope

In scope: everything in section 3, Android 8.0+ (API 26), no root.

Out of scope (do not add without an owner decision):
- iOS (the sandbox forbids app scanning, system RAM and unlock events).
- Root-only features, killing or quarantining apps, per-app RAM of other apps (blocked since Android 7).
- Any server, account, sync, analytics, crash reporting or cloud reputation lookup.
- Bundled malware hash lists (none fabricated; users import real ones). Checked 2026-12-01: abuse.ch export URLs now return HTTP 410 (they need an account key), so there is no free keyless source to download on the phone.
- Sending what the user checks to any online reputation service: link/message/APK checks run only on the phone.
- OS-level hardening: that is GrapheneOS's job.

## 6. Constraints

- Freedom first (owner, 2026-11-26): no data leaves the phone except DNS forwarding while Shield is on and list downloads the user starts.
- Native Kotlin, AndroidX Core + Material only (owner chose "Android only, Kotlin").
- Terminal/hacker look (owner choice). Name Ghostwall (owner choice).

## Business model direction — Service-as-a-Software (owner rule, 2026-12-04)

Owner direction, not a description of the current code: this product is to be sold as micro
**Service-as-a-Software**, not classic SaaS. The buyer gets a finished result (a report, a fix, a
delivered file or message) priced per job, instead of a tool or dashboard they must learn and run
themselves on a monthly seat. Any new scope should be written as "we do X for you, you get Y".
Full rule: `~/.claude/owner-rules.md` §5.
