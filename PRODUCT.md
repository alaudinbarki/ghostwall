# Product

<!-- impeccable:product-schema 1 -->

## Platform

android

## Stack
Native Kotlin, Android Views with Material Components 3. No Compose and no third-party libraries beyond AndroidX Core and Material. Chosen by the owner on 2026-11-26 ("Android only, Kotlin") for memory and speed.

## Users
Ordinary Android owners who want one app to see whether their phone is compromised and to block ads and trackers, and privacy-minded power users (including GrapheneOS users) who want an auditable, telemetry-free tool. Many use it after something feels wrong: a battery drain, pop-up ads, or someone else having had the phone.

## Product Purpose
One free app that monitors and hardens a phone: blocks ad, tracker and malware domains; finds apps holding the powers malware relies on; audits the device for backdoors and weak settings; detects brute-force unlock attempts; and shows memory, CPU, battery, storage and network use. Success means a user can tell in 10 seconds whether anything needs action, and act on it in one tap.

## Positioning
Free software (GPL-3.0) with no server, no account and no telemetry, so the security tool itself is not a privacy risk. Judges apps by what they can do (accessibility, notification access, device admin, SMS, overlays, sideloading), not by a cloud reputation lookup. Honest about what an app cannot do on Android.

## Operating Context
Used one-handed on a phone, often in a worried moment. The Shield runs all day as a local VPN. The owner wants anyone to be able to fork and use it.

## Capabilities and Constraints
- Android 8.0+ (minSdk 26), target 35. No root needed and no root features.
- Cannot read other apps' memory (Android 7+), cannot kill or quarantine apps, cannot see biometric failures.
- Private DNS with a fixed hostname bypasses the Shield (Android design).
- Malware hash matching only works with a list the user imports; none is bundled (no fabricated data).
- iOS is out of scope: its sandbox forbids these features.

## Brand Commitments
Name: Ghostwall (chosen 2026-11-26). Look: terminal / hacker, chosen by the owner. Freedom of users is the top value (owner, 2026-11-26): no tracking, user owns their data, code is open.

## Evidence on Hand
No users, testimonials, downloads or benchmarks exist yet. Do not invent any.

## Product Principles
1. The tool must never become the threat: no data leaves the phone except what the user turns on.
2. Truth over reassurance: say "review", not "malware", when that is all we know.
3. Every warning comes with the next step.
4. Costs nothing when idle: no background polling.
5. Small enough that one person can audit all of it.

## Accessibility & Inclusion
48dp touch targets, sp text, color never the only signal (every state also has an icon or word), headings marked for TalkBack, animations off when the system turns them off.
