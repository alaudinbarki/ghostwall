# Contributing to Ghostwall

Thanks for helping. Ghostwall is built by its users, for its users.

## Ground rules

1. **The privacy rules in the README are not negotiable.** No analytics, telemetry, crash reporting, ads, accounts or tracking SDKs, ever, including "anonymous" or opt-out ones.
2. **No new dependencies without a strong reason.** Every library is code that runs on people's phones with access to their app list. Explain in the pull request why the platform can't do it.
3. **Keep it fast and small.** No background polling. Nothing allocates per packet in the Shield loop. If you add a list or cache, say how much memory it costs.
4. **Tell the truth in the UI.** Don't claim protection the app can't give. "Review" is not "malware".

## Getting started

```sh
git clone https://github.com/alaudinbarki/ghostwall.git   # or your fork
cd ghostwall
./gradlew testDebugUnitTest assembleDebug
```

Read `docs/` first, especially `docs/02-technical-requirement.md` (how it works) and `docs/04-design-brief.md` (how it looks).

## Good first contributions

- **New device check** in `audit/DeviceAuditor.kt`. It must only read state, never change it, and must tell the user what to do.
- **New risk rule** in `core/RiskEngine.kt`, with a unit test in `CoreTest.kt` and a public source (a malware analysis write-up) in the pull request.
- **Built-in blocklist entry** in `app/src/main/assets/builtin_blocklist.txt`. Entries block subdomains too, so only add domains that serve nothing but ads or tracking, and link a source.
- **Translations.** Copy `app/src/main/res/values/strings.xml` to `values-<lang>/strings.xml` (for example `values-ur/` for Urdu) and translate it. Keep every `%1$s` / `%1$d` placeholder.
- **Testing on real phones.** Report what each check shows on your device and Android version.

## Local checks (free, no CI needed)

Turn on the pre-push hook once per clone. It runs the unit tests, lint and (if installed) a gitleaks secret scan before every `git push`, the same checks CI runs:

```sh
git config core.hooksPath .githooks
```

## Pull requests

- One change per pull request. Add or update unit tests for anything in `core/`.
- Run `./gradlew testDebugUnitTest lintDebug` before pushing.
- If you change behavior, scope, data or design, update the matching file in `docs/` in the same pull request.
- By contributing, you agree your work is released under GPL-3.0-or-later.

## Code style

Kotlin official style. Small files, plain classes, comments that say *why*. Prefer the Android framework over a library.
