# Releasing

Maintainer notes. The signing key never leaves the maintainer's machine.

1. Update `versionCode` / `versionName` in `app/build.gradle.kts` and move `[Unreleased]` items in `CHANGELOG.md` under the new version.
2. `./gradlew clean testDebugUnitTest lintDebug assembleRelease` (signs with `keystore.properties`, which is git-ignored and points to the offline key; the password is in the macOS Keychain item `ghostwall-release-keystore`).
3. Verify: `apksigner verify --print-certs app/build/outputs/apk/release/app-release.apk` shows the fingerprint in `SECURITY.md`.
4. Commit, tag `vX.Y.Z`, push the tag.
5. `gh release create vX.Y.Z Ghostwall-X.Y.Z.apk SHA256SUMS --notes-file <notes>` with the changelog section as notes.

**Back up the key** (`~/.config/ghostwall/ghostwall-release.jks` and its Keychain password) to an encrypted place you control. If it is lost, existing users can't receive updates and would have to reinstall.
