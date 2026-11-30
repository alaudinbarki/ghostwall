# Security policy

Ghostwall is a security tool, so bugs in it can hurt people. Please report vulnerabilities privately.

## Reporting

Use **[private vulnerability reporting](https://github.com/alaudinbarki/ghostwall/security/advisories/new)** (Security tab → "Report a vulnerability"). Please don't open a public issue.

Include the Ghostwall version, phone and Android version, and steps to reproduce. You should get a first answer within 7 days. Fixes are released as soon as they are ready, and you'll be credited in the advisory unless you prefer not to be.

## Supported versions

| Version | Supported |
|---|---|
| 0.4.x | ✅ |
| 0.3.x | ❌ (please update) |
| 0.2.x | ❌ (please update) |
| < 0.2 | ❌ (never published) |

## Verify your download

Official APKs are signed with this key (SHA-256 of the signing certificate):

```
9E:F4:1C:70:1C:6E:F1:64:87:EB:02:A9:71:D2:83:42:41:B5:A6:E8:4D:45:19:96:00:8C:44:6C:0F:8C:F1:31
```

Check before installing:

```sh
apksigner verify --print-certs Ghostwall-0.4.0.apk   # "Signer #1 certificate SHA-256 digest" must match (without colons)
shasum -a 256 Ghostwall-0.4.0.apk                    # must match SHA256SUMS in the release
```

Android also enforces this: an update signed with any other key will not install over Ghostwall. The signing key is kept offline by the maintainer and is never uploaded to GitHub or CI.

## In scope

- A way for another app to read Ghostwall's data, start or stop the Shield, or abuse its device-admin receiver.
- DNS lookups leaking past the Shield, or leaving unencrypted while encrypted DNS is on.
- A blocked app reaching the internet through Ghostwall's own DNS handling.
- Any way to read vault contents or file names without the passphrase, to bypass the guess delay, or to recover plaintext from Ghostwall's storage.
- A way to capture Ghostwall's screen, read it through an accessibility service, or tap-jack its switches.
- Hardware attestation accepting a chain that isn't rooted in Google's attestation keys.
- Crashes or hangs from malformed packets, DNS answers, hosts files, hash lists or attestation records.
- Anything that makes Ghostwall send data somewhere the user did not choose.

## Design facts that are not bugs

- Private DNS set to a specific hostname bypasses the Shield (Android design; the app warns).
- Apps that connect to hard-coded IP addresses or ship their own encrypted DNS can bypass the per-app block; the bypass list reduces this.
- Risk scores are heuristics. A false "review" result is a bug report, not a vulnerability.
- Emulators and some older phones can't provide Google-signed attestation; the app says so.
