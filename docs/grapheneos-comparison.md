# GrapheneOS feature map

Researched 2026-11-28 from https://grapheneos.org/features (fetched that day). For every GrapheneOS
improvement this table records what Ghostwall, as a normal app on a normal phone, does about it.
"Impossible" means an app is not allowed to do it on Android; only an operating system can.

| GrapheneOS feature | Ghostwall | Where in the code |
|---|---|---|
| **Auditor**: hardware-based attestation of firmware/OS integrity | **Built.** Generates a key in the TEE/StrongBox with a fresh challenge, verifies the certificate chain to Google's attestation roots (RSA root + 2025 ECDSA "Key Attestation CA1"), reads verified-boot state, bootloader lock, boot key and the hardware-reported patch level. Flags a system that lies about its patch level. Revocation list check not done (would contact Google). | `audit/Hardening.kt` (HardwareAttestation), `core/Der.kt` |
| **Network permission toggle** | **Approximated.** Shield attributes every DNS lookup to its app (`getConnectionOwnerUid`, Android 10+) and refuses lookups for apps you block. While any app is blocked, answers get TTL 0 so Android's shared DNS cache can't hand the blocked app answers fetched by others; changing the block list restarts the tunnel (fresh cache). Apps that connect to hard-coded IPs or bring their own encrypted DNS can bypass; the HaGeZi bypass list blocks ~17k such resolvers/proxies. | `shield/Shield.kt`, `core/AppActivity.kt`, `core/Packets.kt` (capTtl) |
| Private DNS / no plain-text DNS | **Built.** DNS-over-TLS to Quad9 or Cloudflare with certificate check, connection reuse, DoH (HTTP/1.1) fallback for Cloudflare; never falls back to plain text; in-app warning with one-tap fixes when a network blocks it. | `shield/EncryptedDns.kt` |
| Sensors / Storage Scopes / Contact Scopes | **Approximated.** Access audit lists which apps hold camera, microphone, location (and background location), contacts, SMS, call history, phone, files, calendar, body sensors, nearby devices, overlay and install-apps, with App info links to revoke; flags apps unused for 45 days that still hold sensitive access. Real scoping is impossible for an app. | `core/PermissionGroups.kt`, Apps tab → Access |
| Auto-reboot (data back "at rest") | **Reminder.** Warns after 72 h without a restart. An app cannot reboot the phone. | `audit/Hardening.kt` |
| USB-C port control, LTE-only mode | **Guided.** On Android 16, checks Advanced Protection (blocks USB data while locked, 2G, sideloading) and recommends it; Advanced Protection permission is normal-level. | `audit/Hardening.kt` |
| NFC/Bluetooth/UWB off by default, Wi-Fi/Bluetooth timeouts | **Checks.** NFC on, Wi-Fi/Bluetooth "always scanning", long screen timeout, open (passwordless) Wi-Fi. Apps can't toggle radios since Android 10. | `audit/Hardening.kt` |
| Lock-screen privacy | **Check.** Lock screen showing message contents. | `audit/DeviceAuditor.kt` |
| Duress PIN/password (wipe) | **Not built, on purpose.** Needs the OS to see which PIN was typed; a device-admin wipe would break Ghostwall's promise that it can never wipe your phone. Ghostwall does watch and alert on wrong PINs (also before first unlock). | `guard/UnlockWatch.kt` |
| Hardened malloc, hardened kernel/libc, exploit mitigations, MTE, secure app spawning, ptrace blocking, PIN scrambling, per-connection MAC randomization, sandboxed Google Play, SUPL/connectivity-check privacy | **Impossible for an app.** These are OS changes. The README recommends GrapheneOS for them, and Ghostwall's attestation recognises GrapheneOS's locked custom boot key. | — |

## Lists added for this pass

- HaGeZi **TIF mini** (wildcard, ~171k domains, GPL-3.0): malware, phishing, scams.
- HaGeZi **doh-vpn-proxy-bypass** (wildcard, ~17k): resolvers/proxies apps use to dodge filtering.
- URLhaus was considered and dropped: since 2026-10-21 its exports need an account key (HTTP 410 without), which breaks the no-accounts rule.
