# 05 — Backend Schema Doc

Status: FILLED 2026-11-26 from the code. There is no backend: Ghostwall has no server and no database. This file records every piece of data the app stores on the phone.

| Data | Where | Format | Written by | Lifetime |
|---|---|---|---|---|
| Settings | SharedPreferences `gw` | `shield` bool, `upstream` "quad9"/"cloudflare", `doh` bool (encrypted DNS, default true), `allow` string set, `blockedApps` package set, `seq` int (last `getChangedPackages` sequence) | `Prefs` in `Base.kt` | until uninstall |
| Blocklists (one file per source: stevenblack, threats, bypass, custom) | `files/list-<key>.bin` (was `hosts.bin` in v0.1, migrated on load) | `GWBL` header (magic 0x4757424C, version 1, count) + sorted big-endian int64 FNV-1a hashes | `Blocklist.importStream` | until replaced or Remove |
| Malware hash list | `files/malware.bin` | same `GWBL` format; values = first 8 bytes of SHA-256 | `AppScanner.importHashes` | until replaced |
| Unlock log | device-protected storage `no_backup/unlock.log` (`/data/user_de/0/app.ghostwall/`) | lines `epochMillis,1|0` (1 = success), last 200 | `UnlockLog.append` | until Clear log |
| Vault | `no_backup/vault/key.bin` (the master key, sealed twice: by the passphrase and by the hardware key store), `index.gwv` (encrypted list), `<random id>.gwv` per file | formats in docs/02 | `Vault` | until deleted / Erase vault (also deletes the KeyStore key) |
| Vault lockout | SharedPreferences `vault` | `fails`, `until` | `Vault.unlock` | until a correct passphrase |
| Watch timeline | `no_backup/watch.log` | lines `epochMillis\tKIND\tpkg\ttitle\tdetail`, last 300 | `EventLog.add` | until Clear |
| Watch state | SharedPreferences `watch` | `on`, `last`, `bat`/`batAt`/`batInter`, `inter`, `day`, `up` (uid:bytes list), `alerted`, `ignored`, `drainAt`, `memAt` | `BackgroundWatch.check` | until uninstall |
| Scan results, device checks | memory (`Store`) | objects | screens | process lifetime |
| Shield counters, recently blocked domains, per-app lookups | memory (`ShieldStats`, `AppActivity`) | AtomicLongs, 40-entry deque, ≤256 apps × 12 names | VPN service | until Shield stops; never written to disk |
| Attestation result | memory (`HardwareAttestation`) | parsed record | Status tab | process lifetime |

All of it is excluded from cloud backup and device transfer (`res/xml/data_extraction_rules.xml`, `allowBackup=false`).

External endpoints (only these): Quad9 (`9.9.9.9`, `149.112.112.112`, TLS name `dns.quad9.net`) or Cloudflare (`1.1.1.1`, `1.0.0.1`, `cloudflare-dns.com`) on TCP 853 (DNS-over-TLS), `https://cloudflare-dns.com/dns-query` as fallback, or UDP 53 if the user turns encryption off; list downloads from `raw.githubusercontent.com` (StevenBlack/hosts, hagezi/dns-blocklists) when turned on and weekly on Wi-Fi.
