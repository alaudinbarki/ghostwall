# 03 — App Flow Doc

Status: FILLED 2026-11-26 from `MainActivity.kt` and `ui/*.kt`, walked on an Android 14 emulator.

## Entry

Launcher → `MainActivity` → Status tab (or the tab in `EXTRA_TAB` from a notification). On every resume: resume Shield if the user wanted it and VPN consent still holds; check packages changed since the last open and show a snackbar "New app needs a look" with Review → Apps.

Share → Ghostwall (text or APK) and select text → "Check with Ghostwall" open Ghostwall on Status with the result sheet: title (verdict) → readout (verdict, site or link count, risk) → next step → `> message` reasons → `> <host>` reasons per link → "Only patterns were checked" + Open Shield lists (closes the sheet) when no threat list is on → "Checked on this phone". Errors: title "Couldn't check" + the reason.

## Tabs

1. **Status**: readout (shield / apps / device / unlocks, each line tappable to its tab) → check a link, message or app (text box → Check / Paste and check → result sheet; Check an app file (APK) → file picker → result sheet) → device checks (each warning has Open → the matching system Settings page) → unlock watch (Turn on → system device-admin consent → log view with Clear log / Turn off) → privacy statement.
2. **Apps**: chips Needs attention / All apps / Access (groups → holders sheet with App info; unused apps with access, needs Usage access) → Scan apps → progress "Checked n of N" → summary + chips Needs attention / All apps → tap row → bottom sheet (verdict, installer, reasons, App info, Uninstall). Import hashes → system file picker → snackbar with count.
3. **Shield**: switch → encrypted-DNS switch (warning + Switch resolver / Turn off when it fails) → apps online (tap = recent lookups sheet, Block/Allow = restart tunnel) → cut off from the internet → lists (Turn on/Update/Remove per source, Import file) → → notification permission (API 33+) → system VPN consent → running counters (1 s refresh) → resolver chips (Quad9 / Cloudflare, applied live) → blocklists (Download StevenBlack / Import file / Remove) → recently blocked (Allow) → allowlist (Remove) → Open VPN settings (always-on).
5. **Vault**: no screen lock → "Set a screen lock first" (Open settings) → create (passphrase ×2, ≥8 chars) → open (Add file → picker → encrypt → "Delete original?"; New note; Lock) → tap row = actions (Open / Export / Delete); open shows images and text inside the app only. Leaving the tab or app locks it; locked → passphrase → Unlock (wrong → delay message).
4. **Monitor**: background watch (Grant usage access → switch on → first check runs at once → timeline with Ignore per app, Check now, Clear, Unignore) → memory panel with 2-minute chart → system panel → apps today (Grant usage access → system settings; after grant: screen time and data used).

## Notifications

- "Security alerts" (high): 3rd, 6th… wrong unlock in a row; wrong attempts before a successful unlock; risky new app installed while Shield runs. Tap → Status or Apps. Lock screen shows only "Ghostwall security alert".
- Background watch (high): background upload, long background service by an app not opened today, screen-off battery drain, low memory with screen off, camera or mic on with screen off. Tap → Monitor.
- "Shield running" (min): ongoing while Shield is on, with Turn off.

## Error paths

Scan failure, list download/import failure, hash import failure → snackbar naming the cause. VPN consent refused → switch flips back. Another VPN takes over → `onRevoke` turns Shield off and clears the wish. Unreadable settings → that check is skipped rather than guessed.
