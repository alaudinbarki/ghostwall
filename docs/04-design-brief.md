# 04 — Design Brief Doc

Status: FILLED 2026-11-26 from `res/values/*.xml`, `ui/Ui.kt` and emulator screenshots. Full system: `../DESIGN.md`.

## As built

- **Direction:** terminal / hacker (owner's choice), executed as a calm instrument: phosphor green on graphite, color only for meaning.
- **Theme:** `Theme.Ghostwall` extends `Theme.Material3.Dark.NoActionBar`; dark only, all Material color roles set in `res/values/themes.xml`. Green #7EE787 = fine/active, amber #F2C14E = warning, red #FF7B72 = risk, each paired with an icon or word.
- **Type:** bundled JetBrains Mono (OFL, 2 weights, ~530 KB) mapped to Headline/Title/Label roles and to `TextAppearance.Gw.Data` (tabular numbers) for all data; Roboto for prose. All sizes from Material roles (sp).
- **Signature details:** title `~/ghostwall` with a blinking block cursor (1060 ms cycle, static when system animations are off); section headings rendered as prompts `> device checks`; status readout as aligned key/value lines.
- **Components:** Material 3 BottomNavigationView / NavigationRailView (w600dp), MaterialSwitch, filter Chips, filled/tonal/outlined/text buttons, BottomSheetDialog, Snackbar, LinearProgressIndicator. Panels are 12dp-radius `colorSurfaceContainer` fills, no borders or shadows. Icons: Material Symbols Outlined vectors.
- **Chart:** custom `RamChart` view, 120-point ring buffer, one reused Path, grid at quarters, 0/50/100% labels in mono; line turns red when Android reports low memory.
- **Layout:** content capped at 760dp and centered on wide screens (`MainActivity.readableInset`); 16dp gutters, rows ≥ 56dp, readout lines 44dp, edge-to-edge with system-bar and cutout insets.
- **Launcher icon:** adaptive, shield outline with a `>_` prompt in green on graphite, plus a monochrome layer for themed icons.

- Live-updating panels (Shield counters, Monitor) create rows once and change text in place (`setKv`); warnings that may appear are built once and toggled.
- The title cursor blinks for ~6 s after opening, then stays solid (idle screens redraw nothing).

## Known gaps (as of 2026-11-26)

- UI text lives in `res/values/strings.xml` (280 strings, moved 2026-11-28), so translators can add `values-<lang>/strings.xml`. Exception: the risk-rule reasons in `core/RiskEngine.kt` stay in English in code, because `core/` is pure Kotlin with no Android Context (unit-tested on the JVM).
- No light theme (deliberate; the use scene is a phone at any hour and the brief is terminal).
- Verified on an Android 14 Pixel 6 emulator, phone and tablet sizes (1600x2560 and 2560x1600 at 320dpi: navigation rail + centered column), 2026-11-28. No real hardware pass yet.
