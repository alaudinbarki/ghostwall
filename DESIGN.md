# Design

Ghostwall is a calm terminal: phosphor green on graphite, dense readable data, color only when it means something.

## World
A shell session on a well-tuned machine. The title reads `~/ghostwall` with a blinking block cursor (the one motion moment; static when system animations are off). Section headings are prompts: `> device checks`. Status readouts are aligned key/value lines, like `status` command output.

## Color (dark only, Material 3 roles, `res/values/colors.xml`)
| Role | Hex | Use |
|---|---|---|
| background / surface | #0A0E0B | screen |
| surfaceContainer | #131A15 | panels (readouts, chart, lists) |
| onSurface | #D8E4DA | primary text |
| onSurfaceVariant | #93A598 | secondary text (7:1 on background) |
| primary | #7EE787 | "fine", active state, prompts |
| tertiary | #F2C14E | warning: look at this |
| error | #FF7B72 | risk: act now |
| outlineVariant | #243027 | dividers, chart grid |

Green, amber and red always pair with an icon or a word.

## Type
- JetBrains Mono (OFL, bundled) for titles, labels, headings and all data: numbers, domains, package names. Tabular figures.
- Roboto (system) for prose so long explanations stay easy to read.
- Material 3 type roles only (`textAppearance*`), sizes in sp. Tracking floor -0.02.

## Components
Material 3 only: BottomNavigationView on phones, NavigationRailView at 600dp+, MaterialSwitch, Chips for single choice, filled / tonal / outlined / text buttons, BottomSheetDialog for app details, Snackbar for feedback. Panels: 12dp corners, surfaceContainer fill, no border, no shadow.

## Layout
16dp gutters. Rows min 56dp (48dp for tappable readout lines). Sections: 28dp above the heading, 8dp below. Edge-to-edge with system-bar insets.

## States
Every screen has empty ("Not scanned yet…"), loading (progress bar with count, "Checking this phone…") and error (snackbar naming the problem) states, written in plain words.
