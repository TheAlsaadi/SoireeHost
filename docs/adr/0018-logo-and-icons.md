# ADR-0018: Logo and icons, drawn from SVG sources by a script

**Status:** Proposed (waiting for the owner's approval of the look)
**Date:** 5 Dec 2026
**Deciders:** Owner

## Context

Until 1.0.0 SoiréeHost had no logo. `soireehost.exe` carried no icon resource, so Explorer, the taskbar, the window, the UAC prompt and Settings > Apps showed the generic program icon, and the tray icon was a plum disc (online) or a grey ring (not online) drawn in Go.

On 5 Dec 2026 the owner supplied a concept: a champagne coupe with a monitor, a chip, a server and bubbles rising out of it, on a dark rounded-square tile, with the wordmark "SoireeHost" ("Soiree" in white, "Host" in purple) and the tagline "localhost control center". The concept's colours are generic violets and greys, not the app's.

The logo lands after 1.0.0 and ships in the next signed update. Nothing may cost money (no paid fonts or assets), no dependency may be added without earning its place, and the release build must stay reproducible.

## Decision

### Colours: the concept mapped onto the plum tokens

| Concept | Value | SoiréeHost token | Value |
| --- | --- | --- | --- |
| Tile | `#26242D` | `--plum-950` | `#2A1225` |
| Tile edge (white 8 %) | | `--plum-800` | `#4A2743` |
| Glass (violet) | `#A78BFA` | `--plum-200` (the dark-theme accent) | `#DBB6D1` |
| Hardware and bubbles | `#D4D2DC` | `--grey-150` | `#E1E1E1` |
| Rim and shine highlights | white 35 % and 40 % | unchanged | |
| Not-online tray glass | (none) | dark-theme `--text-secondary` | `#ABABAB` |

The mark is one fixed drawing in every theme, like any program icon: a dark tile with light contents reads on both light and dark backgrounds. Measured contrast: glass on tile 9.6:1, hardware on tile 13.3:1, grey glass on tile 7.6:1, the tile on the light taskbar (`#F3F3F3`) 15.6:1. On a dark taskbar or window (`#202020`) the tile itself blends in (1.1:1, its edge 1.3:1), as in the concept; the glass is 9.0:1 against that background, so the shape still reads.

### Drawings per size

The program's icon (taskbar, title bar, Explorer, Settings > Apps) and the control panel are one design at every size: the full drawing of `mark.svg`. Below 40 px the same geometry and colours are used with the smallest details left out, never a different style (amended 6 Dec 2026, after the owner saw the blocky pixel-grid drawing in the title bar and preferred the taskbar's full one; the owner approved the redrawn icon set and the panel header the same day):

| Source | Used at | Content |
| --- | --- | --- |
| `mark-tiny.svg` | 16 px | Smooth coupe and a larger monitor |
| `mark-small.svg` | 20 and 24 px | Smooth coupe and a larger monitor |
| `mark-medium.svg` | 32 px | Coupe, monitor and chip; no server, no bubbles |
| `mark.svg` | 40 px and up; the control panel at every size | The full drawing |

The tray icons are a separate state indicator and keep their own pixel-grid drawings, redrawn for their size instead of shrunk:

| Source | Used at | Content |
| --- | --- | --- |
| `mark-16.svg` | tray, 16 px | Wide coupe, a small screen, one bubble |
| `mark-24.svg` | tray, 20 and 24 px | Coupe, monitor, two bubbles |
| `mark-32.svg` | tray, 32, 40 and 48 px | Coupe, monitor, chip with pins, two bubbles, 2 px stem |
| `mark.svg` | tray, 64 px and up | The concept's full drawing, recoloured |

The tray's not-online state has its own `tray-offline` set at the same sizes: the same tile, an empty coupe outline in grey and nothing rising from it, so the state reads by shape as well as colour (plan section 7).

### Pipeline

- The sources are `build/brand/src/*.svg`, written by hand in a small SVG subset: filled `rect`, `circle`, `ellipse` and `path` (M L H V C Q Z), groups with transforms, solid fills with opacity, the nonzero and evenodd rules. No strokes, text, images or scripts.
- `build/brand` is a Go program using only the standard library. It parses that subset (anything else is an error), draws each size with an anti-aliased scanline rasteriser, and writes:
  - `build/brand/out/soireehost.ico`: 16, 20, 24, 32, 40, 48, 64, 96, 128 and 256 px;
  - `internal/gui/tray-online.ico` and `tray-offline.ico`: 16 to 48 px, embedded in the control panel; Wails picks the image the tray's scaling needs;
  - `frontend/src/assets/brand/mark.svg`: a copy of the full source for the control panel's bundle;
  - `docs/brand/lockup-light.svg` and `lockup-dark.svg`: the mark beside the wordmark and tagline, for the README.
- `go test ./build/brand` fails when a committed icon differs from its source (compared by pixels, since PNG compression may change between Go releases) or a committed copy differs from its source.
- `build/build.ps1` runs `go run ./build/brand -syso cmd/soireehost/rsrc_windows_amd64.syso` before linking. The tool writes the COFF resource object itself: the images as `RT_ICON` resources and two `RT_GROUP_ICON` groups listing them, id 3 (where Wails looks for the window and tray icon, and the first group, which Explorer and Settings > Apps show) and id 32512 (the window class icon). The object has no timestamp, so two builds of one commit stay identical. The `.syso` is not committed (`.gitignore`).
- No manifest or version resource is added: the program's DPI and other behaviour stay as they were.

### Where the mark appears

- `soireehost.exe` in Explorer, on the taskbar and in Alt+Tab, in the window's title bar, on the UAC prompt for setup, and in Settings > Apps (`DisplayIcon` is the program's first icon).
- The notification-area icon, in both states.
- The control panel: beside the name at the top of the rail (24 px; the mark alone when the rail shows icons only), and at the head of the setup window (48 px). It is a bundled image (`img-src 'self' data:` already allows it), decorative (`alt=""`): the name is always written next to it.
- The README, as the lockup in the reader's theme.

### Not changed

- The accent rule of ADR-0009 stands: plum appears in the interface only on the primary button and the focus ring. The mark is a picture with its own fixed colours, not an interface colour.
- No font is added to the program. The wordmark is outlines in an SVG, not text in a font: "SoiréeHost" (with the accent the concept lacked) and the README's tagline "Local Hosting Control Center" (owner decision of 5 Dec 2026), set once in Space Grotesk Medium (SIL Open Font License 1.1, from `floriankarsten/space-grotesk` at commit `03507d0`) and kept in `build/brand/src/wordmark.svg`. The font file was deleted after the conversion. The concept set "Soiree" in weight 600, which upstream publishes only inside its variable font; both words use Medium (500) and differ by colour. `build/brand` composes `docs/brand/lockup-light.svg` and `lockup-dark.svg` (dark-theme text colours) from the mark and the wordmark, and the README shows the one matching the reader's theme.
- In the control panel the name stays text in the system font, as ADR-0009 requires; only the mark is added.

## Consequences

- Every icon in the repository has a source and a script; editing a generated file by hand fails the test.
- The rasteriser is about 150 lines of our own code instead of a dependency. It draws only what the sources use; a new shape type needs code and a test.
- The exe grows by the icon resource (about 30 KB).
- The owner approves the look before merging (changed screens, Phase 5 rule).
