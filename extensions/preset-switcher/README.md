# Preset Switcher

OpenChamber rail-panel extension: pick the active
`oh-my-opencode-slim` preset, inspect every agent seat, and save tuned
copies — without touching the terminal.

## What it does

- **Preset dropdown** lists every key in `presets` from
  `~/.config/opencode/oh-my-opencode-slim.json` (falls back to the
  `.jsonc` sibling, comments tolerated). The file's active preset is
  badged in the dropdown and next to the picker.
- **Seat cards** show one card per agent seat: name, full model string
  (fallback arrays render as `a / b`), and the effort level
  (`variant`) as a badge. An expandable `Skills & MCPs` section shows
  skills, `skills_add` / `skills_remove` when present, MCPs (`*` and
  `!name` get their own chip tones), and the raw seat JSON.
- **Edit mode** (View/Edit toggle) swaps cards for inputs: model and
  effort dropdowns list every value used by any preset (never filtered
  by the current value), with a `(custom…)` choice that reveals a
  free-text field for fallback JSON arrays or hand-typed values; and
  comma-separated skills / skills-add / skills-remove / MCP fields
  (clear the field to see all suggestions).
  Seats can be added (`+ Add seat`) and removed. Typing never steals
  focus; the Save-as button enables as soon as the draft is dirty.
- **Save as** writes the edited draft under a new preset name only.
  Names must match `^[A-Za-z0-9-_]+$`, existing names are refused, and
  the active `preset` pointer is left untouched. Top-level keys such as
  `$schema` are preserved.
- **Apply bar** (sticky bottom) writes `preset: "<selected>"` back to
  the preset file, then writes a reload-request trigger to
  `~/.config/openchamber/preset-switcher-reload-requested` containing
  `{ "at": "<iso>", "preset": "<selected>" }`. The entrypoint watcher
  performs the actual reload; the panel only requests it. If the draft
  has unsaved edits, Apply asks for a second click to confirm they will
  be discarded.

Missing file, invalid JSON, empty presets, over-limit files, and host
errors (`NOT_GRANTED`, `BAD_PATH`, `DENIED`, `HOST_TIMEOUT`, …) all
surface as plain-language banners. Nothing is logged; no secrets are
handled.

## Files

- `package.json` — manifest (`apiVersion: 1`, panel
  `preset-switcher`, `page: true`, filesystem grants for
  `~/.config/opencode/**` and `~/.config/openchamber/**`). No service,
  no network origins.
- `panel/index.html` — shell + theme-aware CSS (host `--oc-*` tokens
  with standalone fallbacks).
- `panel/main.js` — classic IIFE, dependency-free. Speaks the
  `openchamber.sdk` postMessage wire (`hello`, `ready`, `file-read`,
  `file-write`, `toast`) directly so no bundling is needed.

## Open it locally for review

The panel degrades gracefully outside the host:

1. `cd extensions/preset-switcher/panel && python3 -m http.server 8123`
   (or just open `index.html` from disk).
2. Open `http://localhost:8123/` — with no host handshake it shows a
   **preview** banner with sample presets after ~1.5 s.
3. Exercise it: switch presets in the dropdown, expand a seat's
   `Skills & MCPs`, toggle **Edit**, change a model, and **Save as**
   `my-copy` — all in-memory in preview.
4. Click **Apply** while edits are dirty to see the two-click
   discard-confirm, then confirm.

Inside OpenChamber, install this folder as an extension (Settings →
Extensions), approve the Filesystem capability when asked, and open
**Preset Switcher** from the rail. The preview banner disappears and
reads/writes go to the live files.
