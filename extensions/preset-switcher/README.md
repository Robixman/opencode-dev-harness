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
  effort dropdowns list every known value — the live OpenCode catalog
  (see below), plus every value used by any preset (never filtered
  by the current value) — with a `(custom…)` choice that reveals a
  free-text field for fallback JSON arrays or hand-typed values; and
  comma-separated skills / skills-add / skills-remove / MCP fields
  (clear the field to see all suggestions).
  Seats can be added (`+ Add seat`) and removed. Typing never steals
  focus; the Save and Save-as buttons enable as soon as the draft is dirty.
- **Save** (in-place) writes the edited draft back over the *selected*
  preset. Offered only for presets not preseeded by the image
  (user-created ones); a preseeded preset shows a note pointing to
  Save as. Overriding the currently active preset also writes the
  reload-request trigger (same as Apply); overriding a non-active
  preset does not. A small hint reports how many other presets
  `extend` the one being overridden, since they pick the change up
  on their next apply or reload.
- **Save as** writes the edited draft under a new preset name only.
  Names must match `^[A-Za-z0-9-_]+$`, existing names are refused, and
  the active `preset` pointer is left untouched. Top-level keys such as
  `$schema` are preserved.
- **Delete** removes the selected preset. Presets preseeded by the
  image are refused — they are part of the image's seed (the seed-file
  ones are even re-added on every start) — and the hint says so.
  Delete never moves the active `preset` pointer.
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

## Model catalog snapshot

The panel can only read files, so it cannot query the live OpenCode
model catalog itself. The entrypoint publishes it: after the server is
healthy, `preset_switcher_models_main` writes
`$OPENCHAMBER_DATA_DIR/preset-switcher-models.json`
(`{ "version": 1, "updatedAt": "<iso>", "models": ["provider/model", …] }`,
atomic tmp+`mv`, mode `0600`, fail-open) from ``opencode api get
/api/model`, refreshed once more after ~20 s for late-registering
providers. The panel merges that list into the Model dropdown
alongside preset-used models and `opencode.json` providers; a
missing or stale snapshot simply falls back to the file-based values.

## Preseeded preset list

The panel also needs to tell presets baked by the image from the ones
you made. The entrypoint publishes
`$OPENCHAMBER_DATA_DIR/preset-switcher-preseeded.json`
(`{ "version": 1, "names": ["default-go", …] }`, atomic tmp+`mv`, mode
`0600`, fail-open) from the image's seed presets on every start. The
panel reads it to refuse in-place Save and Delete on those names; if
the marker is missing it falls back to a built-in list of the known
seed names.

## Files

- `package.json` — manifest (`apiVersion: 1`, panel
  `preset-switcher`, `page: true`, `files` capability plus filesystem
  grants for `~/.config/opencode/**`, `~/.config/openchamber/**`,
  `~/.agents/**` and `~/.claude/**`). No service,
  no network origins.
- `panel/index.html` — shell + theme-aware CSS (host `--oc-*` tokens
  with standalone fallbacks).
- `panel/main.js` — classic IIFE, dependency-free. Speaks the
  `openchamber.sdk` postMessage wire (`hello`, `ready`, `file-read`,
  `file-write`, `file-list`, `toast`) directly so no bundling is needed.

## No build step

There is nothing to compile: the panel ships as the source files above
(zero dependencies, no TypeScript, no bundler — `openchamber-guest-bundle`
is only needed for TS sources). The `Dockerfile` copies the folder into
the image, and `docker-compose.yml` live-mounts the working tree over
that copy, so editing the sources and recreating the container
(`docker compose up -d`) is the whole "build". Bump `version` in
`package.json` (and the `[ps] build` line in `main.js`) on every
functional change so the Settings card tells builds apart.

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
