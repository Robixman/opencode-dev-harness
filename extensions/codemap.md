# extensions/

## Responsibility

Bundled OpenChamber guest extension(s) for the harness. `preset-switcher`
is a rail-panel extension (guest manifest `apiVersion: 1`, no service, no
network) that manages oh-my-opencode-slim presets: it lists every preset in
`~/.config/opencode/oh-my-opencode-slim.json` (`.jsonc` fallback), shows one
expandable seat card per agent (model + effort badge, skills/MCP chips), edits
seats inside collapsible cards, saves edits only under a new name (Save-as),
deletes user-created presets (built-ins `openai`/`opencode-go`/`default-go`
and the active preset are protected), and applies the selected preset by
rewriting the file plus a reload-trigger the entrypoint watches. Panel detail
(including the installed-only skill sources and per-seat remove lists) lives
in `preset-switcher/README.md`; this map covers packaging and wiring only.

## Design

- **Panel-only guest, classic IIFE**: `panel/index.html` + dependency-free
  `panel/main.js` speaking the `openchamber.sdk` postMessage wire
  (`hello`/`ready`/`file-read`/`file-write`/`file-list`/`toast`). No bundling,
  no CDN (guest CSP allows self/data/blob only), host theme tokens mirrored
  onto the document root.
- **Filesystem grants, no secrets**: `contributes.filesystem` covers
  `~/.config/opencode/**`, `~/.config/openchamber/**`, `~/.agents/**`,
  `~/.claude/**`, plus the `files` capability for project-relative skill
  dirs. Missing/denied sources are silent skips; the 2 MB read cap and
  `console.info('[ps] build <version>')` staleness line stay.
- **Suggestion unions are additive-only**: preset-file values, static
  fallbacks (`*` first), `opencode.json` `mcp`/`mcp.servers` keys,
  `disabled_mcps`, installed-skills records, and on-disk skill dirs merge
  without ever clearing each other. Skills dropdowns are installed-only
  (no bundled/catalog guesses); Skills-to-remove is per-seat and expands
  `*` to the full installed union. MCP add/remove inputs fold into the
  single `mcps` array on save (`!name` exclusions; never `mcps_add` keys —
  the slim schema has no such fields).
- **Multi-select checkbox dropdowns** on all comma fields (Skills,
  Skills-to-add, Skills-to-remove, MCPs, MCPs-to-add, MCPs-to-remove):
  picks accumulate with no focus loss, free-text input stays beside each
  for custom/`!` entries, close on outside-click/Escape. Banners render on
  a solid surface and are dismissable (×); the delete-arm hint uses the
  info tone.
- **Version as identity**: `package.json` `version` is bumped on every
  functional change (Settings card + devtools build line), because folder
  installs keep no other build marker.

## Flow

1. **Load** — `file-read` the slim JSON (`.jsonc` fallback, comment-tolerant);
   missing/invalid/empty renders a plain-language banner, never an empty
   success.
2. **Inspect** — preset dropdown (active badged) → seat cards with variant
   badges and expandable Skills/MCPs; native `<select>` for single-value
   Model/Effort (plus `(custom…)` free text), checkbox multi-select
   dropdowns for comma fields.
3. **Save-as** — draft validation, name `^[A-Za-z0-9-_]+$`, existing names
   refused; writes the file, selects the new preset, never touches active.
4. **Delete** — two-click confirm; blocked for built-ins and the active
   preset; removes the key, writes the file, falls back to the active (or
   first) preset. Never writes the reload trigger.
5. **Apply** — writes `preset = <selected>`, then the trigger file
   `~/.config/openchamber/preset-switcher-reload-requested`; the entrypoint
   watcher performs the authenticated `POST /api/config/reload`.

## Integration

- **Manifest** (`package.json`): panel id `preset-switcher`, `page: true`,
  `engines.openchamber >=1.22.0`. New capabilities/filesystem entries need
  one re-approval (entrypoint auto-grants the requested list).
- **Dockerfile** — `COPY extensions/preset-switcher
  /opt/harness/extensions/preset-switcher` (last layer: panel edits
  invalidate only it).
- **docker-compose.yml** — `./extensions/preset-switcher:/opt/harness/extensions/preset-switcher:ro`
  live-mounts the working tree over the image copy, so the folder install
  always serves current sources.
- **scripts/docker-entrypoint.sh** (`preset_switcher_main`, fail-open
  background): waits for `/health`, logs in with `OPENCHAMBER_UI_PASSWORD`,
  folder-installs via `POST /api/guests` when unlisted, grants the exact
  requested capability list, then watches the trigger file and reloads.
- **Reload endpoint**: `POST http://127.0.0.1:$PORT/api/config/reload`
  (managed-OpenCode restart; evidence in the installed
  `@openchamber/web` `core-routes.js`).
