# extensions/

## Responsibility

Bundled OpenChamber guest extension(s) for the harness. `preset-switcher`
is a rail-panel extension (guest manifest `apiVersion: 1`, no service, no
network) that manages oh-my-opencode-slim presets: it lists every preset in
`~/.config/opencode/oh-my-opencode-slim.json` (`.jsonc` fallback), shows one
expandable seat card per agent (model + effort badge, skills/MCP chips), edits
seats inside collapsible cards, saves a user-made preset in place (Save) or
under a new name (Save-as), deletes user-created presets (presets the image
preseeds are protected, as is the active
preset), and applies the selected preset by
rewriting the file plus a reload-trigger the entrypoint watches. Panel detail
(including the installed-only skill sources and per-seat remove lists) lives
in `preset-switcher/README.md`.

`pii-restore` is a rail-panel + host-spawned service extension (guest manifest
`apiVersion: 1`) that resolves redaction tokens through the PII plugin
loopback: the panel scans pasted text for tokens, the service forwards the
exact token list to `http://127.0.0.1:7331/restore`. Lookup-only — no
list/enumerate endpoint anywhere, no transcript writes, resolved values live in
panel memory only. Panel/service detail lives in `pii-restore/README.md` and
the header comments of `pii-restore/panel/main.js` / `pii-restore/service/main.js`.

`pii-audit` is a read-only audit-log reader extension (guest manifest
`apiVersion: 1`, panel + page + host service). Its service tails
`~/.local/share/pii-plugin/audit.jsonl` newest-first (`POST /audit`:
server-side filters + paging over a bounded ~1 MiB tail scan, partial-line
tolerant) and forwards restore lookups to the plugin loopback (`POST /restore`,
≤200 tokens/batch, authenticated with `x-harness-pii-secret` from
`restore.secret`, fails closed). The panel renders time | token | type |
rehydrated value | session with a `role=switch` reveal that is off by default;
batched `/restore` fetches happen only while it is on, and the token→raw map is
dropped from memory on off/clear/page/filter/hide/unload. Metadata stays
browsable when resolution fails. Block rows are never sent upstream. Detail in
`pii-audit/README.md`.

This map covers packaging and wiring only.

## Design

- **Panel-only guest, classic IIFE** (`preset-switcher`): `panel/index.html` +
  dependency-free `panel/main.js` speaking the `openchamber.sdk` postMessage wire
  (`hello`/`ready`/`file-read`/`file-write`/`file-list`/`toast`). No bundling,
  no CDN (guest CSP allows self/data/blob only), host theme tokens mirrored
  onto the document root.
- **Panel + service guest, classic IIFE** (`pii-restore`): `panel/index.html` +
  dependency-free IIFE `panel/main.js` over the same wire with kebab-case
  types (`service-request`, `clipboard-write`, `toast`; 20s `HOST_TIMEOUT`).
  `service/main.js` is a plain-Node loopback forwarder: `POST /restore` with the
  exact `{ tokens: [...] }` body to the plugin loopback, answer passed straight
  back. Outbound auth is `x-harness-pii-secret` from
  `~/.local/share/pii-plugin/restore.secret` (mode 0600, read per request);
  `HARNESS_PII_RESTORE_SECRET` / `HARNESS_PII_RESTORE_SECRET_FILE` are
  manual/test overrides only. Absent secret fails closed (HTTP 500), never
  unauthenticated upstream. `/session-events` acknowledges and drops everything.
- **Filesystem grants, no secrets** (`preset-switcher`): `contributes.filesystem`
  covers `~/.config/opencode/**`, `~/.config/openchamber/**`, `~/.agents/**`,
  `~/.claude/**`, plus the `files` capability for project-relative skill
  dirs. Missing/denied sources are silent skips; the 2 MB read cap and
  `console.info('[ps] build <version>')` staleness line stay.
- **Suggestion unions are additive-only** (`preset-switcher`): preset-file values,
  static fallbacks (`*` first), `opencode.json` `mcp`/`mcp.servers` keys,
  `disabled_mcps`, installed-skills records, and on-disk skill dirs merge
  without ever clearing each other. Skills dropdowns are installed-only
  (no bundled/catalog guesses); Skills-to-remove is per-seat and expands
  `*` to the full installed union. MCP add/remove inputs fold into the
  single `mcps` array on save (`!name` exclusions; never `mcps_add` keys —
  the slim schema has no such fields).
- **Multi-select checkbox dropdowns** (`preset-switcher`, all comma fields):
  picks accumulate with no focus loss, free-text input stays beside each
  for custom/`!` entries, close on outside-click/Escape. Banners render on
  a solid surface and are dismissable (×); the delete-arm hint uses the
  info tone.
- **Version as identity**: `package.json` `version` is bumped on every
  functional change (Settings card + devtools/panel build line), because folder
  installs keep no other build marker.

## Flow

`preset-switcher`:

1. **Load** — `file-read` the slim JSON (`.jsonc` fallback, comment-tolerant);
   missing/invalid/empty renders a plain-language banner, never an empty
   success.
2. **Inspect** — preset dropdown (active badged) → seat cards with variant
   badges and expandable Skills/MCPs; native `<select>` for single-value
   Model/Effort (plus `(custom…)` free text), checkbox multi-select
   dropdowns for comma fields.
3. **Save** — writes the edited draft in place over the selected preset when
   it is not preseeded by the image; preseeded presets are refused (Save-as is
   offered instead). Overriding the active preset also writes the reload
   trigger; a `extends` count hint reports inheritors.
4. **Save-as** — draft validation, name `^[A-Za-z0-9-_]+$`, existing names
   refused; writes the file, selects the new preset, never touches active.
5. **Delete** — two-click confirm; blocked for preseeded presets (the
   entrypoint restores them) and the active preset; removes the key, writes
   the file, falls back to the active (or first) preset. Never writes the
   reload trigger.
6. **Apply** — writes `preset = <selected>`, then the trigger file
   `~/.config/openchamber/preset-switcher-reload-requested`; the entrypoint
   watcher performs the authenticated `POST /api/config/reload`.

`pii-restore`:

1. **Paste** — only pasted text is scanned (`TYPE_<12 uppercase hex>`, max
   200/call); legacy `[X_BLOCKED]` markers from older deployments are shown as
   non-restorable, and no marker is ever produced by the current plugin.
2. **Reveal** — `service-request POST /restore` → service → plugin loopback;
   restored values render as a view-only overlay, unknown/refused tokens stay
   visibly unrestored.
3. **Clear/Copy** — Clear drops resolved values from memory; Copy uses
   `clipboard-write` with an in-page fallback.

## Integration

- **Manifests** (`package.json`, `apiVersion: 1`, `engines.openchamber >=1.22.0`):
  `preset-switcher` contributes panel id `preset-switcher` + `page: true`;
  `pii-restore` contributes panel id `pii-restore` + `page: true` + `service`
  (`entry: service/main.js`, `runtime: host`) + `sessionEvents`
  (`turn-finished`, `content: true`). New capabilities need one re-approval
  (entrypoint auto-grants the requested list).
- **Dockerfile** — `COPY extensions/preset-switcher …`,
  `COPY extensions/pii-restore …` and `COPY extensions/pii-audit …` under
  `/opt/harness/extensions/`
  (last layers: panel edits invalidate only theirs).
- **docker-compose.yml** — `./extensions/<id>:/opt/harness/extensions/<id>:ro`
  live-mounts the working tree over the image copy, so the folder install
  always serves current sources.
- **scripts/docker-entrypoint.sh** (`preset_switcher_main`, `pii_restore_main`,
  `pii_audit_main`,
  both fail-open background): wait for `/health`, log in with
  `OPENCHAMBER_UI_PASSWORD`, folder-install via `POST /api/guests` when
  unlisted, grant the exact requested capability list. The preset-switcher lane
  then watches its reload-trigger file and calls
  `POST http://127.0.0.1:$PORT/api/config/reload` (managed-OpenCode restart;
  evidence in the installed `@openchamber/web` `core-routes.js`).
- **Verification** — `pii-restore`: `node service/self-test.js` (fake plugin +
  real service, synthetic data, `N checks passed`) and, inside a deployed
  container, `node scripts/verify-restore-path.ts` as the live end-to-end probe.
  `pii-audit`: `node service/self-test.js` (fake audit file + fake plugin +
  real service; tail order, filters, paging, partial last line, restore
  forward, >200-batch refusal, missing-secret fail-closed).
