# pii-restore

Per-session restored view for the Presidio PII redaction stack. Paste
token-bearing message text, resolve each token through the PII plugin
loopback, and read the raw values back — in this view only. The host chat
transcript keeps the redacted text; nothing here writes back to it.

Guest extension, no build step: plain HTML + IIFE JS panel, plain Node
service. Follows the `preset-switcher` packaging pattern.

## Layout

- `package.json` — the OpenChamber guest manifest (`apiVersion: 1`).
- `panel/index.html` + `panel/main.js` — the rail panel (dependency-free IIFE
  over the `openchamber.sdk` postMessage wire).
- `service/main.js` — host-spawned loopback forwarder (plain Node, no deps).

## Contract

- **Upstream:** the PII plugin loopback at `http://127.0.0.1:7331`,
  `POST /restore`. Host and port are constants in `service/main.js`; only the
  secret comes from the environment.
- **Shared secret:** the service sends `x-pii-restore-secret: <value>` upstream,
  where `<value>` is `HARNESS_PII_RESTORE_SECRET` at service runtime, injected
  per install by the entrypoint environment (lane D). The value is never
  hardcoded, never logged, and never sent to the panel. When it is absent the
  service fails closed (HTTP 500) instead of calling upstream unauthenticated.
- **Panel → service:** `serviceRequest { method: 'POST', path: '/restore',
  body: '{"tokens": ["EMAIL_…", …]}' }`. Exact tokens only (lookup-only — no
  list/enumerate endpoint here or upstream).
- **Plugin `/restore` shape (proposed; plugin lane owns the plugin side):**
  request `{ "tokens": ["TYPE_<12hex>", …] }`, response
  `{ "values": { "<TOKEN>": "<raw>" }, "unknown": ["<TOKEN>"],
  "blocked": ["<TOKEN>"] }`. The panel parses defensively: any token missing
  from all three lists renders as unknown.
- **Grants:** `service` (loopback proxy) + `transcript` via `sessionEvents`
  (`turn-finished` with `content: true`), which scopes restore to this
  session's model-bound context. The service acknowledges `/session-events`
  and drops every event — it keeps no transcript and no vault.

## Panel behavior

- **States:** `idle` → `resolving` → `resolved`, plus `error` (sidecar/plugin
  down, bad secret, unknown token, no tokens found). Each state is announced
  in the status row.
- **Tokens:** `TYPE_` + 12 lowercase hex (e.g. `EMAIL_9f2ac41bd07e`), scanned
  from pasted text only. Capped at 200 tokens per call; overflow warns and
  resolves the first 200.
- **Markers:** `[IP_BLOCKED]` / `[SECRET_BLOCKED]` are never sent upstream and
  render as non-restorable chips — they have no stored value by design.
- **Copy affordance:** “Copy restored view” copies the plain-text restored
  rendering via the host clipboard (with an in-page fallback).
- **No persistence:** resolved raw values live in memory only. Editing or
  clearing the input drops them; the panel makes no storage or file calls.
  See the header comment in `panel/main.js`.
