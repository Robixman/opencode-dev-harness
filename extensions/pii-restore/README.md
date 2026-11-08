# pii-restore

Per-session restored view for the Presidio PII redaction stack. Paste
token-bearing message text, resolve each token through the PII plugin
loopback, and read the raw values back — in this view only. The panel never
writes to the host transcript; with `HARNESS_PII_RESTORE_OUTPUT=1` (default)
model output is already restored before it is persisted, so the panel is a
recovery path for older transcripts and for tokens that could not be restored.

Guest extension, no build step: plain HTML + IIFE JS panel, plain Node
service. Follows the `preset-switcher` packaging pattern.

## Layout

- `package.json` — the OpenChamber guest manifest (`apiVersion: 1`).
- `panel/index.html` + `panel/main.js` — the rail panel (dependency-free IIFE
  over the `openchamber.sdk` postMessage wire).
- `service/main.js` — host-spawned loopback forwarder (plain Node, no deps).
- `service/self-test.js` — dependency-free smoke test: fake plugin + the real
  service, synthetic data only.

## Contract

- **Upstream:** the PII plugin loopback at `http://127.0.0.1:7331`,
  `POST /restore`. The host stays `127.0.0.1`; the port is a default that
  `HARNESS_PII_RESTORE_PORT` can override for tests.
- **Shared secret (file handoff):** the service sends
  `x-harness-pii-secret: <value>` upstream, the header the plugin's restore
  server accepts and documents. OpenChamber spawns guest services with a strict
  env allowlist (PATH, HOME, TMPDIR, locale and XDG dirs — nothing else), so
  the per-install secret cannot arrive as an environment variable. The PII
  plugin therefore writes its effective restore secret to
  `~/.local/share/pii-plugin/restore.secret` (mode 0600, same user) whenever
  its restore server is enabled, and this service reads that file on every
  request (a late plugin write needs no service restart). The
  `HARNESS_PII_RESTORE_SECRET` and `HARNESS_PII_RESTORE_SECRET_FILE` env vars
  are overrides for manual/test runs only. The value is never hardcoded, never
  logged, and never sent to the panel. When it is absent the service fails
  closed (HTTP 500) instead of calling upstream unauthenticated.
- **Panel → service:** `serviceRequest { method: 'POST', path: '/restore',
  body: '{"tokens": ["EMAIL_…", …]}' }`. Exact tokens only (lookup-only — no
  list/enumerate endpoint here or upstream).
- **Plugin `/restore` shape:** request `{ "tokens": ["TYPE_<12hex>", …] }`,
  response `{ "restored": { "<TOKEN>": "<raw>" } }`. Unknown tokens are simply
  absent from `restored`; there is no list/enumerate route and no separate
  `unknown` / `blocked` list. The panel renders every requested token without
  a restored value as unknown.
- **Grants:** `service` (loopback proxy) + `transcript` via `sessionEvents`
  (`turn-finished` with `content: true`), which scopes restore to this
  session's model-bound context. The service acknowledges `/session-events`
  and drops every event — it keeps no transcript and no vault.

## Panel behavior

- **States:** `idle` → `resolving` → `resolved`, plus `error` (sidecar/plugin
  down, bad secret, unknown token, no tokens found). Each state is announced
  in the status row.
- **Tokens:** uppercase `TYPE` (underscores allowed, e.g. `CREDIT_CARD`) + `_`
  + exactly 12 uppercase hex (e.g. `EMAIL_9F2AC41BD07E`,
  `CREDIT_CARD_ABCDEF123456`), scanned from pasted text only. Lowercase hex and
  legacy digits-only placeholders such as `EMP_00123` are not scanned. Capped at
  200 tokens per call; overflow warns and resolves the first 200.
- **Markers:** legacy `[IP_BLOCKED]` / `[SECRET_BLOCKED]` (older builds) are
  never sent upstream and render as non-restorable chips — they have no stored
  value. The current plugin no longer emits markers: every detection tokenizes.
- **Copy affordance:** “Copy restored view” copies the plain-text restored
  rendering via the host clipboard (with an in-page fallback).
- **No persistence:** resolved raw values live in memory only. Editing or
  clearing the input drops them; the panel makes no storage or file calls.
  See the header comment in `panel/main.js`.

## Verification

Run the service smoke test (fake plugin + the real service, synthetic data, no
network or running harness needed):

```sh
node service/self-test.js                          # from this directory
node extensions/pii-restore/service/self-test.js   # from the repo root
```

It prints `PASS` lines and `5 checks passed`, and exits non-zero on failure.

Inside a deployed harness container, the live end-to-end probe is
`node scripts/verify-restore-path.ts` (see its header for defaults and env).
