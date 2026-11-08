# pii-audit

Newest-first browser for the Presidio PII redaction journal. The panel shows
audit **metadata only** (time, token, type, session, decision, rule, seam,
recognizer, score, `value_hmac`); raw values never appear in the audit file
and never pass through `POST /audit`. An opt-in reveal switch resolves the
visible page's tokens through the PII plugin loopback into an in-memory,
masked-by-default Value column.

Guest extension, no build step: plain HTML + IIFE JS panel, plain Node
service. Follows the `pii-restore` packaging pattern.

## Layout

- `package.json` — the OpenChamber guest manifest (`apiVersion: 1`).
- `panel/index.html` + `panel/main.js` — the audit page (dependency-free IIFE
  over the `openchamber.sdk` postMessage wire).
- `service/main.js` — host-spawned audit tailer + restore loopback forwarder
  (plain Node, no deps).
- `service/self-test.js` — dependency-free smoke test: fake audit file + fake
  plugin + the real service, synthetic data only.

## Contract

- **Audit source:** the PII plugin's append-only `<state>/audit.jsonl`
  (default `~/.local/share/pii-plugin/audit.jsonl`, mode 0600). One JSON
  object per line: `{ v, ts, mode, policy_version, key_id, session_id, seam,
  rule, decision, entity_type, token, value_hmac, recognizer, score }`; absent
  `direction` means `mint` (old lines stay valid). Host-runtime services read
  files directly as the same OS user, so no `filesystem` grant is involved —
  the `pii-restore` service reads its secret file the same way; the panel never
  reads files directly and never writes. The panel marks `direction: restore`
  rows with a `restore` chip beside the type (no chip = mint), and the row
  detail repeats the direction.
- **Panel → service:** `serviceRequest { method: 'POST', path: '/audit',
  body: '{"filters": {"types": [...], "sessions": [...], "decision": "all",
  "dateFrom": 173…, "dateTo": 173…, "search": "…"}, "page": 1,
  "pageSize": 50}' }`. The service tails the file newest-first and answers
  `{ "total": N, "rows": […], "cursor": <next 1-based page | null>,
  "page": 1, "pageSize": 50, "pages": 4 }`. `cursor` is `null` on the last
  page. Decision filter: `"all"` (no filter), `"mint"` (direction absent or
  `mint` with decision `tokenize`/`shadow_tokenize`), `"restore"` (direction
  `restore`), `"block"` (decision `block`/`shadow_block`; block rows are always
  mint-direction). Legacy `"tokenize"` and exact decision values still match.
- **Caps:** at most the newest ~1 MiB of `audit.jsonl` is scanned per request
  (older entries are out of window), at most 20,000 lines are parsed, and
  `pageSize` is clamped to 1–200. Unparsable lines are skipped, never fatal
  (partial first line from a mid-file window, partial last line from a racing
  append).
- **Reveal:** `serviceRequest { method: 'POST', path: '/restore',
  body: '{"tokens": ["EMAIL_…", …]}' }`. At most 200 tokens per batch (400
  otherwise); the exact token list is forwarded to the plugin loopback (see
  below) and the `"restored"` map is passed straight back. Block rows mint no
  token and the panel never sends them. Reveal is scoped to the audit tail, not
  the current session: any token present in the tail — including tokens minted
  in other sessions — can be resolved. That is the single-operator,
  password-gated trust model.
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
  logged, and never sent to the panel. When it is absent, `/restore` fails
  closed (HTTP 500) instead of calling upstream unauthenticated — while
  `/audit` keeps serving metadata.
- **Grants:** `service` (audit tail + restore proxy). The manifest also lists
  the audit file under `filesystem`, but a host-runtime service reads it
  directly as the same user; that entry is declarative, not the access path
  (same precedent as `pii-restore`). No transcript subscription, no vault, no
  raw values anywhere outside the panel's in-memory revealed view.

## Masking guarantee

The Value column renders `••••••` until the reveal switch (role=switch,
default OFF) is turned on for the visible page. On ON, the panel resolves
only that page's non-block tokens in one batch (≤200) and fills in cells that
returned a raw value; anything unmapped stays masked with its reason. The
token→raw map is dropped — and the column re-renders masked — on switch OFF,
Clear, page or filter changes, page hide, and unload. Legacy block rows (the
`block` policy was abolished 2026-11-08; only historical audit files carry
them) render a `— blocked` chip and are excluded from every restore batch.

## Session names

Rows carry `session_id`. The panel resolves a display name only from host
`ready`/`session` messages for the current session; without one it falls back
to the truncated id (`ses_abc123…`, full id in the cell title). Historical
session titles are deferred (no host history API is queried).

## Failure semantics

- `NOT_GRANTED` / approval missing → host rejects `service-request`; the
  panel shows a “Not approved” banner with the Settings remedy.
- `SERVICE_FAILED` / service down → the audit query shows an error banner;
  retry after reopening the panel.
- `RESTORE_DOWN` (sidecar unreachable, bad secret, timed out) → a warning
  banner; the metadata listing stays browsable and values stay masked.
- Metadata queries never fail closed on a missing restore secret; only
  `/restore` does (HTTP 500).

## Verification

Run the service smoke test (fake audit file + fake plugin + the real service,
synthetic data, no network or running harness needed):

```sh
node service/self-test.js                          # from this directory
node extensions/pii-audit/service/self-test.js     # from the repo root
```

It prints `PASS` lines and a `18 checks passed` summary, and exits non-zero on
failure. The batch covers the mint/restore/block filter split, an empty audit
file and a partial trailing line as well as the restore-secret handoff. The
panel itself is syntax-checked with `node --check`; its
filter/pager/mask-clear paths are exercised against a live host (open the
PII Audit Log page, filter, page, toggle reveal, hide the tab).
