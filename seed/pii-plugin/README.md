# harness-pii — model-bound PII redaction for OpenCode

No-build OpenCode **Effect plugin** that redacts personally identifiable
information only in the copy of a session request that goes to the model
provider. The OpenCode/OpenChamber transcript stays raw, so the UI keeps showing
the user's original text.

```text
OpenCode transcript (raw, persisted)
        │
        ├─ session.context request copy ──► Presidio /analyze + in-plugin patterns
        │        └─► deterministic tokens (every detection, incl. secrets/public IPs)
        │              └─► encrypted vault append, then audit append
        │
        ├─ session.http.request final body ──► in-plugin patterns only
        │        └─► same tokenizer/vault; tokenize, never abort
        │
        ├─ session.http.response ──► streamed restore of vault-known tokens
        │        └─► assistant text + tool-call deltas persisted raw
        │
        ├─ tool.execute.before ──► restore tokens in tool arguments
        │        └─► subagents/edits/shell run on the real value
        │
        ▼
provider sees redacted content only
```

`sessions.prompt` and `tool.execute.after` are deliberately not used: they run
pre-persist and would redact the UI transcript. `http.response` **is** used, but
only to restore tokens in the opposite direction, with an incremental transform
that never buffers the whole provider stream.

## Files

| File | Responsibility |
|---|---|
| `index.ts` | default-export `{ id: "harness-pii", effect }`; registers the two seams, modes, restore server |
| `analyze-client.ts` | `POST /analyze`, `GET /recognizers`, `HARNESS_PII_TIMEOUT_MS` (default 8000) |
| `patterns.ts` | in-plugin engine compiled from sidecar `/recognizers`; embedded fallback; secret/IP/ID patterns |
| `tokenize.ts` | HMAC tokens, per-type normalisation, placeholder pass-through, URL protection, IP allowlist |
| `redact.ts` | single span-merge/redaction pipeline shared by both seams |
| `seams.ts` | primary/second-chance orchestration (Effect-free, used by `index.ts` and the self-test) |
| `body-rewrite.ts` | second-chance JSON string-value walk, re-serialise, string fallback; pattern redaction on every value, reverse-index rewrite on message-content paths only |
| `vault.ts` | append-only AES-256-GCM JSONL vault, data-key files, rotation, exact lookup |
| `audit.ts` | append-only audit JSONL with keyed `value_hmac` and no raw values |
| `cache.ts` | LRU analysis cache and per-session part-skip set |
| `heartbeat.ts` | liveness beat file for the verify gate (best-effort, unref'd 60s timer) |
| `log.ts` | stderr + file diagnostics sink (`<state>/pii.log`, never raw values) |
| `restore-server.ts` | loopback `127.0.0.1:7331` `/restore` endpoint, shared-secret auth |
| `restore-text.ts` | token→raw restore (exact + duplicated-label repair), streaming tail holder, raw→token reverse index |
| `http-restore.ts` | `session.http.response` streaming SSE/JSON restore; per-event fail-open |
| `config.ts` | environment schema, token-key loading, restore-secret derivation |
| `self-test.ts` | offline synthetic acceptance test |

Only Node builtins (`crypto`, `http`/`https`, `fs`, `path`, `os`) are imported,
plus the `effect` module that OpenCode's own V2 Effect-plugin runtime provides and
resolves to its host instance. The package has no npm dependencies and nothing is
installed at runtime.

## Registration

The plugin is a local directory. Point OpenCode's `plugins`/`plugin` config array
at this directory (the managed config layer must include it; see the harness
entrypoint). `package.json` exports both `"."` and `"./server"` as `index.ts`, so
the loader finds the server entry without a build step.

The directory must be writable only by the harness user; the plugin writes its
state under `HARNESS_PII_STATE_DIR`.

## Modes

| Mode | Primary `session.context` | Second chance `http.request` | Restore seams |
|---|---|---|---|
| `enforce` (default) | redacts the request copy; sidecar unreachable/timeout aborts the provider call unless degradation is enabled | rewrites the body; never aborts | `http.response` + `tool.execute.before` restore vault-known tokens |
| `shadow` | analyses and audits only; **no replacement** | analyses and audits only; **no replacement** | disabled (no tokens exist) |
| `off` | no hooks registered | no hooks registered | disabled |

`shadow` gates both seams, so there is no stealth-enforcement path. The mode is
embedded in `policy_version` (`pii-v1:shadow`), so cache and audit entries from
different modes cannot be confused.

Enforce degradation: set `HARNESS_PII_DEGRADE_SECOND_CHANCE=1` to fall back to
the in-plugin pattern engine (no NER) when the sidecar is down. The default is
fail-closed: a sidecar outage aborts the primary provider call.

### Seam ordering in practice

The documented model is primary-then-second-chance: `session.context` rewrites
the request copy, then `session.http.request` sees the final serialized body.
Audit timestamps over a long session show the opposite mix in the logs: the
primary does almost all tokenising (≈97% of `context/primary` decisions are
`tokenize`), while the second chance normally sees already-tokenised text and
records `keep` (≈99.9% of its decisions). A sporadic `second_chance/tokenize`
row can appear before the next primary cluster, so the host can fire
`http.request` early on some steps.

Both mutations still land in the outgoing body, and the known-token rule makes
either pass a no-op on spans the other already tokenised. Audit order is
therefore not a reliable seam-order signal; do not assume a fixed pre-pass.
The primary-then-backup model remains the design intent.

## Output restore (transcript stays raw)

Tokenising only the provider copy is not enough on its own: when a model copies
a token into its answer (for example the orchestrator's `subagent` prompt) that
token would be persisted verbatim, shown in the UI, and executed by the tool.
Two restore seams close that loop, both `enforce`-only:

- **`session.http.response`** transforms the provider response as it streams,
  before the host persists assistant text/tool-input deltas. A token split
  across provider chunks is held back by its tail and restored when complete.
  Only events that actually carry a token are re-serialised; a token-free body
  is forwarded byte-identically. Tool-argument fields are JSON-escaped before
  insertion. Each event fails open: an unexpected shape or parse error forwards
  the original bytes and logs a code-only line, so a restore bug can never fail
  the model call or trigger a provider retry.
- **`session.http.request`** transforms the final serialized provider body with
  the pattern engine (and IP/secret rules) on **every** JSON string value, but
  applies the raw→token reverse-index rewrite only inside message-content paths
  (`content`, `text`, `parts`, `system`, `systemInstruction`, `contents`,
  `input`, `prompt`), hard-denying provider metadata keys (`model`, `modelId`,
  `user`, `metadata`, …). The reverse index exists to re-tokenize restored
  transcript values, which never appear in provider metadata — a model ID in
  the `model` field is not a personal identifier, and rewriting it corrupts the
  call (observed live: provider 400 on `model: "PERSON_...-flash"`). An
  unparsable body falls back to string-level pattern redaction without the
  reverse-index pass. It never aborts: on any failure the original body is sent.
- **`tool.execute.before`** restores tokens in tool arguments before the tool
  runs (copy-on-write, never mutating the model-authored object). This covers
  subagent prompts, `edit.oldString` matching, shell commands and code-mode
  calls. `webfetch`/`websearch` (configurable through
  `HARNESS_PII_EGRESS_TOOLS`) are the exception: their arguments are
  re-tokenised so a model-authored URL cannot exfiltrate a raw value.

Restored values are remembered as `raw → token` in a bounded in-process index,
seeded at boot from the vault (NER-covered prefixes), and the primary/second
chance seams re-tokenise them before sending. That keeps the provider payload
byte-stable (deterministic HMAC) and closes the gap where a tool-call argument
is redacted with patterns only and would otherwise carry a restored PERSON/ORG
name to the provider.

Deployment note: restore travels over the HTTP transport. A provider that uses
the experimental WebSocket transport is not covered by `http.response`;
`tool.execute.before` still restores tool execution, but streamed assistant
text on a WS transport can keep tokens. OpenCode v2.4.6 (the pinned version)
uses HTTP SSE for the catalog providers, and while output restore is on the
plugin forces every provider's `settings.transport` to `"http"`
(`HARNESS_PII_HTTP_ONLY=1`, default). Set it to `0` to let providers keep their
WebSocket transport and accept tokens in streamed assistant text. An explicit
`transport: "websocket"` in a user's provider config still wins, because the
config layer is applied after plugin transforms.

OpenChamber's **Settings → Message stream transport** (Auto / WebSocket / SSE)
is a different link: it only selects how OpenChamber delivers
*already-published* OpenCode session events from its host to the browser
(`/api/global/event` relay, `packages/ui/src/sync/event-pipeline.ts` in
OpenChamber 2.6.1). Restore happens inside OpenCode before those events exist,
so Auto, WebSocket and SSE all show the restored raw text. The uncovered
transport is OpenCode's **provider** WebSocket transport (model
`transport: websocket`), which this dropdown does not select and which
`HARNESS_PII_HTTP_ONLY` disables for this stack.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `HARNESS_PII_MODE` | `enforce` | `enforce` / `shadow` / `off` |
| `HARNESS_PII_ANALYZER_URL` | `http://pii-analyzer:3000` | analyzer base URL |
| `HARNESS_PII_TIMEOUT_MS` | `8000` | primary seam timeout |
| `HARNESS_PII_ENTITIES` | see `config.ts` | comma/space list of Presidio entities; ORGANIZATION is absent by default (the sidecar keeps it in `labels_to_ignore`) |
| `HARNESS_PII_MULTILINGUAL` | on | second `/analyze` pass with the sidecar fallback language ("xx" → `xx_ent_wiki_sm`) **only for texts the primary pass scored no PERSON/LOCATION/ORG hit on**; merge adds only spans the primary pass left untouched. |
| `HARNESS_PII_IP_ALLOWLIST` | built-in loopback/private set | extra IPs, CIDRs or hostnames kept as-is |
| `HARNESS_PII_TOKEN_KEY` | per-install `<state>/token.key` | global harness token key material (recommended: 32+ random chars in `.env`) |
| `HARNESS_PII_SCOPE` | `global` | scope mixed into every token HMAC |
| `HARNESS_PII_POLICY_VERSION` | `pii-v1` | prefix of `policy_version` (mode is appended) |
| `HARNESS_PII_STATE_DIR` | `~/.local/share/pii-plugin` | vault/audit/key directory |
| `HARNESS_PII_LOG` | `<state>/pii.log` | diagnostics file (0600); never contains message text, tokens or raw values |
| `HARNESS_PII_CACHE_SIZE` | `1500` | LRU entries |
| `HARNESS_PII_ANALYZE_MAX_CHARS` | `50000` | larger strings use patterns only |
| `HARNESS_PII_DEGRADE_SECOND_CHANCE` | off | pattern-only fallback on sidecar failure |
| `HARNESS_PII_VAULT_KEY_FILE` | `<state>/vault.key` | current vault data-key file |
| `HARNESS_PII_VAULT_ROTATE` | off | rotate the vault data key at startup |
| `HARNESS_PII_RESTORE_ENABLED` | on | start the loopback restore server |
| `HARNESS_PII_RESTORE_OUTPUT` | on | restore tokens in model output and tool inputs |
| `HARNESS_PII_HTTP_ONLY` | on | force provider transport to HTTP so restore always applies |
| `HARNESS_PII_EGRESS_TOOLS` | `webfetch,websearch` | tool ids that keep tokens in their arguments |
| `HARNESS_PII_RESTORE_PORT` | `7331` | loopback restore port |
| `HARNESS_PII_RESTORE_SECRET` | derived from token key | shared secret for `/restore` |

When `HARNESS_PII_TOKEN_KEY` is absent, a 32-byte key is generated once and
persisted at `<state>/token.key` (0600). Set the env var in production so every
install/restart uses the same documented key.

## Sidecar contract

### `POST /analyze`

```json
{
  "text": "…one string…",
  "language": "en",
  "entities": ["EMAIL_ADDRESS", "PHONE_NUMBER", "PERSON"],
  "ad_hoc_recognizers": [
    {
      "name": "harness_employee_id",
      "supported_entity": "EMPLOYEE_ID",
      "supported_language": "en",
      "patterns": [{ "name": "employee_id", "regex": "…", "score": 0.95 }]
    }
  ]
}
```

Response may be a Presidio result array or an object with `results` / `data` /
`analyze_results`:

```json
[{ "entity_type": "EMAIL_ADDRESS", "start": 10, "end": 34, "score": 0.85 }]
```

### `GET /recognizers`

The plugin compiles pattern recognizers once at boot. Accepted shapes (all
normalised by `patterns.ts`):

```json
{
  "recognizers": [
    {
      "name": "email",
      "supported_entity": "EMAIL_ADDRESS",
      "patterns": [{ "name": "email", "regex": "…", "score": 0.9 }]
    }
  ]
}
```

An array of recognizers, a `{ "patterns": [...] }` object, or an
`{ "ENTITY": "regex" }` map also works. Invalid regexes are skipped. Upstream
Presidio returns only recognizer names (`["EmailRecognizer", …]`); those names
are matched against the embedded definitions so the sidecar still drives which
pattern families are active. If the sidecar is unreachable at boot, the full
embedded recognizer copy is used; live `/analyze` calls still provide NER and
sidecar-only recognizers.

A names-only sync must never drop in-plugin detection: the primary engine is
the synced set **plus the embedded harness-only patterns** (`SECRET`,
`EMPLOYEE_ID`, `SKU`, `ORDER`, `SITE`, `TENANT`, `SHIFT`, `BIN`, and any
builtin family the sync omitted). `withEmbeddedCustomPatterns()` enforces the
union and de-duplicates by entity + pattern name + source — the same guarantee
`adHocRecognizers()` already gives the per-request set, extended to the engine
that actually scans provider-bound text. Without it a production sync silently
lost every `SECRET` pattern (the registry has no secret recognizer) while
offline runs still caught them.

Overlapping spans resolve by entity priority: `SECRET` (100) > `EMAIL` (90) >
`CREDIT_CARD` (80) > `IBAN` (75) > `IP_ADDRESS` (70) > the internal-ID family
(`EMPLOYEE_ID`, `SKU`, `ORDER`, `SITE`, `TENANT`, `SHIFT`, `BIN`: 65) >
`PERSON` (60) > `LOCATION`/`ORG` (55) > `PHONE` (50). The IDs deliberately
outrank NER `PERSON`/`LOCATION`/`ORG` so a precise recognizer beats a broader
NER span over the same range (`SKU-7781` mints `SKU_…`, not `ORG_…`).

Sidecar spans are tightened before merging (`tightenSidecarSpan()`, sidecar
hits only — pattern-engine spans are already exact): a strict in-plugin email
match shrinks a Presidio span whose RFC-5322 `atext` class swallowed a `LABEL=`
prefix (`ECHO_ME=jana@…` → the 25-char address, marker kept), and a
whitespace-separated ID label is stripped when the remainder still matches the
value pattern (`SKU SKU-7781` → `SKU-7781`). Tightening only ever shrinks; a
no-match returns the span unchanged so a detection is never dropped.

One deliberate exception: sidecar spans that are implausible as their entity
values are dropped before merging and minting:

- **NER family (`PERSON`, `LOCATION`, `ORG`)** — code-shaped fragments
  (`nerSpanPlausible`): values shorter than 4 characters (operator decision,
  2026-11-08: "UI", "IP", "MAC", "AI", "A5", "GB", "ps", "-s" are always
  vocabulary), spans not starting with a letter (":** exit non-zero", "≥1
  token"), structural punctuation, `_`, camelCase shape, `+`, letter ratio
  below 0.5, file-suffix values (`Button.tsx`, `audit.jsonl`), ALL-CAPS
  acronyms (`API`, `SQL`, `PII`, `EADDRINUSE`), and lowercase-only words
  (`max`, `claude`, `vscode`). General-domain `en_core_web_lg` labels this
  vocabulary as entity spans at 0.85, and every mint is durable (vault +
  reverse index), so the shapes are dropped wholesale; the accepted cost is a
  rare genuine match inside the dropped shapes (an ALL-CAPS org like `IBM`, a
  name typed in lowercase, `3M`/`P&G`, a two-letter country code, a 1-3
  character name). Capitalised tech words that are org-shaped (`Safari`,
  `Django`, `Node`, `Panel`) and bare surnames emitted alone (`Kowalska`) are
  **not** covered by a shape rule and still mint — see "Residual false
  positives".
- **Internal-ID family (`EMPLOYEE_ID`, `SKU`, `ORDER`, `BIN`, `SITE`,
  `TENANT`, `SHIFT`)** — `idSpanPlausible` requires a digit in the value. With
  Presidio's default `global_regex_flags` (which include case-insensitivity),
  the registry patterns `BIN|...` and `ORDER|ORD` otherwise shadow the English
  words "binary"/"bind" and "ordinary"/"ordering"; a digit requirement is the
  class invariant (`bin_id`, `order_ref`).
- **Pattern-backed families** — the pattern engine's own validators
  (`spanShapeValid`: Luhn, IBAN mod-97, phone digit count, IP form) now apply to
  sidecar hits of the same entities, so a fragment phone (`16865`, 5 digits)
  minted by a Presidio recognizer is dropped.

Sidecar spans are also tightened for two whole-match artifacts: a running
email address delimited by quotes/backticks (`'jana@…`) shrinks to the bare
address so the vault never holds a phantom duplicate, and a whole-match NER
span that swallowed a leading label word (`Organization Acme Logistics Inc.`)
shrinks to the value itself (`NER_LABEL_PREFIX`).

Pattern-engine spans are never dropped by the NER/ID gates; names with
apostrophes, hyphens or dots (`O'Brien`, `Jean-Pierre`, `St. Mary's`) survive
the filter. The same plausibility predicates are applied when the restore
reverse index is seeded from the vault at boot, so already-vaulted junk spans
stop reaching the provider copy without rewriting the append-only vault.

### Residual false positives (accepted recall trade, reviewed 2026-11-10)

Shape rules cannot stop every mislabel without a lexicon, so these live
observations still mint **from user-authored conversation text** and are
accepted: capitalised tech words as `ORG`/`PERSON` (`Safari`, `Django`,
`Prisma`, `Express`, `Node`, `Panel`, `Markdown`, `Subagents`, `Gate`, `Next`),
bare surnames alone as a span value (`Kowalska`), a slash-joined doc fragment
(`SITE/TENANT` — "/" is deliberately never rejected, "St. Mary's" keeps it out
of the structural set), prose fragments ending in digits (`Exit 0`), multi-word
catalog phrases (`Muse Spark 1.3 Contributor`), a 9-digit space-grouped number
as `PHONE` (`0 3752 2072`), and Luhn-coinciding epoch timestamps as
`CREDIT_CARD` (≈10% of random 13-digit numbers, both sides of the check digit
already span the whole numeric token).

Operator decision 2026-11-10: harness-authored instruction text
(`event.system` and `role: "system"` messages) is **patterns-only** — no NER,
no reverse-index rewrite. Scanning it used to mint the tech-word class above
(`Markdown`, `Django`, date fragments like `Tue Nov`) into the append-only
vault on the **first request of every new session** (the vault is per-value,
while dedup caches are per-session), which then echoed back through restore
with no mint row to explain it. Pattern-shaped values in instructions (emails,
IPs, keys) stay tokenised; tool results keep NER (fetched content can carry
real PII). Reducing the capitalised-word class in *conversation* would still
need whitelisting or a stricter NER model; it stays open because the affected
tokens are short, stable and restorable.

### Vault hygiene for operators upgrading across the gate

Tokens minted before a gate tightening stay in the append-only vault and are
restored when the model repeats the token ("restore of vaulted values is never
gated"), so old junk values keep reappearing in restore rows until the vault is
cleared. After upgrading to the 2026-11-10 build (system text is patterns-only;
see the decision above), purge the accumulated vocabulary-worth of junk in the
same window: archive + truncate `vault.jsonl` (the plugin now honours the
shrunk file on the running process, no restart needed), or rotate
`HARNESS_DATA_DIR` for a full reset. The pii-audit panel also appends restore
rows for every revealed lookup (direction `restore`, session `—`), so clear the
panel feed only when its stale rows start to mislead triage.

Since 2026-11-08 (late build) the wipe also takes effect on the running
process, not only after a restart: `lookup()`/`has()` check the vault file
signature before serving memory (so a truncated or deleted `vault.jsonl` wins
over cached records/decrypted values), and the reload event reseeds the
raw→token reverse index — it drops wiped values on the first vault-touched
call, without restarting the harness.

The ad-hoc set sent with every `/analyze` call is the synced engine **plus the
embedded recognizers**: the sidecar registry cannot know entities the harness
defines itself (`SITE`, `TENANT`, `SECRET`, `SHIFT`, …), so building the set
from a successful sync alone would silently drop them from live traffic while
offline runs still caught them. The plugin's own `adHocRecognizers()` enforces
the union and de-duplicates by entity + pattern name; Presidio receives the
singular `supported_language` key its `PatternRecognizer(**dict)` constructor
requires (the plural key answers HTTP 400 for every ad-hoc-carrying call).

## Tokens

```text
TYPE_ + first 12 hex of HMAC-SHA256(key, scope \0 TYPE \0 normalised)
e.g. EMAIL_9F3A21C4D5E6
```

- The 12-hex (48-bit) width is intentional. Same value + same type + same scope →
  same token across steps, sessions and restarts; provider prompt caches stay
  coherent.
- Normalisation: emails lowercase; phones `+` plus digits (E.164 digits);
  names/locations/orgs casefolded; cards/IBAN spaces removed; IDs uppercase.
- Already-tokenised values (`TYPE_<8-16 hex>`, `EMP_001`-style sequence tokens and
  legacy `[X_BLOCKED]` markers from older deployments) pass through and are never
  re-minted. A hex-token shape counts as already tokenised only when the vault
  knows it, so a real internal ID such as `EMP_8FC6ED035FD3` is redacted instead
  of slipping through; sequence tokens, markers and vault-known tokens are always
  protected. Re-redaction is idempotent.
- URLs are protected: nothing inside an `http(s)://`, `ftp://`, `ws(s)://` or
  `mailto:` URL is tokenised. A secret embedded in a URL query is the exception:
  it is tokenised and vaulted like any other secret.
- Public IPs tokenize (restorable `IP_<token>`). Loopback/private/link-local IPs
  are kept raw: `127/8`, `::1`, `10/8`, `172.16/12`, `192.168/16`, `169.254/16`,
  `fc00::/7`, `fe80::/10`, `localhost`, `host.docker.internal`.
- Secrets tokenize (restorable `SECRET_<token>`), vaulted and audited but never
  logged as raw. Recognised families: PEM private keys, AWS access keys,
  OpenAI/Anthropic keys, GitHub tokens/PATs, Slack tokens, Google API keys,
  Stripe keys, JWTs and bearer tokens. There is **no block decision**: the value
  provider sees is always the token, and the token restores to the raw value at
  every output seam.
- Secrets and internal ID patterns are handled by the in-plugin engine; the
  sidecar is used for NER and its built-in pattern recognizers.

## Vault

`<state>/vault.jsonl`, append-only, mode 0600, one record per line:

```json
{"v":1,"ts":1730000000000,"key_id":"dk_0123456789abcdef","token":"EMAIL_9F3A21C4D5E6","nonce":"…","ciphertext":"…"}
```

- AES-256-GCM; the token is the AAD, the GCM tag is appended to the ciphertext.
- Data keys live in `<state>/vault.key` and archived `vault-keys/<key_id>.key`
  files, both 0600.
- Each append is a single `O_APPEND` write followed by `fsync`. The loader skips a
  torn tail line (and seals a torn tail before the next append).
- Exact lookup by token only; there is no enumeration API.

### Key rotation

To rotate: replace `<state>/vault.key` with a new 32-byte key and restart, or set
`HARNESS_PII_VAULT_ROTATE=1`. The previous key is archived as
`vault-keys/<old-key_id>.key`; old records keep their `key_id` and remain
restorable. Keep archived key files for as long as old tokens may appear in
transcripts. Deleting an archived key crypto-shreds exactly the records that used
it (those tokens become unrestorable).

## Audit

`<state>/audit.jsonl`, append-only, mode 0600, one JSON object per line:

```json
{
  "v": 1,
  "ts": 1730000000000,
  "mode": "enforce",
  "policy_version": "pii-v1:enforce",
  "key_id": "dk_0123456789abcdef",
  "session_id": "ses_…",
  "seam": "context",
  "direction": "mint",
  "rule": "primary",
  "decision": "tokenize",
  "entity_type": "EMAIL",
  "token": "EMAIL_9F3A21C4D5E6",
  "value_hmac": "…64 hex…",
  "recognizer": "email",
  "score": 0.9
}
```

Raw values are never written. `value_hmac` is a keyed HMAC over the normalised
value, so a `direction: restore` row (a token turned back into its raw value at
an output boundary) joins the `direction: mint` row that created the mapping.
An absent `direction` is a mint row. `policy_version` includes the mode.
Second-chance entries use
`"seam":"http.request"`, `"rule":"second_chance"`. The vault append always
happens before the matching audit append.

## Cache / skip

- LRU keyed `sha256(text) + "|" + policy_version`; mode is part of the key.
- Per-session set of part hashes already analysed; cached redaction is reused and
  the same part is not audited again on every step.
- Tool-call arguments use patterns only (no NER) to avoid mangling commands and
  paths. Values restored by `http.response`/`tool.execute.before` are first put
  back to their exact tokens through the vault-seeded reverse index, so a
  restored PERSON/ORG name cannot slip through a patterns-only unit.

## Restore endpoint

Binds **only** `127.0.0.1` (default `:7331`):

```http
POST /restore
x-harness-pii-secret: <secret>
Content-Type: application/json

{ "tokens": ["EMAIL_9F3A21C4D5E6", "PHONE_…"] }
```

Response:

```json
{ "restored": { "EMAIL_9F3A21C4D5E6": "jana@example.com" } }
```

`{ "token": "…" }`, `{ "text": "…tokens…" }` and
`Authorization: Bearer <secret>` are also accepted. Unknown tokens are omitted;
no endpoint lists tokens. `GET /health` returns `{ "ok": true }`. The secret is
`HARNESS_PII_RESTORE_SECRET` or a deterministic HMAC derived from the token key,
so all plugin instances for the install agree without extra configuration.

The effective secret is also materialised at `<state>/restore.secret` (mode
0600, default `~/.local/share/pii-plugin/restore.secret`) for the `pii-restore`
guest service. The guest extension reads it from that file because OpenChamber
guest services inherit only an allowlisted env subset, so
`HARNESS_PII_RESTORE_SECRET` may not be present in their environment.

This resolves both primary and second-chance tokens because both mint through the
same tokenizer and vault.

## Failure semantics

- `enforce` + sidecar unreachable/timeout at the primary seam: the hook fails, so
  the provider call is aborted (fail-closed). With
  `HARNESS_PII_DEGRADE_SECOND_CHANCE=1`, the primary seam continues with
  pattern-only redaction and records `degraded: true`.
- Second chance never aborts: parse/read/vault/audit errors are logged without
  raw values and the request proceeds; when possible the body is still rewritten.
- Output restore fails open per event: a malformed SSE event or JSON body is
  forwarded unchanged, and `tool.execute.before` never rejects a tool call.
- `shadow` never mutates a request and never writes the vault.
- Redaction is applied only after every part analysed successfully, so a
  mid-analysis failure cannot leave a half-redacted request copy.

## Verification

```bash
cd seed/pii-plugin
for f in *.ts; do node --check "$f" || exit 1; done
node self-test.ts
```

`self-test.ts` covers: 12-hex deterministic tokens, normalisation, placeholder
pass-through and the known-token rule for token-shaped IDs, IP allowlist,
email/phone/person/public-IP/secret redaction, private-IP and URL retention,
idempotent re-redaction, JSON body rewrite with key order, unparsable-body
fallback, vault encryption/torn-tail/rotation/restore plus cross-instance
refresh and the module singleton, audit redaction, cache/skip behaviour, the
secret-protected loopback restore server with owner-probed EADDRINUSE
retry/rebind (silent while another instance serves /health on the port), the
diagnostics file and the 0600 restore-secret file, token restore (exact,
duplicated-label repair, JSON escaping), streaming SSE restore across split
tokens/CRLF/UTF-8, tool-input restore, and the vault-seeded re-tokenise index.

**Not verified here:** a live `pii-analyzer` sidecar, real spaCy NER quality,
provider-cache behaviour and the OpenCode host hook wiring (the host `effect`
module is not installed in this repo). Those are covered by the stack's live
verification gate.

## Limitations

- Detection is not complete; Presidio disclaims this too. Layering primary +
  second chance is the mitigation, not a guarantee.
- NER name recall is the weakest tier; the embedded fallback has no NER at all.
  NER-family sidecar spans additionally pass a plausibility filter before
  minting (code-shaped values are dropped — see the sidecar contract above), a
  deliberate recall trade to keep code and identifiers out of the vault and the
  restore index. Real names containing structural punctuation can be missed
  (for example an org name with brackets or an equals sign, or a person span
  spanning a quoted parenthetical). A raw restored value adjacent to a hyphen
  is no longer re-tokenised as a fragment (identifier-safe boundary); the full
  value still is.
- 48-bit tokens are pseudonyms: a collision is unlikely at install scale but
  theoretically possible. Tokens remain personal data.
- Output restore widens what a model-authored tool call can reach: a `shell`
  command or `edit` can now operate on the restored value (that is the point),
  and the raw value is persisted in the transcript, as it is for user-authored
  text. `webfetch`/`websearch` are re-tokenised to keep the value off the
  network; `shell` and code-mode egress are not sandboxed by this plugin.
- The raw→token reverse index is per process and bounded (512 values, seeded
  from the vault at boot). A very large vault can drop the oldest seeded values;
  the analyzer/pattern engines remain the primary re-tokenisation path. Values
  shorter than 4 or longer than 160 characters are not indexed.
- Streaming restore covers HTTP SSE and JSON bodies. The experimental WebSocket
  transport is not transformed (see "Output restore").
- In the sporadic second-chance pre-pass, the reverse index matches the raw value
  as it appears in the parsed transcript; a raw containing JSON/shell escapes may
  not match its serialized form. The primary seam covers the parsed tool-call
  form and remains the authoritative pass.
- Response bodies are re-serialised only when a token was restored; that cannot
  affect a *prompt* cache, which keys on the request bytes. The request path is
  unchanged (deterministic tokens, same serialisation rules as before).
