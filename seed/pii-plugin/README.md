# harness-pii — model-bound PII redaction for OpenCode

No-build OpenCode **Effect plugin** that redacts personally identifiable
information only in the copy of a session request that goes to the model
provider. The OpenCode/OpenChamber transcript stays raw, so the UI keeps showing
the user's original text.

```text
OpenCode transcript (raw, persisted)
        │
        ├─ session.context request copy ──► Presidio /analyze + in-plugin patterns
        │        └─► deterministic tokens / [IP_BLOCKED] / [SECRET_BLOCKED]
        │              └─► encrypted vault append, then audit append
        │
        ├─ session.http.request final body ──► in-plugin patterns only
        │        └─► same tokenizer/vault; tokenize, never abort
        │
        ▼
provider sees redacted content only
```

`sessions.prompt`, `tool.execute.after` and `http.response` are deliberately not
used: the first two run pre-persist (they would redact the UI transcript), and
`http.response` buffers the provider stream.

## Files

| File | Responsibility |
|---|---|
| `index.ts` | default-export `{ id: "harness-pii", effect }`; registers the two seams, modes, restore server |
| `analyze-client.ts` | `POST /analyze`, `GET /recognizers`, `HARNESS_PII_TIMEOUT_MS` (default 8000) |
| `patterns.ts` | in-plugin engine compiled from sidecar `/recognizers`; embedded fallback; secret/IP/ID patterns |
| `tokenize.ts` | HMAC tokens, per-type normalisation, placeholder pass-through, URL protection, IP allowlist |
| `redact.ts` | single span-merge/redaction pipeline shared by both seams |
| `seams.ts` | primary/second-chance orchestration (Effect-free, used by `index.ts` and the self-test) |
| `body-rewrite.ts` | second-chance JSON string-value walk, re-serialise, string fallback |
| `vault.ts` | append-only AES-256-GCM JSONL vault, data-key files, rotation, exact lookup |
| `audit.ts` | append-only audit JSONL with keyed `value_hmac` and no raw values |
| `cache.ts` | LRU analysis cache and per-session part-skip set |
| `heartbeat.ts` | liveness beat file for the verify gate (best-effort, unref'd 60s timer) |
| `restore-server.ts` | loopback `127.0.0.1:7331` `/restore` endpoint, shared-secret auth |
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

| Mode | Primary `session.context` | Second chance `http.request` |
|---|---|---|
| `enforce` (default) | redacts the request copy; sidecar unreachable/timeout aborts the provider call unless degradation is enabled | rewrites the body; never aborts |
| `shadow` | analyses and audits only; **no replacement** | analyses and audits only; **no replacement** |
| `off` | no hooks registered | no hooks registered |

`shadow` gates both seams, so there is no stealth-enforcement path. The mode is
embedded in `policy_version` (`pii-v1:shadow`), so cache and audit entries from
different modes cannot be confused.

Enforce degradation: set `HARNESS_PII_DEGRADE_SECOND_CHANCE=1` to fall back to
the in-plugin pattern engine (no NER) when the sidecar is down. The default is
fail-closed: a sidecar outage aborts the primary provider call.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `HARNESS_PII_MODE` | `enforce` | `enforce` / `shadow` / `off` |
| `HARNESS_PII_ANALYZER_URL` | `http://pii-analyzer:3000` | analyzer base URL |
| `HARNESS_PII_TIMEOUT_MS` | `8000` | primary seam timeout |
| `HARNESS_PII_ENTITIES` | see `config.ts` | comma/space list of Presidio entities |
| `HARNESS_PII_IP_ALLOWLIST` | built-in loopback/private set | extra IPs, CIDRs or hostnames kept as-is |
| `HARNESS_PII_TOKEN_KEY` | per-install `<state>/token.key` | global harness token key material (recommended: 32+ random chars in `.env`) |
| `HARNESS_PII_SCOPE` | `global` | scope mixed into every token HMAC |
| `HARNESS_PII_POLICY_VERSION` | `pii-v1` | prefix of `policy_version` (mode is appended) |
| `HARNESS_PII_STATE_DIR` | `~/.local/share/pii-plugin` | vault/audit/key directory |
| `HARNESS_PII_CACHE_SIZE` | `1500` | LRU entries |
| `HARNESS_PII_ANALYZE_MAX_CHARS` | `50000` | larger strings use patterns only |
| `HARNESS_PII_DEGRADE_SECOND_CHANCE` | off | pattern-only fallback on sidecar failure |
| `HARNESS_PII_VAULT_KEY_FILE` | `<state>/vault.key` | current vault data-key file |
| `HARNESS_PII_VAULT_ROTATE` | off | rotate the vault data key at startup |
| `HARNESS_PII_RESTORE_ENABLED` | on | start the loopback restore server |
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
      "supported_languages": ["en"],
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
  `[X_BLOCKED]` markers) pass through and are never re-minted. Re-redaction is
  idempotent.
- URLs are protected: nothing inside an `http(s)://`, `ftp://`, `ws(s)://` or
  `mailto:` URL is tokenised. A secret embedded in a URL query is the exception:
  it is blocked, never tokenised.
- Public IPs → `[IP_BLOCKED]`. Loopback/private/link-local IPs are kept:
  `127/8`, `::1`, `10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `fc00::/7`,
  `fe80::/10`, `localhost`, `host.docker.internal`.
- Secrets → `[SECRET_BLOCKED]`, never vaulted, never logged. Recognised families:
  PEM private keys, AWS access keys, OpenAI/Anthropic keys, GitHub tokens/PATs,
  Slack tokens, Google API keys, Stripe keys, JWTs and bearer tokens.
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
value. `policy_version` includes the mode. Second-chance entries use
`"seam":"http.request"`, `"rule":"second_chance"`. The vault append always
happens before the matching audit append.

## Cache / skip

- LRU keyed `sha256(text) + "|" + policy_version`; mode is part of the key.
- Per-session set of part hashes already analysed; cached redaction is reused and
  the same part is not audited again on every step.
- Tool-call arguments use patterns only (no NER) to avoid mangling commands and
  paths.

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

This resolves both primary and second-chance tokens because both mint through the
same tokenizer and vault.

## Failure semantics

- `enforce` + sidecar unreachable/timeout at the primary seam: the hook fails, so
  the provider call is aborted (fail-closed). With
  `HARNESS_PII_DEGRADE_SECOND_CHANCE=1`, the primary seam continues with
  pattern-only redaction and records `degraded: true`.
- Second chance never aborts: parse/read/vault/audit errors are logged without
  raw values and the request proceeds; when possible the body is still rewritten.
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
pass-through, IP allowlist, email/phone/person/public-IP/secret redaction,
private-IP and URL retention, idempotent re-redaction, JSON body rewrite with key
order, unparsable-body fallback, vault encryption/torn-tail/rotation/restore,
audit redaction, cache/skip behaviour and the secret-protected loopback restore
server.

**Not verified here:** a live `pii-analyzer` sidecar, real spaCy NER quality,
provider-cache behaviour and the OpenCode host hook wiring (the host `effect`
module is not installed in this repo). Those are covered by the stack's live
verification gate.

## Limitations

- Detection is not complete; Presidio disclaims this too. Layering primary +
  second chance is the mitigation, not a guarantee.
- NER name recall is the weakest tier; the embedded fallback has no NER at all.
- 48-bit tokens are pseudonyms: a collision is unlikely at install scale but
  theoretically possible. Tokens remain personal data.
- JSON re-serialisation preserves ordinary key insertion order but normalises
  whitespace and integer-like key order; providers keyed on exact bytes may see a
  cache miss.
