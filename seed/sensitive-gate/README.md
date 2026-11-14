# sensitive-gate

OpenCode Effect plugin, loaded by the hardened profile only. The managed policy
denies builtin `read`/`grep`/`glob`, so `sensitive_read` and `sensitive_search`
are the **only sanctioned channel** to `/sensitive`.

Threat model in one line: deterministic pattern redaction (no NER), fail-closed
path checks, and a model that never receives a raw value from this channel.

## Tools

Both register with `options: { permission: <tool name>, codemode: false }`, so
the managed `tool.use` allow-list (`sensitive_read:*`, `sensitive_search:*`)
names them and they stay out of Code Mode catalogs.

`sensitive_read { path, offset?, limit? }`

1. Lexical refusal: empty path, NUL, any `..` segment.
2. `lstat` on the original path — symlinks refused (R4), hardlinks allowed
   (they stay inside the mount).
3. `realpath`, then the real path must be under a root (default
   `/sensitive,/workspace`); absolute paths only, `offset`/`limit` are 1-based.
4. Permission assert: `action: "sensitive_read"`, `resources: [realpath]`.
5. Directory → redacted entry names (control characters escaped), default 2000
   entries with a `truncated, N more entries` tail.
6. File → refuse over the byte cap (guidance: `sensitive_search`, then page),
   refuse NUL bytes or invalid UTF-8, then **redact the full text and slice the
   page afterwards** (redact-before-slice, so a straddling value never splits).
7. Page: 2000 lines / 50 KiB, below the host's tool-output truncation. A line
   that alone exceeds the byte cap is reported as a marker, never truncated.

`sensitive_search { pattern, flags?, path?, max_matches? }`

- `path` defaults to the literal `/sensitive`; the target must be a real
  directory under a root (same symlink/`..`/realpath checks) and non-empty
  search targets are asserted as `action: "sensitive_search"`,
  `resources: [realpath]`. If `HARNESS_SENSITIVE_ROOTS` is customized to omit
  `/sensitive`, the default call refuses — pass `path` explicitly.
- `rg` is spawned with an argument array (`shell: false`), `--no-config`, with
  `RIPGREP_CONFIG_PATH` removed (an operator config could install `--pre`).
- Flag allow-list: `-i -w -F -n -l -c -C <n> -m <n> -S --heading --no-heading
  --stats`. Anything else is refused, with an explicit refusal for
  `--pre --pre-glob -f --file -L --follow --search-zip -z -uu -uuu` and for
  `-g`/`--glob` (not supported in v1).
- Timeout `HARNESS_SENSITIVE_SEARCH_TIMEOUT_MS` (default 10000, SIGKILL).
- At most `HARNESS_SENSITIVE_MAX_LINES` (default 200) matched lines; each line
  over 2000 chars becomes `[line too long, N chars]` **before** redaction.
  Every emitted line is redacted independently and the result states how many
  matched lines were shown.

Result shape (OpenCode v2.3.0 `Tool.Result`,
`packages/schema/src/tool.ts:103-107`): `{ output: { title, text }, content:
text, metadata }`. `Tool.Result` has no `title` field, so the title travels in
`output`/`metadata` and the model-visible text is `content`.

## Wiring and config

Vault, token service, audit log and pattern engine are built **lazily on the
first tool call** and memoised in module scope. pii-plugin builds its vault at
plugin boot; a gate vault at boot would race first-boot key creation
(`vault.ts:122-131`). The gate reads the same config as pii-plugin
(`loadConfig`, `loadTokenKey`, `getVaultStore`, same scope).

**Gate tokens are intentionally not vaulted.** The gate never appends to the
vault (`VaultStore.append` is never called), so a gate token is not in the
vault and does **not** restore through `/restore`, `http.response`, or
`tool.execute.before`. That is the point: restoring it would rewrite the token
back to the raw value in the
persisted transcript, which is exactly the P1 leak this profile prevents. The
token stays a stable pseudonymous identifier across reads (same key + scope ⇒
same token), so the model can correlate a value without ever receiving it raw.
Provider-bound pii-plugin tokens are the contrast: they **are** vaulted and do
restore, which is what keeps the everyday transcript raw and restorable.

`HARNESS_PII_MODE=off` disables both tools (pii-plugin registers no seam in that
mode).

| Env | Default |
| --- | --- |
| `HARNESS_SENSITIVE_ROOTS` | `/sensitive,/workspace` (a `/` root is dropped; `sensitive_search` still defaults to the literal `/sensitive`, so add `path` when this list omits it) |
| `HARNESS_SENSITIVE_MAX_BYTES` | `1048576` |
| `HARNESS_SENSITIVE_MAX_LINES` | `200` (search matched lines) |
| `HARNESS_SENSITIVE_SEARCH_TIMEOUT_MS` | `10000` |
| `HARNESS_SENSITIVE_RG_BIN` | `/usr/bin/rg` (test seam) |

Audit: one `seam: "sensitive_gate"` row per invocation plus one row per
redaction decision, written through pii-plugin's `AuditLog`; raw values never
reach the journal. The invocation row's `rule` is
`sensitive_gate:<tool>:<realpath> (title: <title>) <bytes>B`, where `bytes` is
the file size for a read and the sanitized output size for a search. A failed
append logs a warning and the sanitised result is still returned — audit is
detective, not preventive.

## Residuals

- Free-text names (PERSON/LOCATION) are **not** caught here: the engine is
  pattern-only with no NER sidecar, exactly like the in-plugin fallback. The
  provider-bound NER seam in pii-plugin covers those in transcripts; a value
  only ever present in a gate result can still carry a name.
- Internal IDs matched by the embedded ID patterns are tokenized; an ID shape
  the registry does not know stays raw. The SQL gate is P2.
- `sensitive_search` output is line-oriented: `-l`/`-c` change rg's output, and
  those lines are sanitised like any other.
- Hardlinks under a root are allowed (still inside the mount).
- Path metadata (realpath, title, byte count) is recorded in the audit `rule`
  field by design; file content is not.
- Gate audit `mint`/`keep` rows are correlates only: they carry `value_hmac`
  and the token, never the raw value. The durable token→raw mapping
  intentionally does not exist in the hardened profile (see the no-vault
  invariant above), so an operator can detect and count, not decrypt.

## Test

```
bun run self-test.ts          # from this directory
bun run seed/sensitive-gate/self-test.ts
```

Bun only: the sources use explicit `.ts` import specifiers, which Node 22 needs
`--experimental-strip-types` for. No sidecar, no network, no docker. The `rg`
path is exercised through a fake binary (`deps.rgBin` /
`HARNESS_SENSITIVE_RG_BIN`).
