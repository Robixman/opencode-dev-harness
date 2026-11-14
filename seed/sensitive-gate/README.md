# sensitive-gate

OpenCode Effect plugin, loaded by the hardened profile only. The managed policy
denies builtin `read`/`grep`/`glob`, so `sensitive_read` and `sensitive_search`
are the **only sanctioned channel** to `/sensitive`. The same plugin also exposes
`sqlgate` (HTTP to the compose-network SQL service) and `sensitive_shell`
(argv-allowlisted `ls` / `git status`); both are gates, not raw primitives.

Threat model in one line: deterministic pattern redaction (no NER), fail-closed
path checks, and a model that never receives a raw value from this channel.

## Tools

All four register with `options: { permission: <tool name>, codemode: false }`, so
the managed `tool.use` allow-list (`sensitive_read:*`, `sensitive_search:*`,
`sqlgate:*`, `sensitive_shell:*`) names them and they stay out of Code Mode
catalogs.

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

`sqlgate { alias, sql }`

- HTTP `POST ${SQLGATE_URL}/query` with body `{alias, sql}`; `SQLGATE_URL` must
  be set (the compose service is `http://sql-gate:3000`, network-internal, no
  published port). Unset ⇒ the tool refuses; there is no loopback default.
- Alias allow-list: `SQLGATE_ALIASES` (comma-separated, exact match). Empty or
  unset ⇒ refusal (`no SQL aliases configured; set SQLGATE_ALIASES in
  .env.harden`); an unknown alias is refused with the allowed list.
- Permission assert `action: "sqlgate"`, `resources: [alias]`, **before** the
  fetch. Timeout `HARNESS_SQLGATE_TIMEOUT_MS` (default 20000, just above the
  service's own).
- Rows arrive **already redacted** by the service (same engine, same token key,
  no vault). The tool passes them through verbatim and does **not** re-run the
  gate: placeholder-shaped rows are protected and a second pass would only blur
  which layer decided. Success text is
  `JSON.stringify({ rowCount, truncated, rows }, null, 2)`, hard-sliced at the
  2000-line / 50 KiB budget with a truncation marker (the service caps rows
  first; this is only a final wire bound).
- `{ok:false, error:{code, class}}` becomes
  `sqlgate error <code> (<class>)` plus a generic hint. The service message,
  the SQL text and any row data are never echoed.
- Audit: one `seam: "sqlgate"` row per invocation,
  `rule: sqlgate:<alias> rows=<n> truncated=<bool>` or
  `rule: sqlgate:<alias> error <code> (<class>)`.

`sensitive_shell { args, cwd? }`

- **Array-only**: `args` must be a non-empty array of strings; a command string
  is refused (`expected array, e.g. ["ls","-la","/workspace"]`). No shell is
  ever involved (`spawn(..., { shell: false })`).
- Two allowed shapes: `ls` and `git status`. Everything else (`rm`, `git log`,
  `git diff`, …) is refused with the two shapes listed.
- `ls` flags: `a A l h 1 d R t r S i F` (single-dash groups allowed),
  `--color=never`, `--full-time`. `-L`/`--dereference` and every unknown flag
  are refused; `--` ends flag parsing.
- `git status` arguments: `--porcelain --short --long -b -u -uno -unormal
  -uall`. `-c safe.directory=*` and `--no-optional-locks` are prepended
  **server-side**; model input cannot inject git global options.
- Every `ls` target goes through the same pipeline as `sensitive_read`
  (lexical `..`/NUL refusal, `lstat` symlink refusal, realpath, containment
  under the read roots). `cwd` defaults to `/workspace` and must resolve to a
  real directory under it. A symlink **inside** an `ls -l` listing is output,
  not a target, and is allowed.
- Spawn: argv array, minimal env (`PATH`, `HOME`, `LC_ALL=C` only), SIGKILL
  after `HARNESS_SENSITIVE_SHELL_TIMEOUT_MS` (default 10000). Spawn failure and
  timeout are shaped errors; a non-zero `ls`/`git` exit is a normal result and
  appears in the header line (`... exit 2`).
- Output: `stderr:` block then `stdout:` block, redacted through the gate
  engine **before** the 2000-line / 50 KiB slice.
- Permission assert `action: "sensitive_shell"`, `resources: [display]` before
  spawning. Audit `rule: sensitive_shell:<head>:<exit> argv_sha256=<12-hex>`:
  the model-authored argv is hashed, never journaled.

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
| `HARNESS_SENSITIVE_SHELL_TIMEOUT_MS` | `10000` (`sensitive_shell`; SIGKILL) |
| `SQLGATE_URL` | unset (refuses); compose sets `http://sql-gate:3000` |
| `SQLGATE_ALIASES` | unset (refuses: no aliases configured) |
| `HARNESS_SQLGATE_TIMEOUT_MS` | `20000` |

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
  the registry does not know stays raw. `sqlgate` result values are redacted
  service-side by that same registry.
- `sensitive_search` output is line-oriented: `-l`/`-c` change rg's output, and
  those lines are sanitised like any other.
- Hardlinks under a root are allowed (still inside the mount).
- `sqlgate` redacts **values, not column names**: a result key such as
  `patient_email` is metadata and stays raw (the service has no schema map).
- `git status` reflects the repository's contents. If a repo tracks a copy of
  sensitive data, the paths still pass through the gate and are redacted like
  any other output, but the presence/status of the file is revealed.
- `ls` filenames are redacted exactly like `sensitive_read`'s directory mode;
  a name the pattern engine does not recognize stays raw.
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
