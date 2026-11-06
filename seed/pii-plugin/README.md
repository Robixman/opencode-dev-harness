# seed/pii-plugin — Phase 1 PII minimise + redact primitives

Dependency-free Node.js modules that detect internal identifiers, mint stable
typed placeholders from a file-backed vault, and restore placeholders before
data is persisted. This directory is Phase 1 of
[`PII Minimise + Redact`](../../research-plan-pii-minimise-redact.md): **pure
modules only**. The OpenCode hook wiring (`index.js`) is owned by the wiring
lane and is not part of this module set yet.

```
detect.js    analyze(text, opts) -> [{start,end,type,ruleId}]
             cacheKey(text, opts) -> policy/key-bound content hash
vault.js     await createVault(options) -> { mint, resolve, verifyIntegrity }
restore.js   restore(text, vault, ctx) / createRestorer(vault) -> { push, flush }
```

- No npm dependencies, no network calls, no logging of entity text.
- ESM only contract (`package.json` has `"type": "module"`; `main`/`"."` point
  at `index.js`, the plugin entry point). Node.js >= 22. On Node 24 direct
  `require()` of these files currently succeeds via `require(esm)`, but that is
  not a supported or self-tested contract; use `import`.

## What each module does

### `detect.js`

Regex span detector for the Phase 1 frozen identifier set:

| type | rule id | example |
|---|---|---|
| `EMAIL` | `email.v1` | `ana.kowalska@example.com` |
| `EMP` | `emp.v1` | `EMP-0042` |
| `OP` | `op.v1` | `op_17` |
| `SKU` | `sku.v1` | `SKU-12345` |
| `ORDER` | `order.v1` | `ORDER-AB-12345` |
| `BIN` | `bin.labelled.v1` | `BIN-12`, `LOCKER-07` |
| `BIN` | `bin.locker-code.v1` | `L-07` |

Key properties:

- Returns `start`/`end` offsets only, never the entity text. Callers slice the
  input and pass the value to the vault. Error messages never contain values.
- `EMP`/`SKU`/`BIN`/`ORDER` deliberately do **not** accept `_` as a separator:
  `EMP_001` is already a minted token, and re-detecting it would mint a token
  for a token.
- `opts.checksum({type, ruleId, value})` is the checksum hook. Returning `false`
  drops the candidate; throwing becomes `DETECT_CHECKSUM_FAILED` (fail closed)
  without the entity text. `luhn()` is exported as a building block.
- `isBareInitials()` implements the blocklist (`JD`, `J.D.`, `M K`, `A`). The
  default detector does not run a name recogniser, so bare initials never
  become spans. The optional `{detectNames: true}` heuristic exists only to
  exercise the blocklist in self-test; it is **not** production enforcement.
  Phase 2 applies the same guard to Presidio `PERSON` spans.
- `cacheKey(text, {policyVersion, keyId, tenant, purpose})` returns a SHA-256
  content key. The key changes when the policy version or vault key id changes,
  and contains no raw text. This is the contract the Phase 1 hook cache needs.

### `vault.js`

File-backed JSON map with deterministic HMAC identities.

**Token format:** `TYPE_NNN` (`EMP_001`, `EMAIL_001`, `SKU_001`, ...), assigned
per `(tenant, type)` in first-mint order. Allowed types: `EMP`, `EMAIL`, `SKU`,
`BIN`, `ORDER`, `SITE`, `TENANT`, `PHONE`, `SHIFT`, `OP`, `PERSON`.

**Identity derivation (stable for Phase 3 migration):**

```
derivedKey = HMAC-SHA256(masterKey, "harness-pii-vault/key/v1" NUL keyId)
id         = HMAC-SHA256(derivedKey, len(tenant):tenant len(type):type len(value):value)
```

`valueId()` and `deriveKey()` are exported. Keeping the same master key and
`keyId` reproduces every old HMAC; Phase 3 can import `entries[*].valueHmac`
without re-minting. The raw value is still needed for resolution, so the file
also stores it (see residual risk).

**Scoping and retention:** every token carries per-purpose scopes. TTLs are
fixed by purpose:

| purpose | TTL |
|---|---|
| `chat` | 24 hours |
| `incident` | 30 days |
| `support` | 90 days |

Minting the same value again does not extend retention unless `extend: true`
is passed. Resolution requires the same tenant and purpose; a token minted for
`chat` cannot be resolved for `support` unless that scope was also minted.

**Storage:** atomic same-directory temp file → `fsync` → `rename` → `fsync(dir)`,
plus a cross-process `O_EXCL` `.lock` with retry/timeout and stale-lock cleanup.
The vault file is forced to `0600`. A startup integrity check recomputes every
HMAC, validates token/counter indexes and duplicate tokens, and rejects key-id
mismatches. `verifyIntegrity()` re-runs it and returns counts only.

Options are forward-compatible with Phase 3:

```js
const vault = await createVault({
  failClosed: true,
  mode: 'enforce',
  vault: {
    path: process.env.HARNESS_PII_VAULT_PATH,
    key: process.env.HARNESS_PII_VAULT_KEY, // or keyFile: ...
    keyId: 'v1',
  },
});

const { token } = await vault.mint(value, {
  tenant: 'acme', type: 'EMP', purpose: 'chat',
});
const result = await vault.resolve(token, {
  tenant: 'acme', purpose: 'chat',
});
```

`createVault`, `mint`, and `resolve` are async. Missing path/key, unsupported
type/purpose, lock timeout, integrity failure, or a write failure throw
`VaultError` with a stable `code`. A failed `resolve` never throws; it returns
`{ok:false, reason}`.

`mode` is stored for Phase 2/3 compatibility but does not weaken Phase 1
enforcement. With `failClosed: false`, startup integrity problems do not throw,
but the vault is marked unhealthy and `mint` throws `VAULT_UNHEALTHY`.

### `restore.js`

Resolves tokens through the vault interface and restores raw values only on an
explicit successful `{ok:true, value}` result. Unknown token, expired scope,
wrong tenant/purpose, malformed response, or a thrown vault error all leave the
token unchanged. **A resolve failure can never emit raw text.**

`createRestorer()` holds back a trailing token-looking run, so streamed chunks
such as `"EMP"`, `"_0"`, `"01"` are reassembled before resolution. `flush()`
drains the holdback. The buffer contains placeholder text only (safe); it is
bounded (default 64 chars).

## Fail-closed polarity

| Direction | Failure | Phase 1 behaviour |
|---|---|---|
| Detect | Non-string input, bad options | Throw `DETECT_INPUT` / `DETECT_OPTIONS`; caller blocks the provider call |
| Detect | Checksum hook throws | Throw `DETECT_CHECKSUM_FAILED`; caller blocks |
| Mint | Missing key/path, bad purpose/type, unhealthy vault, lock timeout, write error | Throw `VaultError`; caller blocks. No token is emitted |
| Startup | Integrity/perm/key-id problem | Throw `VAULT_INTEGRITY_FAILED` when `failClosed: true` |
| Resolve | Not found, expired, wrong tenant/purpose, vault error | Return `{ok:false, reason}`; never throw, never return raw |
| Restore | Any resolve failure | Keep the token in the output; restore is cosmetic/persistent, not a fail-open path |

The rule of thumb: **mint/detect fail closed by throwing; resolve fails closed by
keeping tokens.**

## Verification

```bash
node seed/pii-plugin/self-test.js
```

Covers each identifier pattern, checksum veto/failure, initials blocklist,
idempotency (restored raw re-redacts to the identical token), parallel
cross-process mints (atomic writes + unique sequences), cache-key binding,
integrity tamper detection, 0600 permissions, holdback reassembly, and the
fail-closed polarity. Exit code is non-zero on any failure.

`createVault()` is async and takes an absolute path; tests use a writable temp
root, preferring `/tmp/opencode` and falling back to `os.tmpdir()`.

## Phase 2 / Phase 3 swap points

**Phase 2 — Presidio detector sidecar.** Replace `analyze()`'s internals with an
internal HTTP call to the analyzer (`POST /analyze`) while keeping the same
`analyze(text, opts) -> spans` return shape and rule ids. Keep the regex
fast-path, the checksum hook, the initials blocklist, and `cacheKey()` (policy
version + key id). The sidecar is detection-only; minting stays in this plugin
so there is a single vault implementation. Never log `entity.text`; keep
analyzer debug/tracer logging off. The Presidio custom recognizers own the
EMP/OP/SKU/ORDER/BIN patterns and checksum validation, with a deny-list for bare
initials.

**Phase 3 — privacy-vault sidecar.** Replace the file implementation behind the
same async object contract: `createVault`, `mint`, `resolve`, `verifyIntegrity`.
Keep `deriveKey`/`valueId` identical (same master key + key id) or import
`entries[*].valueHmac` when migrating. `restore.js` does not change; resolution
stays scoped by caller-supplied tenant/purpose, and **tenant must never be
derived from text**. The file vault can remain as a fallback, but Phase 3 is
what moves the vault out of the harness container's mount namespace and adds
retention/crypto-shred controls.

## Phase 1 residual risk (must be stated to approvers)

- **The file vault is same-UID reversible.** The harness agent and the vault
  run as the same user. An agent with bash access can `cat` the vault JSON (or
  the key if it is file-mounted), so tokenisation is not a boundary against a
  compromised agent in Phase 1. It is a boundary against accidental PII in
  provider prompts, not against local exfiltration.
- **Raw PII is at rest until Phase 3 retention control.** The vault stores raw
  values; the session DB stores naturally restored text (Phase 1 deliberately
  does not redact `session.prompt`). No enforced retention/erasure exists yet.
- **Images are not OCR-scanned.** A screenshot/image containing PII is a
  non-goal for this detector; it can pass through unredacted.
- Pseudonymisation is not anonymisation. Small teams, rare SKUs, shift times
  and bin locations remain linkable; DPIA/works-council review still applies.
- Token sequences are guessable (`EMP_001`), and a literal user-typed token can
  collide with a real one. Tenant/purpose scoping and the Phase 3 allowlisted
  resolve role mitigate but do not eliminate this; treat tokens as sensitive
  metadata, not secrets.
- Regex-only detection misses PL/DE names, free-text secrets, and unusual ID
  formats. That is Phase 2 scope, not a Phase 1 claim.
