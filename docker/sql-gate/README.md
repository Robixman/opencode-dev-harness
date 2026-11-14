# sql-gate

SQL gateway for the hardened profile (plan P2 / R6). The only container in the
profile that holds database credentials.

The harness plugin forwards `{alias, sql}` over the Compose network. This service
resolves the alias to a DSN it alone knows, runs exactly one statement, and
returns rows whose string values went through the same redaction engine as
`sensitive_read` (`seed/pii-plugin`). Same `HARNESS_PII_TOKEN_KEY` + same
`HARNESS_PII_SCOPE` ⇒ the same pseudonym for the same value, so a value seen in
a row and a value seen in a file correlate. The tokens are **not** vaulted here
(there is no vault in this process): pseudonymous-only, like the gate's.

## HTTP contract

`GET /health`

```json
{ "ok": true, "aliases": ["metrics"], "engine": "embedded" }
```

`engine` is `"sidecar"` once the recognizer sync from pii-analyzer succeeded,
`"embedded"` while fallback patterns are in use. Health never contacts a
database, so a green container says nothing about DSN reachability.

`POST /query` — body `{"alias": "...", "sql": "..."}` (key order irrelevant)

Success:

```json
{
  "ok": true,
  "rowCount": 2,
  "truncated": false,
  "bytes": 96,
  "rows": [{ "id": 1, "email": "EMAIL_0123456789AB" }]
}
```

`totalHint` is added only when `truncated` is true (`"row cap 500 reached; more
rows exist"` / `"byte cap 262144 reached; trailing rows dropped"`). `bytes` is
the serialized size of `rows`.

Failure — always this shape, never a driver message:

```json
{ "ok": false, "error": { "code": "42501", "class": "permission", "hint": "..." } }
```

| code | class | when |
| --- | --- | --- |
| `SQLGATE_BAD_REQUEST` | policy | body is not `{alias, sql}` strings |
| `SQLGATE_UNKNOWN_ALIAS` | policy | alias is not a `SQLGATE_DSNS` key |
| `SQLGATE_MULTI_STATEMENT` | policy | any `;` outside a string/comment/quote |
| `SQLGATE_DISALLOWED_KEYWORD` | policy | first keyword not in SELECT, WITH, VALUES, EXPLAIN, TABLE, SHOW |
| `SQLGATE_SYNTAX` | policy | NUL byte, unterminated string/comment/quote, mismatched `$tag$` |
| `SQLGATE_NO_DSN` | connection | alias configured but no usable postgres DSN |
| `SQLGATE_TIMEOUT` | timeout | deadline hit (query cancelled) or SQLSTATE 57014 |
| `SQLGATE_CONNECTION` / `SQLGATE_DB_ERROR` | connection | driver-level failure without a SQLSTATE |
| `<SQLSTATE>` | syntax / permission / timeout / connection | server error; `error_sqlstate` is passed through, the message is not |
| `SQLGATE_INTERNAL` | connection | unexpected gateway failure |
| `SQLGATE_NOT_FOUND` | policy | path other than /health, /query |

HTTP status is 200 for every `/query` outcome, 400/405/413 for transport-level
mistakes and 500 only for `SQLGATE_INTERNAL`.

### What is redacted

String values, recursively (arrays and nested JSON/JSONB objects, depth 8).
Numbers, booleans and null pass through unchanged. `Date` values are redacted as
ISO strings; `bigint` as a string; `bytea` becomes `[binary N bytes]` (raw bytes
are not shipped — a text engine cannot scan them). A column **name** is schema
metadata and stays raw: that a table has an `email` column is visible, its
values are not.

## Enforcement layers

1. Alias allowlist (exact key match, no globbing).
2. `src/statement.ts`: one-pass lexer — rejects a second statement, a trailing
   `;`, NUL bytes, unterminated literals/comments (PostgreSQL block comments
   nest, so the lexer counts depth) and a first keyword outside the allowlist.
   `SELECT 'a --' ; SELECT secret` is the case a naive "strip comments, then
   scan for `;`" scan gets wrong.
3. The driver: `sql.unsafe(sql, [])` — the empty parameter list keeps the query
   on the extended wire protocol, which carries at most one statement.
4. **The read-only role.** This is the only real DDL/DML control, and the
   keyword check is deliberately not an AST allowlist: `WITH x AS (DELETE …)
   SELECT` passes it and the role refuses it. Role setup is in
   `.env.harden.example` (`CREATE ROLE gate_ro …; GRANT SELECT ON ALL TABLES …`).

## Environment

| var | default | meaning |
| --- | --- | --- |
| `PORT` | `3000` | listener port, bound to `0.0.0.0` (Compose-internal) |
| `HARNESS_PII_TOKEN_KEY` | — | **required**, min 16 chars; the HMAC key is `sha256(value)`, exactly like pii-plugin's `loadTokenKey` (the state-dir key file is never read) |
| `HARNESS_PII_SCOPE` | `global` | token scope; hardened Compose pins `harden` |
| `HARNESS_PII_ANALYZER_URL` | — | recognizer sync source; falls back to embedded patterns |
| `HARNESS_PII_IP_ALLOWLIST` | empty | IPs kept raw (same list as the harness) |
| `SQLGATE_DSNS` | `{}` | JSON object, alias → `postgres://` DSN |
| `SQLGATE_MAX_ROWS` | `500` | row cap |
| `SQLGATE_MAX_BYTES` | `262144` | serialized-row cap |
| `SQLGATE_TIMEOUT_MS` | `15000` | per-query deadline |
| `SQLGATE_AUDIT_FILE` | `/app/state/audit.jsonl` | JSONL audit sink (dir created 0700) |

A missing or malformed `SQLGATE_DSNS` is not fatal: the service boots healthy
with zero aliases and every query fails closed. This is why the Compose service
has no `depends_on` — a database being down must not take the profile down.

## Audit

One JSONL row per query, appended **before** the response:

```json
{"v":1,"ts":"2026-01-01T00:00:00.000Z","alias":"metrics","sql_sha256":"3f2a…","rowCount":2,"truncated":false,"bytes":96}
```

`error_class` is added on a refusal. There is never SQL text and never a value:
the statement is represented by 12 hex chars of its SHA-256, which correlates
repeat queries without being replayable. Append failures are logged and never
fail the query (the same posture as the gate's audit seam).

## Residuals

- **Row cap is applied after the driver materialises the result.** Bun's
  PostgreSQL client has no cursor API, so the executor slices to `maxRows + 1`
  immediately after the driver returns. Server work is bounded by the role's
  `statement_timeout` and by `SQLGATE_TIMEOUT_MS`, not by the row cap.
- Column names, table names and row counts are not secret; they are not
  redacted.
- Tokens minted here are not in any vault, so `/restore` will not resolve them —
  by design (same as `sensitive_read`).
- No authentication between the harness and this service: isolation is the
  Compose project's private network, and there is no published port. Anyone who
  can run a container in this project can query the allowlisted aliases; they
  still cannot read a DSN.

## Layout and self-test

The image mirrors the repo's relative layout so `src/service.ts` can import
`../pii-plugin/*.ts` exactly like `seed/sensitive-gate` does:

```
/app/pii-plugin      <- seed/pii-plugin
/app/sensitive-gate  <- seed/sensitive-gate
/app/src             <- docker/sql-gate/src
```

In the checkout the same import works because `docker/sql-gate/pii-plugin` is a
symlink to `../../seed/pii-plugin` (a self-test convenience only; the image COPYs
the real directory).

```sh
bun run docker/sql-gate/src/self-test.ts
```

No network, no database, no docker: the executor is injected, so timeout, pg
error, missing DSN and cap paths are driven from the test.
