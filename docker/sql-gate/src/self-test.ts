/**
 * Offline self-test for the SQL gateway. No network, no database, no docker:
 * the executor is injected, so every failure path (timeout, pg error, missing
 * DSN) is driven from here.
 *
 *   bun run docker/sql-gate/src/self-test.ts
 *
 * Bun only: the sources use explicit `.ts` import specifiers.
 */

import assert from "node:assert/strict"
import { mkdtempSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { loadTokenKey } from "../pii-plugin/config.ts"
import { fallbackEngine } from "../pii-plugin/patterns.ts"
import { createTokenService } from "../pii-plugin/tokenize.ts"
import {
  aliasList,
  configFromEnv,
  createAuditWriter,
  handleQuery,
  healthPayload,
  parseDsns,
  redactValue,
  scrubDsn,
  statementDigest,
} from "./service.ts"
import {
  ALLOWED_FIRST_KEYWORDS,
  MULTI_STATEMENT,
  DISALLOWED_KEYWORD,
  SYNTAX,
  checkStatement,
} from "./statement.ts"

let checks = 0
function check(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => {
      checks += 1
      console.log(`PASS ${name}`)
    })
    .catch((error) => {
      console.error(`FAIL ${name}`)
      throw error
    })
}

const KEY_TEXT = "sql-gate-self-test-key-with-enough-length"
// The REAL derivation, straight from pii-plugin: HMAC key = sha256(configured
// text). Deriving it any other way would mint different tokens for the same
// value, which is the one property this service must not get wrong.
const key = loadTokenKey({}, { HARNESS_PII_TOKEN_KEY: KEY_TEXT })
const scope = "harden"
const engine = fallbackEngine()
// The gate plugin's token service, built the same way seed/sensitive-gate/index.ts
// builds it: same key, same scope. A row value must mint the identical pseudonym.
const gateTokens = createTokenService({ key, scope })
const serviceTokens = createTokenService({ key, scope })

const EMAIL = "canary@example.com"
const DSN = "postgres://gate_ro:hunter2@db.internal:5432/metrics"

function baseConfig(overrides = {}) {
  return {
    port: 3000,
    hostname: "0.0.0.0",
    key,
    scope,
    dsns: { metrics: DSN },
    maxRows: 500,
    maxBytes: 262144,
    timeoutMs: 5000,
    analyzerUrl: undefined,
    auditFile: join(tmpdir(), "unused"),
    ipAllowlist: [],
    ...overrides,
  }
}

function makeDeps(overrides = {}) {
  const logs = []
  const audit = []
  const deps = {
    config: baseConfig(overrides.config),
    engine,
    tokenService: serviceTokens,
    ipAllowlist: [],
    sqlFor: overrides.sqlFor ?? (() => ({ query: async () => [] })),
    audit: overrides.audit ?? (async (row) => audit.push(row)),
    log: (line) => logs.push(scrubDsn(line)),
  }
  return { deps, logs, audit }
}

function executor(rows, hooks = {}) {
  return {
    async query(sql, signal, maxRows) {
      hooks.sql = sql
      if (hooks.throws) throw hooks.throws
      return rows.slice(0, maxRows + 1)
    },
  }
}

// ---------------------------------------------------------------- statements

const PASSING = [
  ["plain select", "SELECT 1"],
  ["select with trailing space", "SELECT * FROM metrics WHERE id = 1 "],
  ["doubled quote", "SELECT 'it''s fine'"],
  ["e-string with backslash escape", "SELECT E'it\\'s'"],
  ["dash-dash inside a string", "SELECT 'a -- b'"],
  ["semicolon inside a string", "SELECT 'a ; b'"],
  ["dollar quote, empty tag", "SELECT $$ a ; b $$"],
  ["dollar quote, tag", "SELECT $tag$ a ; b $tag$"],
  ["nested block comment", "SELECT 1 /* outer /* inner; */ still comment */"],
  ["line comment", "-- lead\nSELECT 1"],
  ["block comment before keyword", "/* c */ SELECT 1"],
  ["quoted identifier", 'SELECT "we;ird" FROM t'],
  ["with cte", "WITH x AS (SELECT 1) SELECT * FROM x"],
  ["values", "VALUES (1), (2)"],
  ["explain", "EXPLAIN SELECT 1"],
  ["table", "TABLE metrics"],
  ["show", "SHOW search_path"],
]

const REJECTING = [
  ["trailing semicolon", "SELECT 1;", MULTI_STATEMENT],
  ["two statements", "SELECT 1; SELECT 2", MULTI_STATEMENT],
  ["semicolon after a string", "SELECT 'a --' ; SELECT secret", MULTI_STATEMENT],
  ["semicolon after a dollar quote", "SELECT $a$ x $a$ ; SELECT 1", MULTI_STATEMENT],
  ["semicolon in a line comment body", "SELECT 1 -- x\n; SELECT 2", MULTI_STATEMENT],
  ["nul byte", "SELECT 1\u0000", SYNTAX],
  ["unterminated string", "SELECT 'abc", SYNTAX],
  ["unterminated e-string", "SELECT E'abc\\'", SYNTAX],
  ["unterminated block comment", "SELECT 1 /* x", SYNTAX],
  ["unterminated dollar quote", "SELECT $$ abc", SYNTAX],
  ["mismatched dollar tags", "SELECT $a$ text $b$", SYNTAX],
  ["nested unterminated block comment", "SELECT 1 /* /* x */", SYNTAX],
  ["set", "SET search_path = x", DISALLOWED_KEYWORD],
  ["insert", "INSERT INTO t VALUES (1)", DISALLOWED_KEYWORD],
  ["update", "UPDATE t SET a = 1", DISALLOWED_KEYWORD],
  ["delete", "DELETE FROM t", DISALLOWED_KEYWORD],
  ["drop", "DROP TABLE t", DISALLOWED_KEYWORD],
  ["lock", "LOCK TABLE t", DISALLOWED_KEYWORD],
  ["copy", "COPY t TO STDOUT", DISALLOWED_KEYWORD],
  ["leading paren", "(SELECT 1)", DISALLOWED_KEYWORD],
  ["leading string", "'SELECT 1'", DISALLOWED_KEYWORD],
  ["empty", "   ", SYNTAX],
]

await check("statement lexer: allowed contexts pass", () => {
  for (const [label, sql] of PASSING) {
    const result = checkStatement(sql)
    assert.equal(result.ok, true, `${label} should pass: ${JSON.stringify(result)}`)
  }
})

await check("statement lexer: every rejection carries its code", () => {
  for (const [label, sql, code] of REJECTING) {
    const result = checkStatement(sql)
    assert.equal(result.ok, false, `${label} should be rejected`)
    assert.equal(result.code, code, `${label} code`)
    assert.ok(String(result.reason).length > 0, `${label} needs a reason`)
  }
})

await check("statement lexer: first keyword allowlist matches the exported set", () => {
  for (const keyword of ALLOWED_FIRST_KEYWORDS) {
    assert.equal(checkStatement(`${keyword} 1`).ok, true, keyword)
    assert.equal(checkStatement(`  \n\t${keyword} 1`).ok, true, `${keyword} after whitespace`)
    assert.equal(checkStatement(`lower_case_${keyword} 1`).ok, false, `${keyword} prefix is not a keyword`)
  }
})

await check("statement lexer: reasons never echo the statement", () => {
  const sql = "SELECT 'canary@example.com' ; SELECT secret"
  const result = checkStatement(sql)
  assert.equal(result.ok, false)
  assert.equal(JSON.stringify(result).includes("canary@example.com"), false)
})

// -------------------------------------------------------------- configuration

await check("config: token key is mandatory and fails closed", () => {
  assert.throws(() => configFromEnv({}), /HARNESS_PII_TOKEN_KEY/)
  assert.throws(() => configFromEnv({ HARNESS_PII_TOKEN_KEY: "short" }), /HARNESS_PII_TOKEN_KEY/)
  const config = configFromEnv({ HARNESS_PII_TOKEN_KEY: KEY_TEXT })
  assert.equal(
    Buffer.from(config.key).toString("hex"),
    Buffer.from(key).toString("hex"),
    "the HMAC key must equal pii-plugin's loadTokenKey derivation",
  )
  assert.equal(config.scope, "global")
  assert.equal(config.port, 3000)
  assert.equal(config.maxRows, 500)
  assert.equal(config.maxBytes, 262144)
  assert.equal(config.timeoutMs, 15000)
  assert.equal(config.auditFile, "/app/state/audit.jsonl")
})

await check("config: DSN map parses, malformed values boot with no aliases", () => {
  const config = configFromEnv({
    HARNESS_PII_TOKEN_KEY: KEY_TEXT,
    HARNESS_PII_SCOPE: "harden",
    SQLGATE_DSNS: JSON.stringify({ metrics: DSN, blank: "", junk: 7 }),
    SQLGATE_MAX_ROWS: "10",
    SQLGATE_MAX_BYTES: "2048",
    SQLGATE_TIMEOUT_MS: "900",
  })
  assert.deepEqual(aliasList(config), ["metrics"])
  assert.equal(config.maxRows, 10)
  assert.equal(config.maxBytes, 2048)
  assert.equal(config.timeoutMs, 900)
  assert.deepEqual(aliasList({ dsns: parseDsns("{not json") }), [])
  assert.deepEqual(aliasList({ dsns: parseDsns('["metrics"]') }), [])
  assert.deepEqual(aliasList({ dsns: parseDsns(undefined) }), [])
})

await check("health payload shape", () => {
  const payload = healthPayload(baseConfig(), "embedded")
  assert.deepEqual(Object.keys(payload).sort(), ["aliases", "engine", "ok"])
  assert.equal(payload.ok, true)
  assert.deepEqual(payload.aliases, ["metrics"])
  assert.equal(payload.engine, "embedded")
  assert.equal(healthPayload(baseConfig(), "sidecar").engine, "sidecar")
  assert.equal(healthPayload(baseConfig(), "sidecar-names").engine, "sidecar")
})

// -------------------------------------------------------------------- queries

await check("query: numbers are scanned and kept as strings when unchanged", async () => {
  const { deps, logs } = makeDeps({
    sqlFor: () => executor([{ id: 7, score: 1.5, active: true, note: null }]),
  })
  const result = await handleQuery({ alias: "metrics", sql: "SELECT * FROM m" }, deps)
  assert.equal(result.ok, true)
  assert.equal(result.rowCount, 1)
  assert.equal(result.truncated, false)
  assert.deepEqual(result.rows[0], { id: "7", score: "1.5", active: true, note: null })
  assert.equal(result.bytes, Buffer.byteLength(JSON.stringify(result.rows), "utf8"))
  assert.ok(logs.every((line) => !line.includes("SELECT")))
})

await check("query: a numeric cell carrying a canary is redacted", async () => {
  // 15 digits matching the engine's card pattern, forced into a float cell.
  const digits = "4111111111111111"
  const { deps } = makeDeps({
    sqlFor: () => executor([{ amount: Number(digits) }]),
  })
  const result = await handleQuery({ alias: "metrics", sql: "SELECT * FROM m" }, deps)
  assert.equal(result.ok, true)
  const text = JSON.stringify(result.rows)
  assert.ok(!text.includes(digits), "raw card digits leaked through a number cell")
  assert.match(text, /CARD_|NUMBER_|VALUE_/, "expected a placeholder, got something else")
})

await check("query: row cap sets truncated and totalHint", async () => {
  const rows = [{ n: 1 }, { n: 2 }, { n: 3 }]
  const { deps, audit } = makeDeps({
    config: { maxRows: 2 },
    sqlFor: () => executor(rows),
  })
  const result = await handleQuery({ alias: "metrics", sql: "SELECT n FROM m" }, deps)
  assert.equal(result.ok, true)
  assert.equal(result.rowCount, 2)
  assert.equal(result.truncated, true)
  assert.match(result.totalHint, /row cap 2/)
  assert.equal(audit[0].rowCount, 2)
  assert.equal(audit[0].truncated, true)
})

await check("query: byte cap drops trailing rows", async () => {
  const rows = [{ payload: "x".repeat(60) }, { payload: "y".repeat(60) }, { payload: "z".repeat(60) }]
  const { deps } = makeDeps({
    config: { maxBytes: 120 },
    sqlFor: () => executor(rows),
  })
  const result = await handleQuery({ alias: "metrics", sql: "SELECT payload FROM m" }, deps)
  assert.equal(result.ok, true)
  assert.equal(result.truncated, true)
  assert.match(result.totalHint, /byte cap 120/)
  assert.ok(result.rowCount < 3)
  assert.ok(result.bytes <= 120)
  assert.ok(Buffer.byteLength(JSON.stringify(result.rows), "utf8") <= 120)
})

await check("query: string values are redacted and match the gate's token", async () => {
  const { deps } = makeDeps({
    sqlFor: () =>
      executor([
        {
          id: 1,
          email: EMAIL,
          contact: { primary: `write to ${EMAIL}` },
          tags: [EMAIL, "plain"],
        },
      ]),
  })
  const result = await handleQuery({ alias: "metrics", sql: "SELECT email FROM m" }, deps)
  assert.equal(result.ok, true)
  const expected = gateTokens.tokenFor("EMAIL", EMAIL)
  assert.match(expected, /^EMAIL_[0-9A-F]{12}$/)
  const row = result.rows[0]
  assert.equal(row.email, expected)
  assert.equal(row.contact.primary, `write to ${expected}`)
  assert.deepEqual(row.tags, [expected, "plain"])
  assert.equal(JSON.stringify(result).includes(EMAIL), false, "raw value must not survive")
})

await check("query: column names stay raw, bytea is not shipped", async () => {
  const { deps } = makeDeps({
    sqlFor: () => executor([{ email: "nothing here", blob: new Uint8Array([1, 2, 3]) }]),
  })
  const result = await handleQuery({ alias: "metrics", sql: "SELECT email, blob FROM m" }, deps)
  assert.ok("email" in result.rows[0], "column name kept")
  assert.equal(result.rows[0].blob, "[binary 3 bytes]")
})

await check("query: redactValue caps recursion depth", () => {
  let value = EMAIL
  for (let depth = 0; depth < 12; depth += 1) value = { inner: value }
  const out = JSON.stringify(
    redactValue(value, { engine, tokenService: serviceTokens, ipAllowlist: [] }),
  )
  assert.equal(out.includes("[truncated: depth]"), true)
  assert.equal(out.includes(EMAIL), false)
})

await check("query: pg error is mapped and never echoed", async () => {
  const canarySql = `SELECT secret FROM t WHERE email = '${EMAIL}'`
  const pgError = Object.assign(
    new Error(`syntax error at or near "${canarySql}" — ${EMAIL}`),
    { code: "ERR_POSTGRES_SERVER_ERROR", errno: "42601" },
  )
  const { deps, audit, logs } = makeDeps({
    sqlFor: () => executor([], { throws: pgError }),
  })
  const result = await handleQuery({ alias: "metrics", sql: canarySql }, deps)
  assert.equal(result.ok, false)
  assert.equal(result.error.class, "syntax")
  assert.equal(result.error.code, "42601")
  const serialized = JSON.stringify(result)
  assert.equal(serialized.includes(EMAIL), false, "canary leaked")
  assert.equal(serialized.includes("SELECT secret"), false, "SQL text leaked")
  assert.equal(audit[0].error_class, "syntax")
  assert.equal(JSON.stringify(audit).includes(EMAIL), false)
  assert.equal(JSON.stringify(logs).includes(EMAIL), false)
})

await check("query: permission and connection SQLSTATE mapping", async () => {
  const cases = [
    ["42501", "permission"],
    ["28000", "permission"],
    ["57014", "timeout"],
    ["08006", "connection"],
    ["42P01", "syntax"],
  ]
  for (const [errno, expected] of cases) {
    const { deps } = makeDeps({
      sqlFor: () =>
        executor([], { throws: Object.assign(new Error("no detail"), { code: "X", errno }) }),
    })
    const result = await handleQuery({ alias: "metrics", sql: "SELECT 1" }, deps)
    assert.equal(result.ok, false)
    assert.equal(result.error.class, expected, errno)
    assert.equal(result.error.code, errno)
  }
})

await check("query: timeout aborts the signal and maps to SQLGATE_TIMEOUT", async () => {
  let sawAbort = false
  const hanging = {
    query(_sql, signal) {
      return new Promise((_resolve, reject) => {
        signal.addEventListener("abort", () => {
          sawAbort = true
          reject(Object.assign(new Error("cancelled"), { code: "ERR_POSTGRES_QUERY_CANCELLED" }))
        })
      })
    },
  }
  const { deps, audit } = makeDeps({
    config: { timeoutMs: 40 },
    sqlFor: () => hanging,
  })
  const result = await handleQuery({ alias: "metrics", sql: "SELECT pg_sleep(60)" }, deps)
  assert.equal(sawAbort, true, "the executor must see the abort")
  assert.equal(result.ok, false)
  assert.equal(result.error.code, "SQLGATE_TIMEOUT")
  assert.equal(result.error.class, "timeout")
  assert.equal(audit[0].error_class, "timeout")
})

await check("query: unknown alias and missing DSN refuse without dialling", async () => {
  const { deps } = makeDeps({ config: { dsns: { metrics: DSN } } })
  const unknown = await handleQuery({ alias: "other", sql: "SELECT 1" }, deps)
  assert.equal(unknown.error.code, "SQLGATE_UNKNOWN_ALIAS")
  assert.equal(unknown.error.class, "policy")

  const missing = makeDeps({ config: { dsns: { metrics: "mysql://not/postgres" } } })
  const refused = await handleQuery({ alias: "metrics", sql: "SELECT 1" }, missing.deps)
  assert.equal(refused.error.code, "SQLGATE_NO_DSN")
  assert.equal(refused.error.class, "connection")

  // A present key with an empty value is dropped by the parser: still a shaped
  // refusal, never a partial query.
  const blank = makeDeps({ config: { dsns: parseDsns('{"metrics": ""}') } })
  const dropped = await handleQuery({ alias: "metrics", sql: "SELECT 1" }, blank.deps)
  assert.equal(dropped.ok, false)
  assert.equal(dropped.error.code, "SQLGATE_UNKNOWN_ALIAS")
})

await check("query: policy refusals never reach the executor", async () => {
  let called = 0
  const { deps, audit } = makeDeps({
    sqlFor: () => ({
      async query() {
        called += 1
        return []
      },
    }),
  })
  const multi = await handleQuery({ alias: "metrics", sql: "SELECT 1; DROP TABLE t" }, deps)
  assert.equal(multi.error.code, MULTI_STATEMENT)
  assert.equal(multi.error.class, "policy")
  const keyword = await handleQuery({ alias: "metrics", sql: "DELETE FROM t" }, deps)
  assert.equal(keyword.error.code, DISALLOWED_KEYWORD)
  assert.equal(called, 0)
  assert.deepEqual(
    audit.map((row) => row.error_class),
    ["policy", "policy"],
  )
})

// ---------------------------------------------------------------- audit + logs

await check("audit: JSONL row shape, no raw SQL and no raw values", async () => {
  const dir = mkdtempSync(join(tmpdir(), "sql-gate-audit-"))
  const file = join(dir, "nested", "audit.jsonl")
  const logs = []
  const audit = createAuditWriter(file, (line) => logs.push(line))
  const { deps } = makeDeps({
    config: { auditFile: file },
    audit,
    sqlFor: () => executor([{ email: EMAIL }]),
  })
  const sql = `SELECT email FROM t WHERE email = '${EMAIL}'`
  const result = await handleQuery({ alias: "metrics", sql }, deps)
  assert.equal(result.ok, true)

  const lines = readFileSync(file, "utf8").trim().split("\n")
  assert.equal(lines.length, 1)
  const row = JSON.parse(lines[0])
  assert.deepEqual(Object.keys(row).sort(), [
    "alias",
    "bytes",
    "rowCount",
    "sql_sha256",
    "truncated",
    "ts",
    "v",
  ])
  assert.equal(row.v, 1)
  assert.equal(row.alias, "metrics")
  assert.equal(row.sql_sha256, statementDigest(sql))
  assert.equal(row.sql_sha256.length, 12)
  assert.match(row.sql_sha256, /^[0-9a-f]{12}$/)
  assert.equal(row.rowCount, 1)
  assert.equal(row.truncated, false)
  assert.equal(row.bytes, result.bytes)
  assert.equal(Number.isFinite(Date.parse(row.ts)), true)
  const raw = readFileSync(file, "utf8")
  assert.equal(raw.includes(EMAIL), false, "audit must not hold a value")
  assert.equal(raw.includes("SELECT email"), false, "audit must not hold the SQL")
  assert.equal(JSON.stringify(logs).includes(EMAIL), false)
})

await check("audit: a failing sink is logged and never fails the query", async () => {
  const logs = []
  // /dev/null is a file: creating a directory under it fails, so the writer
  // must swallow the failure and report it, not throw into the request path.
  const failing = createAuditWriter("/dev/null/audit.jsonl", (line) => logs.push(line))
  await failing({ v: 1 })
  assert.equal(logs.length, 1)
  assert.match(logs[0], /audit append failed/)
})

await check("logs: DSNs are scrubbed everywhere", () => {
  const scrubbed = scrubDsn(`cannot connect to ${DSN} (user gate_ro)`)
  assert.equal(scrubbed.includes("hunter2"), false)
  assert.match(scrubbed, /postgres:\/\/gate_ro:\*\*\*@db\.internal:5432\/metrics/)
  assert.equal(scrubDsn("no dsn here"), "no dsn here")
  // Both schemes, and a password containing an @ that is percent-encoded.
  assert.equal(scrubDsn("postgresql://u:p%40ss@h/d").includes("p%40ss"), false)
})

await check("query: a DSN thrown by the executor never reaches the log", async () => {
  const { deps, logs } = makeDeps({
    sqlFor: () => {
      throw new Error(`pool failed for ${DSN}`)
    },
  })
  const result = await handleQuery({ alias: "metrics", sql: "SELECT 1" }, deps)
  assert.equal(result.ok, false)
  assert.equal(JSON.stringify(logs).includes("hunter2"), false)
  assert.equal(JSON.stringify(result).includes("hunter2"), false)
})

await check("query: malformed bodies are shaped refusals", async () => {
  const { deps, audit } = makeDeps()
  for (const body of [null, [], "x", {}, { alias: "metrics" }, { sql: "SELECT 1" }]) {
    const result = await handleQuery(body, deps)
    assert.equal(result.ok, false)
    assert.equal(result.error.code, "SQLGATE_BAD_REQUEST")
  }
  assert.ok(audit.every((row) => row.error_class === "policy"))
  const swapped = await handleQuery({ sql: "SELECT 1", alias: "metrics" }, deps)
  assert.equal(swapped.ok, true, "key order must not matter")
  assert.equal(audit.at(-1).error_class, undefined, "a successful row carries no error_class")
})

console.log(`\n${checks} checks passed`)
