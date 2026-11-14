/**
 * SQL gateway — the only component in the hardened profile that holds database
 * credentials (plan R6).
 *
 * The model never talks to a database directly: the harness plugin forwards
 * `{alias, sql}` over the Compose network, this service resolves the alias to a
 * DSN it alone knows, runs exactly one statement, and returns rows whose string
 * values went through the SAME redaction engine as `sensitive_read`
 * (seed/pii-plugin). Same `HARNESS_PII_TOKEN_KEY` + same `HARNESS_PII_SCOPE` →
 * the same pseudonym for the same value, so a row value read here correlates
 * with the token a file read mints. The tokens are NOT vaulted here (this
 * process has no vault): they are pseudonymous-only, exactly like the gate's.
 *
 * Layering, in order: alias allowlist → statement lexer (statement.ts) → the
 * driver's empty-parameter (extended protocol) single-statement guarantee →
 * the read-only ROLE. Only the last one is real DDL/DML enforcement.
 *
 * The service boots healthy with no databases configured: a missing DSN fails
 * that alias closed at query time instead of taking the gateway down.
 */

import { createHash } from "node:crypto"
import { appendFileSync, mkdirSync } from "node:fs"
import { dirname } from "node:path"

import { SQL } from "bun"

import { fallbackEngine, loadPatternEngine } from "../pii-plugin/patterns.ts"
import { redactText } from "../pii-plugin/redact.ts"
import { createTokenService } from "../pii-plugin/tokenize.ts"
import { checkStatement } from "./statement.ts"

export const DEFAULTS = Object.freeze({
  port: 3000,
  hostname: "0.0.0.0",
  scope: "global",
  maxRows: 500,
  maxBytes: 262144,
  timeoutMs: 15000,
  auditFile: "/app/state/audit.jsonl",
  analyzerTimeoutMs: 3000,
  connectTimeoutSeconds: 5,
  poolMax: 4,
  /** Request body cap. A statement is small; anything larger is a bug or abuse. */
  maxRequestBytes: 1024 * 1024,
  /** Recursion cap for JSON/JSONB columns. */
  maxDepth: 8,
})

const ERROR_CLASSES = Object.freeze([
  "syntax",
  "permission",
  "timeout",
  "connection",
  "policy",
])

function positiveInt(value, fallback) {
  const parsed = Number.parseInt(String(value ?? ""), 10)
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback
}

function envValue(env, name) {
  const value = env ? env[name] : undefined
  return typeof value === "string" && value.trim() !== "" ? value.trim() : undefined
}

/**
 * Credentials never reach a log line. Keeps the role name (not a secret) and
 * masks the password: `postgres://gate_ro:***@db:5432/metrics`.
 */
export function scrubDsn(text) {
  return String(text ?? "").replace(
    /(postgres(?:ql)?:\/\/)([^:@/\s]+)(?::[^@\s]*)?@/gi,
    (_match, scheme, user) => `${scheme}${user}:***@`,
  )
}

/** 12 hex chars of the statement digest: the audit trail can be correlated, never replayed. */
export function statementDigest(sql) {
  return createHash("sha256").update(String(sql ?? ""), "utf8").digest("hex").slice(0, 12)
}

/**
 * Settings from the environment. The token key is the one hard requirement: a
 * gateway that cannot mint pseudonyms would have to return raw rows, so it
 * refuses to start instead (fail closed).
 */
export function configFromEnv(env = process.env) {
  const keyText = envValue(env, "HARNESS_PII_TOKEN_KEY")
  if (!keyText || keyText.length < 16) {
    throw new Error(
      "HARNESS_PII_TOKEN_KEY is required (min 16 chars): the gateway cannot mint tokens without it",
    )
  }
  // Same derivation as pii-plugin's loadTokenKey: the HMAC key is
  // sha256(configured text), NOT the text itself. Using the text directly would
  // mint a different token for the same value and silently break correlation
  // with sensitive_read. The state-dir key file is deliberately not read: the
  // hardened profile pins the env var.
  const key = createHash("sha256").update(keyText, "utf8").digest()
  return Object.freeze({
    port: positiveInt(envValue(env, "PORT"), DEFAULTS.port),
    hostname: DEFAULTS.hostname,
    key,
    scope: envValue(env, "HARNESS_PII_SCOPE") ?? DEFAULTS.scope,
    dsns: parseDsns(envValue(env, "SQLGATE_DSNS")),
    maxRows: positiveInt(envValue(env, "SQLGATE_MAX_ROWS"), DEFAULTS.maxRows),
    maxBytes: positiveInt(envValue(env, "SQLGATE_MAX_BYTES"), DEFAULTS.maxBytes),
    timeoutMs: positiveInt(envValue(env, "SQLGATE_TIMEOUT_MS"), DEFAULTS.timeoutMs),
    analyzerUrl: envValue(env, "HARNESS_PII_ANALYZER_URL"),
    auditFile: envValue(env, "SQLGATE_AUDIT_FILE") ?? DEFAULTS.auditFile,
    ipAllowlist: String(envValue(env, "HARNESS_PII_IP_ALLOWLIST") ?? "")
      .split(/[,\s]+/)
      .map((item) => item.trim())
      .filter(Boolean),
  })
}

/**
 * `{"metrics": "postgres://gate_ro:pass@host:5432/metrics"}`. A malformed value
 * boots with zero aliases (every query then fails closed) instead of refusing
 * to start: the gateway's own health must not depend on a DSN line being valid.
 */
export function parseDsns(raw) {
  if (!raw) return Object.freeze({})
  let parsed
  try {
    parsed = JSON.parse(raw)
  } catch {
    return Object.freeze({})
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return Object.freeze({})
  const dsns = {}
  for (const [alias, dsn] of Object.entries(parsed)) {
    if (typeof dsn !== "string" || dsn.trim() === "") continue
    dsns[alias] = dsn.trim()
  }
  return Object.freeze(dsns)
}

export function aliasList(config) {
  return Object.keys(config.dsns ?? {})
}

/** A DSN that is absent or not a postgres URL cannot be dialled; the alias refuses. */
function usableDsn(config, alias) {
  if (!Object.prototype.hasOwnProperty.call(config.dsns ?? {}, alias)) return undefined
  const dsn = config.dsns[alias]
  return /^postgres(?:ql)?:\/\//i.test(dsn) ? dsn : undefined
}

/**
 * Real executor: one Bun.SQL pool per alias, created lazily.
 *
 * `unsafe(sql, [])` is deliberate — the empty parameter array keeps the query on
 * the extended wire protocol, which carries at most one statement, so the
 * single-statement rule is enforced by the server as well as by statement.ts.
 */
export function createPgExecutor(dsn, options = {}) {
  const pool = new SQL({
    url: dsn,
    max: options.poolMax ?? DEFAULTS.poolMax,
    idleTimeout: 30,
    connectionTimeout: options.connectTimeoutSeconds ?? DEFAULTS.connectTimeoutSeconds,
  })
  return {
    async query(sql, signal, maxRows) {
      const query = pool.unsafe(sql, [])
      const cancel = () => {
        try {
          query.cancel()
        } catch {
          // Cancel is best effort: the deadline already failed the request.
        }
      }
      if (signal.aborted) cancel()
      else signal.addEventListener("abort", cancel, { once: true })
      try {
        const rows = await query
        // One row past the cap is enough to know the result was cut; keeping
        // more would mean holding rows nobody can read anyway.
        return Array.isArray(rows) ? rows.slice(0, maxRows + 1) : []
      } finally {
        signal.removeEventListener("abort", cancel)
      }
    },
    async close() {
      await pool.close({ timeout: 5 })
    },
  }
}

function sqlStateOf(error) {
  const errno = String(error?.errno ?? "")
  return /^[0-9A-Z]{5}$/.test(errno) ? errno : undefined
}

/** SQLSTATE → one of the five contract classes. */
export function classForSqlState(sqlstate) {
  if (sqlstate === "42501" || sqlstate.startsWith("28")) return "permission"
  if (sqlstate === "57014") return "timeout"
  if (sqlstate.startsWith("42") || sqlstate.startsWith("3F")) return "syntax"
  // 08 (connection exception), 53 (insufficient resources), 57 (operator
  // intervention), 40 (transaction rollback), 3D (unknown database) and any
  // unmapped class are transport-level from the caller's point of view.
  return "connection"
}

/**
 * Map a driver failure to the shape-only contract. The driver's own message is
 * never forwarded: it embeds the statement text and its literals, which is
 * exactly the leak finding 6 is about.
 */
export function mapError(error, signal) {
  const code = String(error?.code ?? "")
  if (signal?.aborted || /QUERY_CANCELLED|TIMEOUT/i.test(code)) {
    return { code: "SQLGATE_TIMEOUT", class: "timeout" }
  }
  const sqlstate = sqlStateOf(error)
  if (sqlstate) return { code: sqlstate, class: classForSqlState(sqlstate) }
  if (/CONNECTION|CONNECT|REFUSED|CLOSED|EHOSTUNREACH|ENOTFOUND/i.test(code)) {
    return { code: "SQLGATE_CONNECTION", class: "connection" }
  }
  return { code: "SQLGATE_DB_ERROR", class: "connection" }
}

const CLASS_HINTS = Object.freeze({
  syntax: "the database rejected the statement (check table and column names)",
  permission: "the read-only role is not allowed to run this statement",
  timeout: "the statement exceeded the gateway timeout",
  connection: "the database for this alias is unreachable or misconfigured",
  policy: "the statement was refused by the gateway policy",
})

export function errorPayload(code, errorClass, hint) {
  const resolved = ERROR_CLASSES.includes(errorClass) ? errorClass : "connection"
  return {
    ok: false,
    error: {
      code: String(code ?? "SQLGATE_DB_ERROR"),
      class: resolved,
      hint: hint ?? CLASS_HINTS[resolved],
    },
  }
}

/**
 * Redact one value recursively. Column NAMES are schema metadata and stay raw
 * (documented residual: a column called `email` says a table has emails, the
 * value does not).
 */
export function redactValue(value, deps, depth = 0) {
  if (value === null || value === undefined) return null
  const type = typeof value
  if (type === "string") return redactText(value, deps).text
  // Numbers are scanned too: a float8 card number arrives as a JS number and
  // would otherwise bypass every pattern. Non-matching shapes are unchanged.
  if (type === "number") return redactText(String(value), deps).text
  if (type === "boolean") return value
  if (type === "bigint") return redactText(value.toString(), deps).text
  if (type === "function" || type === "symbol") return null
  if (value instanceof Date) return redactText(value.toISOString(), deps).text
  // Raw bytes cannot be scanned by a text engine, so they are not shipped.
  if (value instanceof Uint8Array) return `[binary ${value.byteLength} bytes]`
  if (depth >= DEFAULTS.maxDepth) return "[truncated: depth]"
  if (Array.isArray(value)) return value.map((item) => redactValue(item, deps, depth + 1))
  if (type === "object") {
    const out = {}
    for (const [key, item] of Object.entries(value)) {
      out[key] = redactValue(item, deps, depth + 1)
    }
    return out
  }
  return null
}

/** JSONL audit sink. Append failures are logged and never fail the query. */
export function createAuditWriter(file, log) {
  let ready = false
  const ensureDir = () => {
    if (ready) return
    mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
    ready = true
  }
  return async function audit(row) {
    try {
      ensureDir()
      appendFileSync(file, `${JSON.stringify(row)}\n`, { encoding: "utf8", mode: 0o600 })
    } catch (error) {
      log(`audit append failed (${String(error?.code ?? "error")})`)
    }
  }
}

/**
 * One request. `deps`:
 *   config, engine, tokenService, ipAllowlist  — built once at boot
 *   sqlFor(alias)                              — executor or throw (injectable)
 *   audit(row)                                 — JSONL sink
 *   log(line)                                  — already DSN-scrubbed
 *
 * Never throws: every path returns the documented shape.
 */
export async function handleQuery(body, deps) {
  const config = deps.config
  const startedAt = Date.now()
  let alias = ""
  let digest = statementDigest("")

  const finish = async (payload, extra = {}) => {
    // A shaped refusal records its class: the audit trail says WHY, the
    // response carries the detail.
    const errorClass = payload && payload.ok === false ? payload.error?.class : undefined
    await deps.audit({
      v: 1,
      ts: new Date(startedAt).toISOString(),
      alias,
      sql_sha256: digest,
      rowCount: extra.rowCount ?? 0,
      truncated: extra.truncated === true,
      bytes: extra.bytes ?? 0,
      ...(errorClass ? { error_class: errorClass } : {}),
    })
    return payload
  }

  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return finish(errorPayload("SQLGATE_BAD_REQUEST", "policy", "body must be a JSON object"))
  }
  alias = typeof body.alias === "string" ? body.alias.trim() : ""
  const sql = typeof body.sql === "string" ? body.sql : ""
  if (sql !== "") digest = statementDigest(sql)
  if (alias === "" || sql.trim() === "") {
    return finish(
      errorPayload("SQLGATE_BAD_REQUEST", "policy", "alias and sql must be non-empty strings"),
    )
  }

  // 1. Alias allowlist. Exact match: no globbing, no prefix matching.
  if (!Object.prototype.hasOwnProperty.call(config.dsns ?? {}, alias)) {
    return finish(
      errorPayload("SQLGATE_UNKNOWN_ALIAS", "policy", "unknown alias: ask the operator to configure it"),
    )
  }
  if (!usableDsn(config, alias)) {
    return finish(
      errorPayload("SQLGATE_NO_DSN", "connection", "no database is configured for this alias"),
    )
  }

  // 2. Statement policy.
  const statement = checkStatement(sql)
  if (statement.ok !== true) {
    return finish(errorPayload(statement.code, "policy", statement.reason))
  }

  // 3. Execute under the deadline.
  let executor
  try {
    executor = deps.sqlFor(alias)
  } catch {
    return finish(
      errorPayload("SQLGATE_NO_DSN", "connection", "no database is configured for this alias"),
    )
  }

  const signal = AbortSignal.timeout(config.timeoutMs)
  let rawRows
  try {
    // Race the query against the deadline: cancel() is best effort, so an
    // unresponsive connection must not hang the request or skip its audit row.
    rawRows = await Promise.race([
      executor.query(sql, signal, config.maxRows),
      new Promise((_, reject) => {
        signal.addEventListener("abort", () => reject(new Error("QUERY_CANCELLED")), { once: true })
      }),
    ])
  } catch (error) {
    const mapped = mapError(error, signal)
    deps.log(`query failed alias=${alias} code=${mapped.code} class=${mapped.class}`)
    return finish(errorPayload(mapped.code, mapped.class))
  }
  if (!Array.isArray(rawRows)) rawRows = []

  // 4. Row cap.
  let truncated = false
  let totalHint
  if (rawRows.length > config.maxRows) {
    rawRows = rawRows.slice(0, config.maxRows)
    truncated = true
    totalHint = `row cap ${config.maxRows} reached; more rows exist`
  }

  // 5. Redact per value, then cap by serialized size. Redacting the JSON blob
  // would corrupt structure; column names stay raw by design.
  const redactDeps = {
    engine: deps.engine,
    tokenService: deps.tokenService,
    ipAllowlist: deps.ipAllowlist,
  }
  const rows = []
  let bytes = 2 // "[" + "]"
  for (const raw of rawRows) {
    let row
    try {
      row = redactValue(raw, redactDeps)
    } catch {
      return finish(errorPayload("SQLGATE_INTERNAL", "connection"))
    }
    if (!row || typeof row !== "object" || Array.isArray(row)) row = { value: row }
    const size = Buffer.byteLength(JSON.stringify(row), "utf8") + (rows.length === 0 ? 0 : 1)
    if (bytes + size > config.maxBytes) {
      truncated = true
      totalHint = `byte cap ${config.maxBytes} reached; trailing rows dropped`
      break
    }
    rows.push(row)
    bytes += size
  }

  deps.log(
    `query ok alias=${alias} rows=${rows.length} bytes=${bytes}` + (truncated ? " truncated" : ""),
  )
  return finish(
    {
      ok: true,
      rowCount: rows.length,
      truncated,
      bytes,
      rows,
      ...(totalHint ? { totalHint } : {}),
    },
    { rowCount: rows.length, truncated, bytes },
  )
}

/**
 * GET /health. `engine` is the verify probe's field: "sidecar" once the
 * recognizer sync from pii-analyzer succeeded, "embedded" while fallback
 * patterns are in use.
 */
export function healthPayload(config, engineSource) {
  return {
    ok: true,
    aliases: aliasList(config),
    engine: String(engineSource).startsWith("sidecar") ? "sidecar" : "embedded",
  }
}

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  })
}

async function engineState(config, deps) {
  let result
  try {
    result = await loadPatternEngine({
      url: config.analyzerUrl,
      timeoutMs: Math.min(config.timeoutMs, DEFAULTS.analyzerTimeoutMs),
    })
  } catch (error) {
    result = {
      engine: fallbackEngine(),
      source: "embedded",
      error: String(error?.message ?? error),
    }
  }
  const source = result.source === "sidecar" || result.source === "sidecar-names" ? "sidecar" : "embedded"
  deps.log(
    `engine ${source}` + (result.error ? ` sync_error=${String(result.error).slice(0, 120)}` : ""),
  )
  return { engine: result.engine, source }
}

/**
 * Boot. Kept out of the module body so importing this file (self-test, build
 * check) has no side effects and needs no key, network or database.
 */
async function main() {
  let config
  try {
    config = configFromEnv(process.env)
  } catch (error) {
    console.error(`[sql-gate] ${scrubDsn(error?.message ?? error)}`)
    process.exit(1)
  }

  const log = (message) => {
    try {
      console.error(scrubDsn(`[sql-gate] ${message}`))
    } catch {
      // stderr closed: the audit file is the durable trail.
    }
  }

  const tokenService = createTokenService({ key: config.key, scope: config.scope })
  const { engine, source } = await engineState(config, { log })

  const executors = new Map()
  const sqlFor = (alias) => {
    if (executors.has(alias)) return executors.get(alias)
    const dsn = usableDsn(config, alias)
    if (!dsn) throw new Error("no dsn")
    const executor = createPgExecutor(dsn)
    executors.set(alias, executor)
    return executor
  }

  const deps = {
    config,
    engine,
    tokenService,
    ipAllowlist: config.ipAllowlist,
    sqlFor,
    audit: createAuditWriter(config.auditFile, log),
    log,
  }

  const server = Bun.serve({
    port: config.port,
    hostname: config.hostname,
    async fetch(request) {
      const url = new URL(request.url)
      if (url.pathname === "/health") {
        return jsonResponse(healthPayload(config, source))
      }
      if (url.pathname !== "/query") return jsonResponse(errorPayload("SQLGATE_NOT_FOUND", "policy"), 404)
      if (request.method !== "POST") {
        return jsonResponse(errorPayload("SQLGATE_BAD_REQUEST", "policy", "POST /query only"), 405)
      }
      const text = await request.text()
      if (Buffer.byteLength(text, "utf8") > DEFAULTS.maxRequestBytes) {
        return jsonResponse(errorPayload("SQLGATE_BAD_REQUEST", "policy", "request body too large"), 413)
      }
      let body
      try {
        body = JSON.parse(text)
      } catch {
        return jsonResponse(errorPayload("SQLGATE_BAD_REQUEST", "policy", "body must be JSON"), 400)
      }
      try {
        return jsonResponse(await handleQuery(body, deps))
      } catch (error) {
        log(`internal error (${String(error?.code ?? error?.name ?? "error")})`)
        return jsonResponse(errorPayload("SQLGATE_INTERNAL", "connection"), 500)
      }
    },
  })

  log(`listening on ${config.hostname}:${server.port} aliases=${aliasList(config).join(",") || "none"}`)

  const shutdown = async () => {
    try {
      await server.stop()
      for (const executor of executors.values()) await executor.close()
    } catch {
      // Shutting down already.
    }
    process.exit(0)
  }
  process.on("SIGTERM", shutdown)
  process.on("SIGINT", shutdown)
}

if (import.meta.main) await main()
