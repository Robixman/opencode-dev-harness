/**
 * Loopback-only restore endpoint.
 *
 * POST /restore with header x-harness-pii-secret (or Authorization: Bearer).
 * Body: { token } | { tokens: [...] } | { text }
 * Response: { restored: { token: raw }, text? }
 *
 * Lookup is exact-token only. There is no list-all / enumeration route, and
 * response bodies never include unknown tokens.
 */

import http from "node:http"
import { timingSafeEqual } from "node:crypto"
import { recordRestore, recordRestoreBatch } from "./audit.ts"
import { extractTokens } from "./tokenize.ts"

const MAX_BODY_BYTES = 256 * 1024
const PROBE_TIMEOUT_MS = 300

function safeEqual(left, right) {
  const a = Buffer.from(String(left ?? ""), "utf8")
  const b = Buffer.from(String(right ?? ""), "utf8")
  if (a.length !== b.length || a.length === 0) return false
  return timingSafeEqual(a, b)
}

/**
 * Is a restore server alive on the fixed port? Other plugin instances of the
 * same install compete for that port; an alive owner answers GET /health.
 * Anything else (refusal, timeout, a non-restore listener) counts as "not
 * alive" for the retry loop's logging decisions only.
 */
function probeOwnerAlive(host, port) {
  return new Promise((resolve) => {
    const done = (value) => resolve(Boolean(value))
    try {
      const request = http.request(
        { host, port, path: "/health", method: "GET", timeout: PROBE_TIMEOUT_MS },
        (response) => {
          done(response.statusCode === 200)
          response.resume()
        },
      )
      request.on("timeout", () => request.destroy(new Error("probe timeout")))
      request.on("error", () => done(false))
      request.end()
    } catch {
      done(false)
    }
  })
}

function headerValue(request, name) {
  const value = request.headers[name]
  if (Array.isArray(value)) return value[0] ?? ""
  return typeof value === "string" ? value : ""
}

function providedSecret(request) {
  const direct =
    headerValue(request, "x-harness-pii-secret") ||
    headerValue(request, "x-harness-pii-token") ||
    ""
  if (direct !== "") return direct
  const authorization = headerValue(request, "authorization")
  const match = /^Bearer\s+(.+)$/i.exec(authorization)
  return match ? match[1] : ""
}

function readBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    request.on("data", (chunk) => {
      size += chunk.length
      if (size > MAX_BODY_BYTES) {
        const error = new Error("request body too large")
        error.code = "ETOOLARGE"
        request.destroy(error)
        return
      }
      chunks.push(chunk)
    })
    request.on("error", reject)
    request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")))
  })
}

function send(response, status, payload) {
  if (response.headersSent) {
    response.end()
    return
  }
  const body = JSON.stringify(payload)
  response.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store",
  })
  response.end(body)
}

/**
 * @param {object} options
 * @param {object} options.vault VaultStore
 * @param {string} options.secret shared secret
 * @param {number} [options.port]
 * @param {string} [options.host]
 * @param {string} [options.mode]
 * @param {object} [options.audit] AuditLog for `direction: restore` rows
 * @param {object} [options.tokenService] used to recompute value_hmac
 */
export function startRestoreServer(options = {}) {
  const vault = options.vault
  const secret = String(options.secret ?? "")
  if (!vault || typeof vault.lookup !== "function") {
    throw new Error("harness-pii: restore server requires a vault")
  }
  if (secret === "") {
    throw new Error("harness-pii: restore server requires a shared secret")
  }
  // Loopback only. Ignore any non-loopback host request.
  const host = "127.0.0.1"
  const port = Number.isInteger(options.port) ? options.port : 7331
  const mode = options.mode || "enforce"

  // A lookup is a restore event. Audit is best-effort: a broken journal must
  // not turn a successful restore into a 500.
  const auditContext = {
    seam: "restore.server",
    rule: "restore",
    keyId: vault.keyId,
  }
  const auditRestore = (token, value) => {
    try {
      recordRestore(options.audit, options.tokenService, { token, raw: value }, auditContext)
    } catch {
      // Journal errors are diagnostics-only at this boundary.
    }
  }
  // One request can request up to MAX_BODY_BYTES worth of tokens; journal them
  // with a single append instead of one open/write/fsync per token.
  const auditRestoreBatch = (items) => {
    if (!items || items.length === 0) return
    try {
      recordRestoreBatch(options.audit, options.tokenService, items, auditContext)
    } catch {
      // Journal errors are diagnostics-only at this boundary.
    }
  }

  const server = http.createServer(async (request, response) => {
    try {
      const url = new URL(request.url || "/", "http://127.0.0.1")
      if (url.pathname === "/health") {
        send(response, 200, { ok: true, service: "harness-pii", mode })
        return
      }
      if (url.pathname !== "/restore") {
        send(response, 404, { error: "not_found" })
        return
      }
      if (!safeEqual(providedSecret(request), secret)) {
        send(response, 401, { error: "unauthorized" })
        return
      }
      const method = (request.method || "GET").toUpperCase()
      if (method === "GET") {
        const token = url.searchParams.get("token")
        if (!token) {
          send(response, 400, { error: "token_required" })
          return
        }
        const value = vault.lookup(token)
        if (value !== undefined) auditRestore(token, value)
        send(response, 200, { restored: value === undefined ? {} : { [token]: value } })
        return
      }
      if (method !== "POST") {
        send(response, 405, { error: "method_not_allowed" })
        return
      }
      const raw = await readBody(request)
      let payload = {}
      if (raw.trim() !== "") {
        try {
          payload = JSON.parse(raw)
        } catch {
          send(response, 400, { error: "invalid_json" })
          return
        }
      }
      if (!payload || typeof payload !== "object") {
        send(response, 400, { error: "invalid_body" })
        return
      }
      const requested = new Set()
      if (typeof payload.token === "string") requested.add(payload.token)
      if (typeof payload.text === "string") {
        for (const token of extractTokens(payload.text)) requested.add(token)
      }
      if (Array.isArray(payload.tokens)) {
        for (const token of payload.tokens) {
          if (typeof token === "string") requested.add(token)
        }
      }
      const restored = {}
      const audited = []
      for (const token of requested) {
        const value = vault.lookup(token)
        if (value === undefined) continue
        restored[token] = value
        audited.push({ token, raw: value })
      }
      auditRestoreBatch(audited)
      const result = { restored }
      if (typeof payload.text === "string") {
        let text = payload.text
        // Longest first: a token that is a prefix of another token must not
        // corrupt the longer one.
        const entries = Object.entries(restored).sort((a, b) => b[0].length - a[0].length)
        for (const [token, value] of entries) {
          text = text.split(token).join(value)
        }
        result.text = text
      }
      send(response, 200, result)
    } catch (error) {
      if (error && error.code === "ETOOLARGE") {
        send(response, 413, { error: "body_too_large" })
        return
      }
      send(response, 500, { error: "restore_failed" })
    }
  })

  return new Promise((resolve, reject) => {
    const onError = (error) => {
      reject(error)
    }
    server.once("error", onError)
    server.listen(port, host, () => {
      server.removeListener("error", onError)
      server.on("error", () => {
        // Runtime errors after listen must not crash the OpenCode process.
      })
      const address = server.address()
      const actualPort = address && typeof address === "object" ? address.port : port
      resolve({
        server,
        host,
        port: actualPort,
        close: () =>
          new Promise((done) => {
            if (!server.listening) {
              done()
              return
            }
            server.close(() => done())
          }),
      })
    })
  })
}

function isAddressInUse(error) {
  if (!error) return false
  if (error.code === "EADDRINUSE") return true
  return /EADDRINUSE/.test(String(error.message || ""))
}

/**
 * Retry wrapper around startRestoreServer.
 *
 * The host loads a plugin several times per cycle and disposes superseded
 * instances. Only one instance can bind the fixed restore port; the others see
 * EADDRINUSE and must wait until the owner is disposed. Retries happen only for
 * EADDRINUSE — a missing vault or secret is fatal and reported once.
 *
 * Logging cadence is owned here: onRetry runs only for report-worthy retries —
 * the first EADDRINUSE attempt when no owner serves /health on the port, every
 * 200th attempt of that unowned state, and once when an owner that had
 * silenced the loop exits (cause.ownerGone). While an owner is alive the
 * losing instances stay completely silent.
 *
 * @param {object} options same as startRestoreServer, plus:
 * @param {number} [options.retryMs=500]
 * @param {(handle: object) => void} [options.onBound]
 * @param {(error: Error, attempt: number, cause?: {ownerGone?: boolean}) => void} [options.onRetry]
 * @param {(error: Error) => void} [options.onFatal]
 * @returns {{ stop: () => Promise<void>, whenBound: Promise<object|null> }}
 */
export function startRestoreServerWithRetry(options = {}) {
  const retryMs =
    Number.isFinite(Number(options.retryMs)) && Number(options.retryMs) > 0
      ? Number(options.retryMs)
      : 500
  const onBound = typeof options.onBound === "function" ? options.onBound : null
  const onRetry = typeof options.onRetry === "function" ? options.onRetry : null
  const onFatal = typeof options.onFatal === "function" ? options.onFatal : null
  const probePort = Number.isInteger(options.port) ? options.port : 7331

  let stopped = false
  let handle = null
  let timer = null
  let attempt = 0
  let settled = false
  let quiet = false
  let resolveBound
  const whenBound = new Promise((resolve) => {
    resolveBound = resolve
  })
  const finish = (value) => {
    if (settled) return
    settled = true
    resolveBound(value)
  }

  const schedule = () => {
    if (stopped) return
    try {
      timer = setTimeout(attemptBind, retryMs)
      if (timer && typeof timer.unref === "function") timer.unref()
    } catch {
      timer = null
    }
  }

  const attemptBind = () => {
    timer = null
    if (stopped) {
      finish(null)
      return
    }
    attempt += 1
    let pending
    try {
      pending = startRestoreServer(options)
    } catch (error) {
      // Synchronous validation failure (missing vault/secret): fatal.
      stopped = true
      if (onFatal) onFatal(error)
      finish(null)
      return
    }
    Promise.resolve(pending).then(
      (bound) => {
        if (stopped) {
          // stop() ran while the listen was in flight; never leave an orphan.
          try {
            Promise.resolve(bound.close()).catch(() => {})
          } catch {
            // Best effort.
          }
          finish(null)
          return
        }
        handle = bound
        finish(bound)
        if (onBound) {
          try {
            onBound(bound)
          } catch {
            // A callback must not break the server.
          }
        }
      },
      (error) => {
        if (stopped) {
          finish(null)
          return
        }
        if (isAddressInUse(error)) {
          // Decide logging by owner state: an alive restore server (another
          // plugin instance of this install) silences the loop until it exits.
          probeOwnerAlive("127.0.0.1", probePort).then((alive) => {
            if (stopped) {
              finish(null)
              return
            }
            if (alive) {
              quiet = true
              schedule()
              return
            }
            const wasQuiet = quiet
            quiet = false
            if (onRetry && (wasQuiet || attempt === 1 || attempt % 200 === 0)) {
              try {
                onRetry(error, attempt, wasQuiet ? { ownerGone: true } : undefined)
              } catch {
                // Best effort.
              }
            }
            schedule()
          })
          return
        }
        stopped = true
        if (onFatal) onFatal(error)
        finish(null)
      },
    )
  }

  // Start immediately; callers must not block on binding.
  attemptBind()

  return {
    whenBound,
    stop: () => {
      stopped = true
      if (timer) {
        try {
          clearTimeout(timer)
        } catch {
          // Ignore teardown errors.
        }
        timer = null
      }
      const current = handle
      handle = null
      finish(null)
      // Only the owner closes: handle is non-null only when this loop bound it.
      if (!current) return Promise.resolve()
      try {
        return Promise.resolve(current.close())
      } catch {
        return Promise.resolve()
      }
    },
  }
}
