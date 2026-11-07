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
import { extractTokens } from "./tokenize.ts"

const MAX_BODY_BYTES = 256 * 1024

function safeEqual(left, right) {
  const a = Buffer.from(String(left ?? ""), "utf8")
  const b = Buffer.from(String(right ?? ""), "utf8")
  if (a.length !== b.length || a.length === 0) return false
  return timingSafeEqual(a, b)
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
      for (const token of requested) {
        const value = vault.lookup(token)
        if (value !== undefined) restored[token] = value
      }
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
