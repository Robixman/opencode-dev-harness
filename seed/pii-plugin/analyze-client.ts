/**
 * Minimal HTTP client for the Presidio analyzer sidecar.
 *
 * Endpoints:
 *   POST /analyze      { text, entities, ad_hoc_recognizers }
 *   GET  /recognizers  startup pattern sync
 *
 * Only Node builtins (http/https) are used; no npm dependency is installed.
 */

import http from "node:http"
import https from "node:https"

export const DEFAULT_TIMEOUT_MS = 8000
export const MAX_RESPONSE_BYTES = 16 * 1024 * 1024

function joinUrl(base, path) {
  const root = String(base ?? "").replace(/\/+$/, "")
  return `${root}/${String(path).replace(/^\/+/, "")}`
}

function requestJson({ url, method = "GET", body, timeoutMs = DEFAULT_TIMEOUT_MS, maxBytes = MAX_RESPONSE_BYTES }) {
  return new Promise((resolve, reject) => {
    let parsed
    try {
      parsed = new URL(url)
    } catch {
      const error = new Error("invalid analyzer URL")
      error.code = "EURL"
      reject(error)
      return
    }
    const transport = parsed.protocol === "https:" ? https : parsed.protocol === "http:" ? http : null
    if (!transport) {
      const error = new Error("analyzer URL must use http or https")
      error.code = "EPROTOCOL"
      reject(error)
      return
    }
    const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body), "utf8")
    const headers = { accept: "application/json" }
    if (payload) {
      headers["content-type"] = "application/json"
      headers["content-length"] = String(payload.length)
    }
    let settled = false
    const finish = (error, value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      if (error) reject(error)
      else resolve(value)
    }
    let request = null
    const timer = setTimeout(() => {
      const error = new Error(`analyzer request timed out after ${timeoutMs}ms`)
      error.code = "ETIMEDOUT"
      if (request) request.destroy(error)
    }, Math.max(1, Number(timeoutMs) || DEFAULT_TIMEOUT_MS))
    if (typeof timer.unref === "function") timer.unref()

    request = transport.request(
      parsed,
      { method, headers },
      (response) => {
        const status = Number(response.statusCode ?? 0)
        const chunks = []
        let size = 0
        response.on("data", (chunk) => {
          size += chunk.length
          if (size > maxBytes) {
            const error = new Error("analyzer response exceeded the size limit")
            error.code = "ETOOLARGE"
            response.destroy(error)
            return
          }
          chunks.push(chunk)
        })
        response.on("error", (error) => finish(error))
        response.on("end", () => {
          if (status < 200 || status >= 300) {
            const error = new Error(`analyzer returned HTTP ${status}`)
            error.code = `HTTP_${status}`
            finish(error)
            return
          }
          const text = Buffer.concat(chunks).toString("utf8")
          try {
            finish(null, text === "" ? null : JSON.parse(text))
          } catch {
            const error = new Error("analyzer returned invalid JSON")
            error.code = "EBADJSON"
            finish(error)
          }
        })
      },
    )
    request.on("error", (error) => finish(error))
    request.on("timeout", () => {
      const error = new Error(`analyzer request timed out after ${timeoutMs}ms`)
      error.code = "ETIMEDOUT"
      request.destroy(error)
    })
    request.setTimeout(Math.max(1, Number(timeoutMs) || DEFAULT_TIMEOUT_MS))
    if (payload) request.write(payload)
    request.end()
  })
}

function normalizeHit(hit, text) {
  if (!hit || typeof hit !== "object") return null
  const entity = hit.entity_type ?? hit.entityType ?? hit.entity ?? hit.type
  let start = Number(hit.start)
  let end = Number(hit.end)
  if ((!Number.isFinite(start) || !Number.isFinite(end)) && typeof hit.value === "string") {
    const index = text.indexOf(hit.value)
    if (index >= 0) {
      start = index
      end = index + hit.value.length
    }
  }
  if (!Number.isFinite(start) || !Number.isFinite(end)) return null
  if (start < 0 || end > text.length || end <= start) return null
  return {
    entity_type: String(entity ?? "PII"),
    start,
    end,
    score: Number.isFinite(Number(hit.score)) ? Number(hit.score) : 0.5,
    rule: String(hit.recognition_metadata?.recognizer_name ?? hit.recognizer_name ?? hit.rule ?? "presidio"),
  }
}

/**
 * POST /analyze and return normalised span hits.
 */
export async function analyze(text, options = {}) {
  const input = String(text ?? "")
  if (input === "") return []
  const base = options.url || "http://pii-analyzer:3000"
  const body = {
    text: input,
    // Presidio requires a language; the request contract in the plan names the
    // payload fields, and language is the one field Presidio rejects without.
    language: options.language || "en",
    entities: Array.isArray(options.entities) ? options.entities : undefined,
    ad_hoc_recognizers:
      Array.isArray(options.adHocRecognizers) && options.adHocRecognizers.length > 0
        ? options.adHocRecognizers
        : undefined,
  }
  const payload = await requestJson({
    url: joinUrl(base, "analyze"),
    method: "POST",
    body,
    timeoutMs: options.timeoutMs,
    maxBytes: options.maxBytes,
  })
  const results = Array.isArray(payload)
    ? payload
    : Array.isArray(payload?.results)
      ? payload.results
      : Array.isArray(payload?.data)
        ? payload.data
        : Array.isArray(payload?.analyze_results)
          ? payload.analyze_results
          : []
  return results.map((hit) => normalizeHit(hit, input)).filter(Boolean)
}

/**
 * GET /recognizers used for startup pattern sync.
 */
export async function fetchRecognizers(options = {}) {
  return requestJson({
    url: joinUrl(options.url || "http://pii-analyzer:3000", "recognizers"),
    method: "GET",
    timeoutMs: options.timeoutMs,
    maxBytes: options.maxBytes,
  })
}

export const analyzerInternals = Object.freeze({ joinUrl, requestJson })
