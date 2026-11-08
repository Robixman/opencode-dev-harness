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
import { canonicalEntityType } from "./tokenize.ts"

const NER_FAMILY = new Set(["PERSON", "LOCATION", "ORG", "ORGANIZATION"])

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
 * True when the text contains scripts the primary "en" pipeline cannot reason
 * about. Kept exported for diagnostics/operators; no longer the fallback
 * trigger (the trigger is "primary pass had no NER hit", operator decision
 * 2026-11-08).
 */
export function isNonLatinScript(text) {
  return /[\p{Script=Hangul}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Han}\p{Script=Cyrillic}\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Thai}\p{Script=Devanagari}]/u.test(
    String(text ?? ""),
  )
}

function overlaps(a, b) {
  return a.start < b.end && b.start < a.end
}

/**
 * Merge the fallback-language hits into the primary analysis: the primary
 * ("en") pass wins on every span it claims; secondary hits join only when they
 * fill text the primary pass left untouched.
 */
export function mixAnalysis(primary, secondary) {
  const base = Array.isArray(primary) ? primary.filter(Boolean) : []
  const extra = Array.isArray(secondary) ? secondary.filter(Boolean) : []
  const merged = [...base]
  for (const hit of extra) {
    // Overlap against primary and already-merged secondary hits identically.
    if (merged.some((item) => overlaps(hit, item))) continue
    merged.push(hit)
  }
  return merged
}

/**
 * POST /analyze and return normalised span hits.
 *
 * With `fallbackLanguage` set (the sidecar's "xx" model), a second pass runs
 * only when the primary pass found no NER-family hit (PERSON/LOCATION/ORG) —
 * operator decision 2026-11-08. A primary hit outranks the fallback even when
 * it is an over-wide span; the fallback only fills texts the primary pipeline
 * scored no name on. The fallback never carries ad-hoc recognizers (they are
 * language-bound to the primary) and its hits only fill spans the primary left
 * untouched.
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
  const primary = results.map((hit) => normalizeHit(hit, input)).filter(Boolean)
  const fallbackLanguage =
    typeof options.fallbackLanguage === "string" && options.fallbackLanguage !== ""
      ? options.fallbackLanguage
      : undefined
  if (!fallbackLanguage) return primary
  // Trigger (operator decision): only texts the primary pass scored no
  // name-shaped span on get the second call. A primary NER hit — even an
  // over-wide one — is final.
  if (
    primary.some((hit) =>
      NER_FAMILY.has(canonicalEntityType(hit.entity_type)),
    )
  ) {
    return primary
  }
  const fallbackBody = { ...body, language: fallbackLanguage, ad_hoc_recognizers: undefined }
  const fallbackPayload = await requestJson({
    url: joinUrl(base, "analyze"),
    method: "POST",
    body: fallbackBody,
    timeoutMs: options.timeoutMs,
    maxBytes: options.maxBytes,
  })
  const fallbackResults = Array.isArray(fallbackPayload)
    ? fallbackPayload
    : Array.isArray(fallbackPayload?.results)
      ? fallbackPayload.results
      : Array.isArray(fallbackPayload?.data)
        ? fallbackPayload.data
        : Array.isArray(fallbackPayload?.analyze_results)
          ? fallbackPayload.analyze_results
          : []
  const secondary = fallbackResults.map((hit) => normalizeHit(hit, input)).filter(Boolean)
  const merged = mixAnalysis(primary, secondary)
  if (typeof options.onFallback === "function") {
    // Count-only telemetry (no values, no text) so the fallback can prove it
    // engaged; receivers own silencing and log policy.
    try {
      options.onFallback(merged.length - primary.length)
    } catch {
      // Telemetry must never fail the analysis.
    }
  }
  return merged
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
