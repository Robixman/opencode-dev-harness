/**
 * Single redaction pipeline shared by the primary session.context seam and the
 * second-chance http.request seam. Keeping span merge + replacement here is
 * what stops the two seams from drifting.
 */

import { idSpanPlausible, nerSpanPlausible, scan, spanShapeValid, tightenSidecarSpan } from "./patterns.ts"
import { applyRedactions } from "./tokenize.ts"

function normaliseSidecarHits(hits, text = "") {
  if (!Array.isArray(hits)) return []
  return hits
    .map((hit) => {
      if (!hit || typeof hit !== "object") return null
      return {
        start: Number(hit.start),
        end: Number(hit.end),
        type: String(hit.entity_type ?? hit.entity ?? hit.type ?? "PII"),
        rule: String(hit.rule ?? hit.recognizer ?? "presidio"),
        score: Number.isFinite(Number(hit.score)) ? Number(hit.score) : 0.5,
      }
    })
    .filter(
      (hit) =>
        hit &&
        Number.isFinite(hit.start) &&
        Number.isFinite(hit.end) &&
        hit.start >= 0 &&
        hit.end > hit.start,
    )
    .map((hit) => {
      // Presidio can return over-wide spans (atext "=" in emails, label word in
      // PatternRecognizer matches). Tighten only sidecar spans; pattern-engine
      // spans come from scan() and are already exact.
      const tightened = tightenSidecarSpan(text, hit.type, hit.start, hit.end)
      return { ...hit, start: tightened.start, end: tightened.end }
    })
    .filter((hit) => {
      const value = text.slice(hit.start, hit.end)
      // NER sidecar hits are dropped here when they do not look like a name; a
      // code fragment would otherwise become a durable vault entry and a
      // retokenize seed. Only sidecar spans reach this function, so a
      // pattern-engine detection is never dropped.
      if (!nerSpanPlausible(hit.type, value)) return false
      // Internal-ID family sidecar spans carry the sidecar's structural shape
      // requirements (digit-anchored captures) independently of the registry
      // YAML that produced them.
      if (!idSpanPlausible(hit.type, value)) return false
      // The pattern-engine's own shape validation (Luhn, IBAN mod-97, phone
      // digit count, IP form) applies to sidecar hits of the same entities;
      // without it a Presidio recognizer that loosened or fired on a fragment
      // (phone "16865") would mint unvalidated.
      return spanShapeValid(hit.type, value)
    })
}

/**
 * Redact one string.
 *
 * @param {string} text
 * @param {object} options
 * @param {object} options.engine compiled pattern engine
 * @param {object} options.tokenService result of createTokenService()
 * @param {Array}  [options.sidecarHits] normalized /analyze hits
 * @param {boolean}[options.includePatterns=true]
 * @param {string} [options.rule="pattern"]
 * @returns {{text: string, decisions: Array}}
 */
export function redactText(text, options = {}) {
  const input = String(text ?? "")
  if (input === "") return { text: input, decisions: [] }
  const spans = []
  if (options.includePatterns !== false && options.engine) {
    spans.push(...scan(input, options.engine))
  }
  spans.push(...normaliseSidecarHits(options.sidecarHits, input))
  return applyRedactions(input, spans, options.tokenService, {
    placeholderRanges: options.placeholderRanges,
    urlRanges: options.urlRanges,
    ipAllowlist: options.ipAllowlist,
  })
}

export function redactPatternsOnly(text, options = {}) {
  return redactText(text, { ...options, sidecarHits: [], includePatterns: true })
}
