/**
 * Seam orchestration for harness-pii.
 *
 * Kept free of the `effect` import so the offline self-test can exercise the
 * primary/second-chance control flow directly. index.ts wraps these functions
 * in Effect promises.
 *
 * Primary invariant: a part's vault+audit records are written as soon as its
 * analysis succeeds, BEFORE the part is marked seen. The request copy is still
 * mutated only after every part analysed, so a later failure aborts without a
 * half-redacted provider payload and without cache-served invisible tokens.
 */

import { analyze } from "./analyze-client.ts"
import { rewriteBody } from "./body-rewrite.ts"
import { cacheKey, hashText } from "./cache.ts"
import { redactText } from "./redact.ts"
import { log } from "./log.ts"

export { log }

export function safeError(error) {
  if (!error) return "unknown"
  const code = error.code ?? error.name ?? error._tag
  const message =
    typeof error.message === "string" ? error.message.replace(/\s+/g, " ").slice(0, 160) : ""
  return [code, message].filter(Boolean).join(": ") || "error"
}

function setOwn(container, key, next) {
  if (Array.isArray(container)) {
    container[key] = next
    return
  }
  Object.defineProperty(container, key, {
    value: next,
    writable: true,
    enumerable: true,
    configurable: true,
  })
}

function addDirectUnit(container, key, useAnalyzer, units) {
  if (!container || typeof container[key] !== "string" || container[key] === "") return false
  units.push({
    get: () => container[key],
    set: (next) => setOwn(container, key, next),
    useAnalyzer,
  })
  return true
}

function collectStringUnits(root, useAnalyzer, units) {
  function visit(container, key, depth) {
    if (depth > 32) return
    const value = container[key]
    if (typeof value === "string") {
      if (value !== "") {
        units.push({
          get: () => container[key],
          set: (next) => setOwn(container, key, next),
          useAnalyzer,
        })
      }
      return
    }
    if (Array.isArray(value)) {
      for (let index = 0; index < value.length; index += 1) visit(value, index, depth + 1)
      return
    }
    if (value !== null && typeof value === "object") {
      for (const childKey of Object.keys(value)) visit(value, childKey, depth + 1)
    }
  }
  visit({ root }, "root", 0)
}

export function collectPrimaryUnits(event) {
  const units = []
  /**
   * Text units carry a treatment: "analyzer" (NER + patterns for real
   * conversation content), "patterns" (tool-call arguments — the sidecar would
   * mangle identifiers) or "system" (harness/preset instructions — patterns
   * only, never NER, never the reverse-index rewrite).
   *
   * System text is authoring chrome, not conversation: scanning it with NER
   * minted tech vocabulary as PERSON/LOCATION ("Markdown", "Django", date
   * fragments like "Tue Nov") into the append-only vault on the first request
   * of every new session, which then echoes back through restore. A name an
   * operator typed into their own config travels to the provider with the same
   * call either way; pattern-shaped values (emails, IPs, keys) stay covered.
   */
  const addText = (part, treatment) => {
    if (part && typeof part.text === "string" && part.text !== "") {
      units.push({
        get: () => part.text,
        set: (next) => {
          part.text = next
        },
        useAnalyzer: treatment !== "patterns" && treatment !== "system",
        // "system" skips the reverse index too: restored transcript values
        // never belong in harness-authored instructions, and rewriting vault
        // words inside them re-fires ghost tokens without any mint row.
        retokenize: treatment !== "system",
      })
    }
  }
  for (const part of Array.isArray(event?.system) ? event.system : []) {
    addText(part, "system")
  }
  for (const message of Array.isArray(event?.messages) ? event.messages : []) {
    const systemRole = String(message?.role ?? "").toLowerCase() === "system"
    const textTreatment = systemRole ? "system" : "analyzer"
    const content = Array.isArray(message?.content) ? message.content : []
    for (const part of content) {
      if (!part || typeof part !== "object") continue
      if (part.type === "text" || part.type === "reasoning") {
        addText(part, textTreatment)
      } else if (part.type === "compaction") {
        addText(part, textTreatment)
      } else if (part.type === "tool-call") {
        // Tool arguments are model-authored and may contain paths/commands;
        // use the pattern engine only (no NER) to avoid mangling identifiers.
        if (!addDirectUnit(part, "input", false, units)) {
          collectStringUnits(part.input, false, units)
        }
      } else if (part.type === "tool-result") {
        // Fetched URL/tool content is redacted here, in the request copy only.
        if (!addDirectUnit(part.result, "value", true, units)) {
          collectStringUnits(part.result?.value, true, units)
        }
      }
    }
  }
  return units
}

export async function computePrimaryResult(text, unit, runtime) {
  const { config, engine, tokenService } = runtime
  const useAnalyzer =
    unit.useAnalyzer !== false && text.length > 0 && text.length <= config.analyzeMaxChars
  let sidecarHits = null
  let degraded = false
  if (useAnalyzer) {
    try {
      const analyzer = runtime.analyzeFn ?? analyze
      // The fallback telemetry logs once per plugin instance, counts only.
      const onFirstFallback =
        config.multilangLanguage && !runtime.fallbackLogged
          ? (extra) => {
              runtime.fallbackLogged = true
              log(`multilingual fallback pass ran sidecar language ${config.multilangLanguage}; merged ${extra} span(s)`)
            }
          : undefined
      sidecarHits = await analyzer(text, {
        url: config.analyzerUrl,
        timeoutMs: config.timeoutMs,
        entities: config.entities,
        adHocRecognizers: runtime.adHoc,
        fallbackLanguage: config.multilangLanguage,
        onFallback: onFirstFallback,
      })
    } catch (error) {
      if (config.mode === "enforce" && !config.degradeSecondChance) {
        const failure = new Error(`sidecar unavailable: ${safeError(error)}`)
        failure.code = error?.code ?? "ESIDECAR"
        throw failure
      }
      degraded = true
      if (!runtime.degradedLogged) {
        runtime.degradedLogged = true
        log(`sidecar unavailable; continuing with pattern-only redaction (${safeError(error)})`)
      }
    }
  }
  const result = redactText(text, {
    engine,
    tokenService,
    sidecarHits,
    includePatterns: true,
    ipAllowlist: config.ipAllowlist,
  })
  return { text: result.text, decisions: result.decisions, degraded }
}

export function recordPrimaryDecision(decision, runtime, sessionId, degraded) {
  const { config, vault, audit } = runtime
  if (config.mode === "enforce") {
    let keyId = vault.keyId
    if (decision.decision === "tokenize" && decision.token) {
      // Vault-before-audit: the mapping must be durable before the audit line.
      keyId = vault.append(decision.token, decision.raw).key_id
    }
    audit.record(decision, {
      sessionId,
      seam: "context",
      rule: "primary",
      keyId,
      degraded,
    })
    return
  }
  audit.record(decision, {
    sessionId,
    seam: "context",
    rule: "primary",
    keyId: vault.keyId,
    decisionOverride: `shadow_${decision.decision}`,
    degraded,
  })
}

export async function runPrimarySeam(event, runtime) {
  const { config, cache, skip } = runtime
  const units = collectPrimaryUnits(event)
  if (units.length === 0) return
  const sessionId = String(event?.sessionID ?? "")
  const results = []
  for (const unit of units) {
    const rawText = unit.get()
    if (typeof rawText !== "string" || rawText === "") continue
    // Tool-call inputs are redacted with the pattern engine only (no NER).
    // Values restored into the transcript by the output seams must therefore
    // be put back to their exact tokens first, or a restored PERSON/ORG name
    // would reach the provider raw. Text units keep using the analyzer, which
    // is context-aware; the exact index is deliberately not applied there.
    // System units skip both: no NER (their vocabulary is not personal data),
    // no reverse index (harness text is not restored transcript content).
    const text =
      unit.useAnalyzer === false &&
      unit.retokenize !== false &&
      typeof runtime.retokenize === "function"
        ? runtime.retokenize(rawText)
        : rawText
    const evaluated = unit.useAnalyzer === false && unit.retokenize === false ? `system\u0000${text}` : text
    const partHash = hashText(evaluated)
    const key = cacheKey(evaluated, config.policyVersion)
    const alreadySeen = skip.has(sessionId, partHash)
    let result = alreadySeen ? cache.get(key) : undefined
    const fromCache = result !== undefined
    if (!result) {
      // computePrimaryResult throws in enforce mode when the sidecar is down and
      // degradation is disabled; no request copy has been mutated yet.
      result = await computePrimaryResult(text, unit, runtime)
    }
    results.push({ unit, result })
    if (!fromCache) {
      // Record immediately: if a later unit fails, these mappings are already
      // durable and audited instead of being cache-served invisibly on retry.
      for (const decision of result.decisions) {
        recordPrimaryDecision(decision, runtime, sessionId, result.degraded)
      }
      // Cache only after every decision recorded. If vault.append/audit.record
      // throws mid-recording, no cache entry exists to be served on retry.
      // Do not cache a degraded (sidecar-down) result either: retry NER on the
      // next step instead of making the degradation sticky for that text.
      if (!result.degraded) cache.set(key, result)
    }
    // Mark seen only after every decision for this unit recorded successfully.
    // If vault/audit throws, the part is not skipped on the retry.
    skip.add(sessionId, partHash)
  }
  // Apply only after every part analysed and recorded successfully, so a
  // failure cannot leave a half-redacted request copy.
  if (config.mode === "enforce") {
    for (const { unit, result } of results) unit.set(result.text)
  }
}

export async function runSecondChance(event, runtime) {
  try {
    const request = event?.request
    if (!request || typeof request !== "object") return
    const method = String(request.method || "GET").toUpperCase()
    if (method === "GET" || method === "HEAD" || method === "OPTIONS") return
    const headers = request.headers
    const getHeader = (name) =>
      headers && typeof headers.get === "function" ? headers.get(name) || "" : ""
    if (getHeader("content-encoding") !== "") return
    const contentType = getHeader("content-type")
    if (contentType && !/json|text|graphql|x-www-form-urlencoded/i.test(contentType)) return
    const raw = await request.clone().text()
    if (raw === "") return
    const result = rewriteBody(raw, {
      engine: runtime.engine,
      tokenService: runtime.tokenService,
      ipAllowlist: runtime.config.ipAllowlist,
      retokenize: runtime.retokenize,
    })
    const hasReplacement = result.decisions.some(
      (decision) => decision.decision === "tokenize",
    )
    // Do not replace a body for a JSON whitespace-only re-serialisation or an
    // allowlisted-IP "keep": provider prompt caches key on the exact bytes. A
    // retokenised restored value must be sent even though it mints no new
    // decision (the mapping already exists).
    const changed = (hasReplacement || result.retokenized) && result.body !== raw
    if (runtime.config.mode === "enforce" && changed) {
      const nextHeaders = new Headers(headers || undefined)
      nextHeaders.delete("content-length")
      const init = {
        method: request.method,
        headers: nextHeaders,
        body: result.body,
      }
      if (request.signal) init.signal = request.signal
      if (request.redirect) init.redirect = request.redirect
      event.request = new Request(request.url, init)
    }
    for (const decision of result.decisions) {
      recordSecondChanceDecision(decision, runtime, event)
    }
  } catch (error) {
    // Second chance must never block the workflow.
    log(`second-chance rewrite skipped (${safeError(error)})`)
  }
}

export function recordSecondChanceDecision(decision, runtime, event) {
  try {
    const { config, vault, audit } = runtime
    let keyId = vault.keyId
    if (config.mode === "enforce" && decision.decision === "tokenize" && decision.token) {
      keyId = vault.append(decision.token, decision.raw).key_id
    }
    audit.record(decision, {
      sessionId: event?.sessionID === undefined ? undefined : String(event.sessionID),
      seam: "http.request",
      rule: "second_chance",
      keyId,
      decisionOverride:
        config.mode === "shadow" ? `shadow_${decision.decision}` : undefined,
    })
  } catch (error) {
    // A broken vault/audit must not abort the provider call at this seam.
    log(`second-chance audit/vault skipped (${safeError(error)})`)
  }
}
