/**
 * Append-only audit journal.
 *
 * One JSON object per line, mode 0600. Raw values never appear here: only a
 * keyed value_hmac (derived from the harness token key), the entity type, the
 * token, the decision and the policy version. `policy_version` includes the
 * active mode, so enforce/shadow/off runs can never be confused.
 *
 * Ordering contract: the vault record must be appended before the matching
 * audit entry is written. Callers enforce this; audit.ts never vaults.
 */

import { dirname, join } from "node:path"
import { appendLineSync, ensureDir } from "./config.ts"
import { entityTypeForToken } from "./tokenize.ts"

export class AuditLog {
  constructor(path, options = {}) {
    this.path = path || join(options.stateDir || ".", "audit.jsonl")
    this.mode = options.mode || "enforce"
    this.policyVersion = options.policyVersion || "pii-v1:enforce"
    this.tokenService = options.tokenService
    ensureDir(dirname(this.path))
  }

  /**
   * @param {object} decision from redaction pipeline ({entity_type,token,decision,rule,score,raw})
   * @param {object} context
   * @param {string} [context.sessionId]
   * @param {string} context.seam "context" | "http.request"
   * @param {string} context.rule "primary" | "second_chance"
   * @param {string} context.keyId vault data-key id
   * @param {string} [context.decisionOverride]
   * @param {boolean} [context.degraded]
   * @param {"mint"|"restore"} [context.direction] defaults to "mint"
   */
  record(decision, context = {}) {
    const entityType = decision?.entity_type ?? decision?.type ?? "PII"
    const valueHmac =
      decision?.value_hmac ??
      (this.tokenService ? this.tokenService.valueHmac(entityType, decision?.raw ?? "") : "")
    const entry = {
      v: 1,
      ts: Date.now(),
      mode: this.mode,
      policy_version: this.policyVersion,
      key_id: context.keyId ?? null,
      session_id: context.sessionId ?? null,
      seam: context.seam ?? null,
      direction: context.direction === "restore" ? "restore" : "mint",
      rule: context.rule ?? "primary",
      decision: context.decisionOverride ?? decision?.decision ?? "unknown",
      entity_type: entityType,
      token: decision?.token ?? null,
      value_hmac: valueHmac,
      recognizer: decision?.recognizer ?? decision?.rule ?? null,
      score: Number.isFinite(Number(decision?.score)) ? Number(decision.score) : null,
      degraded: context.degraded === true ? true : undefined,
    }
    appendLineSync(this.path, JSON.stringify(entry))
    return entry
  }

  recordAll(decisions, context = {}) {
    const written = []
    for (const decision of decisions ?? []) {
      written.push(this.record(decision, context))
    }
    return written
  }
}

/**
 * Write a restore event for one token that was turned back into its raw value.
 *
 * The row keeps the mint row's decision (`tokenize`) and recomputes value_hmac
 * with the same keyed function the tokenizer used, so mint and restore rows for
 * one value correlate. Only token/value_hmac are persisted; `raw` is never
 * serialised by AuditLog.
 *
 * @param {AuditLog|undefined} audit
 * @param {{valueHmac?: (type: string, raw: string) => string}|undefined} tokenService
 * @param {{token: string, raw: string, entityType?: string}} item
 * @param {object} [context] seam/sessionId/rule/keyId
 */
export function recordRestore(audit, tokenService, item, context = {}) {
  if (!audit || typeof audit.record !== "function") return undefined
  const token = typeof item?.token === "string" ? item.token : null
  const raw = typeof item?.raw === "string" ? item.raw : ""
  const entityType = item?.entityType ?? entityTypeForToken(token)
  const valueHmac =
    tokenService && typeof tokenService.valueHmac === "function"
      ? tokenService.valueHmac(entityType, raw)
      : undefined
  return audit.record(
    {
      entity_type: entityType,
      token,
      raw,
      decision: "tokenize",
      value_hmac: valueHmac,
    },
    { ...context, direction: "restore" },
  )
}
