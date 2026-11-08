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
import { appendLineSync, appendLinesSync, ensureDir } from "./config.ts"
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
   * Serialise one decision into the fixed audit row shape. Raw values never
   * leave this function: only value_hmac (and the token) is persisted.
   */
  buildEntry(decision, context = {}) {
    const entityType = decision?.entity_type ?? decision?.type ?? "PII"
    const valueHmac =
      decision?.value_hmac ??
      (this.tokenService ? this.tokenService.valueHmac(entityType, decision?.raw ?? "") : "")
    return {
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
    const entry = this.buildEntry(decision, context)
    appendLineSync(this.path, JSON.stringify(entry))
    return entry
  }

  /**
   * Append several rows with one open/write/fsync/close. Rows use the same
   * builder as record(), so the fixed key set and value_hmac semantics are
   * identical to a per-row write; only the number of file opens changes.
   */
  recordBatch(decisions, context = {}) {
    const entries = []
    for (const decision of decisions ?? []) {
      entries.push(this.buildEntry(decision, context))
    }
    if (entries.length > 0) {
      appendLinesSync(this.path, entries.map((entry) => JSON.stringify(entry)))
    }
    return entries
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
  return audit.record(restoreDecision(tokenService, item), { ...context, direction: "restore" })
}

/**
 * Write restore events for many tokens with a single journal append.
 *
 * Semantically identical to calling recordRestore once per item — same decision
 * (`tokenize`), same per-token value_hmac correlation with the mint row, same
 * direction/seam/mode — but AuditLog.recordBatch performs one file open, write,
 * fsync and close for the whole batch. Restore servers handling a request with
 * many tokens therefore pay one journal sync instead of one per token.
 */
export function recordRestoreBatch(audit, tokenService, items, context = {}) {
  if (!audit) return []
  const decisions = []
  for (const item of items ?? []) {
    decisions.push(restoreDecision(tokenService, item))
  }
  if (decisions.length === 0) return []
  const restoreContext = { ...context, direction: "restore" }
  if (typeof audit.recordBatch === "function") {
    return audit.recordBatch(decisions, restoreContext)
  }
  // Older/mock audit objects: preserve the previous per-row behavior.
  if (typeof audit.record !== "function") return []
  const written = []
  for (const decision of decisions) {
    written.push(audit.record(decision, restoreContext))
  }
  return written
}

function restoreDecision(tokenService, item) {
  const token = typeof item?.token === "string" ? item.token : null
  const raw = typeof item?.raw === "string" ? item.raw : ""
  const entityType = item?.entityType ?? entityTypeForToken(token)
  const valueHmac =
    tokenService && typeof tokenService.valueHmac === "function"
      ? tokenService.valueHmac(entityType, raw)
      : undefined
  return {
    entity_type: entityType,
    token,
    raw,
    decision: "tokenize",
    value_hmac: valueHmac,
  }
}
