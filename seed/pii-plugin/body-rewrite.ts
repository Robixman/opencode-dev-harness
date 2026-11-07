/**
 * Second-chance body rewrite for the session.http.request hook.
 *
 * JSON bodies: parse, walk every string value, tokenize/block via the shared
 * in-plugin engine, re-serialize (object key insertion order is preserved).
 * Unparsable bodies: direct string-level replacement.
 *
 * This module NEVER throws to the caller: on any unexpected failure the
 * original body is returned unchanged so the model call still proceeds.
 */

import { redactText } from "./redact.ts"

function setOwn(container, key, next) {
  // defineProperty avoids invoking a parsed "__proto__" setter.
  Object.defineProperty(container, key, {
    value: next,
    writable: true,
    enumerable: true,
    configurable: true,
  })
}

function walkStringValues(value, visit, depth = 0) {
  if (depth > 64) return value
  if (typeof value === "string") return visit(value)
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) {
      setOwn(value, index, walkStringValues(value[index], visit, depth + 1))
    }
    return value
  }
  if (value !== null && typeof value === "object") {
    for (const key of Object.keys(value)) {
      setOwn(value, key, walkStringValues(value[key], visit, depth + 1))
    }
    return value
  }
  return value
}

/**
 * @param {string} body raw serialized request body
 * @param {object} options
 * @param {object} options.engine compiled pattern engine
 * @param {object} options.tokenService result of createTokenService()
 * @returns {{body: string, decisions: Array, parsed: boolean}}
 */
export function rewriteBody(body, options = {}) {
  if (typeof body !== "string" || body.length === 0) {
    return { body: typeof body === "string" ? body : "", decisions: [], parsed: false, retokenized: false }
  }
  let retokenized = false
  const prepare = (text) => {
    if (typeof options.retokenize !== "function") return text
    const next = options.retokenize(text)
    if (next !== text) retokenized = true
    return next
  }
  try {
    let parsed = true
    let value
    try {
      value = JSON.parse(body)
    } catch {
      parsed = false
    }
    if (parsed) {
      const decisions = []
      const walked = walkStringValues(value, (text) => {
        const result = redactText(prepare(text), {
          engine: options.engine,
          tokenService: options.tokenService,
          includePatterns: true,
          ipAllowlist: options.ipAllowlist,
        })
        for (const decision of result.decisions) {
          decisions.push({ ...decision, rule: "second_chance", recognizer: decision.rule })
        }
        return result.text
      })
      const hasReplacement = decisions.some(
        (decision) => decision.decision === "tokenize" || decision.decision === "block",
      )
      return {
        body: hasReplacement || retokenized ? JSON.stringify(walked) : body,
        decisions,
        parsed: true,
        retokenized,
      }
    }
    const result = redactText(prepare(body), {
      engine: options.engine,
      tokenService: options.tokenService,
      includePatterns: true,
      ipAllowlist: options.ipAllowlist,
    })
    return {
      body: result.text,
      decisions: result.decisions.map((decision) => ({
        ...decision,
        rule: "second_chance",
        recognizer: decision.rule,
      })),
      parsed: false,
      retokenized,
    }
  } catch {
    return { body, decisions: [], parsed: false, retokenized: false }
  }
}

export const bodyRewriteInternals = Object.freeze({ walkStringValues })
