/**
 * Streaming restore at the session.http.response seam.
 *
 * The host hands this hook the provider response *before* the protocol parser
 * consumes it (see packages/core/src/session/model-request.ts in OpenCode
 * v2.2.5: the body is a lazy ReadableStream and the replacement is wrapped with
 * HttpClientResponse.fromWeb). We therefore never buffer the whole response:
 * each SSE event is transformed as it arrives, and only events that actually
 * carry a token are re-serialised.
 *
 * Why the output side needs restore at all: redaction tokenises only the
 * provider-bound copy. A model that copies a token into its answer or a tool
 * argument would persist that token in the transcript (and execute tools with
 * it). Restoring at this seam keeps the raw UI contract and lets subagents,
 * edits, shell commands and code-mode calls run on the real values.
 *
 * Failure policy: one bad event must not fail the provider call. Every event is
 * transformed in its own try/catch; on error the original bytes are forwarded
 * and a code-only line is logged (never a raw value or token).
 */

import { recordRestore } from "./audit.ts"
import { log } from "./log.ts"
import {
  STREAMED_FIELDS,
  StreamingRestorer,
  isToolArgumentPath,
  restoreTokens,
} from "./restore-text.ts"

const encoder = new TextEncoder()

/**
 * Bookkeeping for one restore batch: remember raw -> token for the next
 * provider-bound copy and audit each restored token as a `direction: restore`
 * row. Audit failures never fail the response.
 */
function afterRestore(items, runtime) {
  for (const item of items) {
    runtime.retokenizeIndex?.remember(item.token, item.raw)
    try {
      recordRestore(runtime.audit, runtime.tokenService, item, {
        sessionId: runtime.sessionId,
        seam: "http.response",
        rule: "restore",
        keyId: runtime.vault?.keyId,
      })
    } catch {
      log("http.response restore audit skipped")
    }
  }
}

function deepClone(value) {
  try {
    return structuredClone(value)
  } catch {
    return JSON.parse(JSON.stringify(value))
  }
}

function setAtPath(target, path, value) {
  let cursor = target
  for (let index = 0; index < path.length - 1; index += 1) {
    cursor = cursor[path[index]]
    if (cursor === null || typeof cursor !== "object") return target
  }
  cursor[path[path.length - 1]] = value
  return target
}

function formatEvent(eventName, parsed) {
  const prefix = eventName ? `event: ${eventName}\n` : ""
  return `${prefix}data: ${JSON.stringify(parsed)}\n\n`
}

/** Terminal provider events: flush held tails before they are forwarded. */
function isTerminalEvent(parsed) {
  if (!parsed || typeof parsed !== "object") return false
  const type = typeof parsed.type === "string" ? parsed.type : ""
  if (
    type === "message_stop" ||
    type === "message_delta" ||
    type === "response.completed" ||
    type === "response.incomplete" ||
    type === "response.failed"
  ) {
    return true
  }
  if (Array.isArray(parsed.choices)) {
    for (const choice of parsed.choices) {
      if (choice && choice.finish_reason !== null && choice.finish_reason !== undefined) return true
    }
  }
  // Gemini uses camelCase and may carry the reason at the top level.
  if (parsed.finishReason !== undefined && parsed.finishReason !== null) return true
  if (Array.isArray(parsed.candidates)) {
    for (const candidate of parsed.candidates) {
      if (candidate && candidate.finishReason !== undefined && candidate.finishReason !== null) {
        return true
      }
    }
  }
  return parsed.done === true
}

function identityFor(parsed) {
  return (
    parsed?.index ??
    parsed?.item_id ??
    parsed?.item?.id ??
    (parsed?.output_index !== undefined
      ? `${parsed.output_index}:${parsed?.content_index ?? 0}`
      : undefined)
  )
}

/**
 * Events that end a block/item lifecycle. A held tail must be emitted *before*
 * one of these is forwarded: Anthropic rejects a content delta after
 * content_block_stop, and Responses removes the tool at output_item.done, so a
 * late flush would be dropped (text) or fail the stream (tool args).
 */
function closesLifecycle(parsed, eventName) {
  if (isTerminalEvent(parsed)) return true
  const type = String(parsed?.type ?? "")
  if (type === "content_block_stop" || type === "response.output_item.done") return true
  if (/\.done$/.test(type) || /\.done$/.test(String(eventName ?? ""))) return true
  return false
}

/**
 * `.done` events carry the authoritative full value for tool calls and replace
 * earlier deltas. (OpenAI Responses' `output_text.done` text is ignored by the
 * parser when deltas streamed, but persistence heals from output_item.done,
 * whose content parts are restored whole.)
 */
function isAuthoritativeClose(parsed, eventName) {
  const type = String(parsed?.type ?? "")
  // `output_text.done` text is ignored by the Responses parser when deltas
  // streamed; treat it as a delta-style close so the held tail is flushed
  // first and the live delta view stays complete.
  if (type === "response.output_text.done") return false
  return (
    type === "response.output_item.done" ||
    /\.done$/.test(type) ||
    /\.done$/.test(String(eventName ?? ""))
  )
}

function samePath(left, right) {
  if (!Array.isArray(left) || !Array.isArray(right) || left.length !== right.length) return false
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) return false
  }
  return true
}

/**
 * A flush event must carry only the held tail. Templates are cloned from the
 * original event, so other content fields in that event are still full deltas
 * and would be duplicated if forwarded.
 */
function clearStreamedFields(value, keepPath, path = []) {
  if (typeof value === "string") return value
  if (path.length > 32 || value === null || typeof value !== "object") return value
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) {
      clearStreamedFields(value[index], keepPath, [...path, index])
    }
    return value
  }
  for (const key of Object.keys(value)) {
    const childPath = [...path, key]
    const child = value[key]
    if (typeof child === "string") {
      if (STREAMED_FIELDS.has(key) && !samePath(childPath, keepPath)) value[key] = ""
      continue
    }
    clearStreamedFields(child, keepPath, childPath)
  }
  return value
}

function flushHeld(state, runtime) {
  // Releases every held tail. Called before a closing event: open blocks/items
  // are still open at that point, and any item that keeps streaming re-holds on
  // its next delta. `take`/`dropIdentity` remove the entries a closing event
  // itself completed.
  let output = ""
  for (const [, field] of state.streams.entries()) {
    const pending = field.text
    if (!pending) continue
    if (!field.template) continue
    let parsed
    try {
      parsed = deepClone(field.template.parsed)
    } catch {
      continue
    }
    clearStreamedFields(parsed, field.template.path)
    const result = restoreTokens(pending, runtime.vault, { jsonEscape: field.template.escape })
    state.restored += result.restored.length
    afterRestore(result.restored, runtime)
    setAtPath(parsed, field.template.path, result.text)
    output += formatEvent(field.template.eventName, parsed)
  }
  state.streams.clear()
  return output
}

/**
 * Walk every string leaf of a parsed event. Content fields with provider deltas
 * are held at their tail; all other strings are restored whole.
 */
function transformEvent(parsed, state, runtime, eventName, original, complete, authoritative) {
  let changed = false
  const visit = (value, path, key) => {
    if (typeof value === "string") {
      const toolArgument =
        isToolArgumentPath(path) ||
        (typeof eventName === "string" && eventName.includes("function_call_arguments")) ||
        String(parsed?.type ?? "").includes("function_call_arguments") ||
        (key === "input" && String(parsed?.type ?? "") === "tool-call")
      if (typeof key === "string" && STREAMED_FIELDS.has(key)) {
        const identity = identityFor(parsed)
        const pathKey = `${eventName || ""}\u0000${identity ?? 0}\u0000${JSON.stringify(path)}`
        if (complete) {
          // A closing event cannot be followed by another delta for this
          // field. Complete the token now: authoritative `.done` values replace
          // earlier deltas, so their pending prefix is dropped; delta-style
          // closings concatenate the pending tail.
          let pending
          try {
            pending = state.streams.take(pathKey)
          } catch {
            pending = undefined
          }
          const combined = authoritative ? value : (pending ? pending.text : "") + value
          const result = restoreTokens(combined, runtime.vault, { jsonEscape: toolArgument })
          state.restored += result.restored.length
          afterRestore(result.restored, runtime)
          if (result.text !== value) changed = true
          return result.text
        }
        const ready = state.streams.push(pathKey, value, () => ({
          eventName,
          parsed: original,
          path: [...path],
          escape: toolArgument,
        }), identity)
        const result = restoreTokens(ready, runtime.vault, { jsonEscape: toolArgument })
        state.restored += result.restored.length
        afterRestore(result.restored, runtime)
        if (result.text !== value) changed = true
        return result.text
      }
      const result = restoreTokens(value, runtime.vault, { jsonEscape: toolArgument })
      state.restored += result.restored.length
      afterRestore(result.restored, runtime)
      if (result.text !== value) changed = true
      return result.text
    }
    if (path.length > 32 || value === null || typeof value !== "object") return value
    let mutated = false
    if (Array.isArray(value)) {
      for (let index = 0; index < value.length; index += 1) {
        const next = visit(value[index], [...path, index], String(index))
        if (next !== value[index]) {
          value[index] = next
          mutated = true
        }
      }
      if (mutated) changed = true
      return value
    }
    for (const childKey of Object.keys(value)) {
      const next = visit(value[childKey], [...path, childKey], childKey)
      if (next !== value[childKey]) {
        value[childKey] = next
        mutated = true
      }
    }
    if (mutated) changed = true
    return value
  }
  visit(parsed, [], "")
  return changed
}

function splitLines(block) {
  return block.split(/\r?\n/)
}

/** Rebuild one SSE block with its data payload re-serialised. */
function rebuildBlock(block, parsed) {
  const lines = splitLines(block)
  const out = []
  let inserted = false
  for (const line of lines) {
    if (line === "") continue
    if (line.startsWith("data:")) {
      if (!inserted) {
        out.push(`data: ${JSON.stringify(parsed)}`)
        inserted = true
      }
      continue
    }
    out.push(line)
  }
  return `${out.join("\n")}\n\n`
}

function processBlock(block, state, runtime) {
  const lines = splitLines(block)
  const dataLines = []
  let eventName = ""
  for (const line of lines) {
    if (line.startsWith("data:")) {
      dataLines.push(line.slice(5).replace(/^ /, ""))
      continue
    }
    if (line.startsWith("event:")) eventName = line.slice(6).trim()
  }
  if (dataLines.length === 0) return block
  const payload = dataLines.join("\n")
  if (payload.trim() === "[DONE]") return `${flushHeld(state, runtime)}${block}`

  let parsed
  try {
    parsed = JSON.parse(payload)
  } catch {
    return block
  }

  const closing = closesLifecycle(parsed, eventName)
  const authoritative = isAuthoritativeClose(parsed, eventName)
  if (authoritative) state.streams.dropIdentity(identityFor(parsed))
  let changed = false
  try {
    const original = deepClone(parsed)
    changed = transformEvent(parsed, state, runtime, eventName, original, closing, authoritative)
  } catch (error) {
    // A malformed event must pass through untouched; held text is flushed as-is
    // by the next closing event or at stream close.
    return block
  }
  // Flush before the closing event is forwarded, while the block/item it
  // belongs to is still open (see closesLifecycle).
  const prefix = closing ? flushHeld(state, runtime) : ""
  return changed ? `${prefix}${rebuildBlock(block, parsed)}` : `${prefix}${block}`
}

function tokenLabels(runtime) {
  try {
    const tokens = runtime?.vault?.tokens?.()
    if (!Array.isArray(tokens)) return new Set()
    const labels = new Set()
    for (const token of tokens) {
      const separator = token.indexOf("_")
      if (separator > 0) labels.add(token.slice(0, separator))
    }
    return labels
  } catch {
    return new Set()
  }
}

function createSSETransform(response, runtime) {
  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  const state = { streams: new StreamingRestorer(tokenLabels(runtime)), restored: 0 }
  let buffer = ""
  let finished = false

  const boundary = () => {
    const lf = buffer.indexOf("\n\n")
    const crlf = buffer.indexOf("\r\n\r\n")
    if (lf === -1 && crlf === -1) return -1
    if (lf === -1) return crlf + 4
    if (crlf === -1) return lf + 2
    return Math.min(lf + 2, crlf + 4)
  }

  const consume = () => {
    let output = ""
    let end = boundary()
    while (end !== -1) {
      const block = buffer.slice(0, end)
      buffer = buffer.slice(end)
      try {
        output += processBlock(block, state, runtime)
      } catch (error) {
        output += block
      }
      end = boundary()
    }
    return output
  }

  return new ReadableStream({
    async pull(controller) {
      while (!finished) {
        let chunk
        try {
          chunk = await reader.read()
        } catch (error) {
          controller.error(error)
          return
        }
        if (chunk.done) {
          buffer += decoder.decode()
          finished = true
          let output = consume()
          if (buffer !== "") {
            try {
              output += processBlock(buffer, state, runtime)
            } catch {
              output += buffer
            }
            buffer = ""
          }
          try {
            output += flushHeld(state, runtime)
          } catch {
            // The held tail is best-effort at close; earlier events already went out.
          }
          if (state.restored > 0) log(`http.response restored ${state.restored} token(s)`)
          if (output !== "") controller.enqueue(encoder.encode(output))
          controller.close()
          return
        }
        buffer += decoder.decode(chunk.value, { stream: true })
        const output = consume()
        if (output !== "") {
          controller.enqueue(encoder.encode(output))
          return
        }
      }
    },
    cancel(reason) {
      return reader.cancel(reason)
    },
  })
}

function createJSONTransform(response, runtime) {
  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  const state = { restored: 0 }
  return new ReadableStream({
    async pull(controller) {
      let text = ""
      try {
        for (;;) {
          const chunk = await reader.read()
          if (chunk.done) break
          text += decoder.decode(chunk.value, { stream: true })
        }
        text += decoder.decode()
      } catch (error) {
        controller.error(error)
        return
      }
      let output = text
      try {
        const parsed = JSON.parse(text)
        let changed = false
        const visit = (value, path, key, parent, depth = 0) => {
          if (typeof value === "string") {
            const toolArgument =
              isToolArgumentPath(path) || (key === "input" && parent?.type === "tool-call")
            const result = restoreTokens(value, runtime.vault, { jsonEscape: toolArgument })
            state.restored += result.restored.length
            afterRestore(result.restored, runtime)
            if (result.text !== value) changed = true
            return result.text
          }
          if (depth > 32 || value === null || typeof value !== "object") return value
          if (Array.isArray(value)) {
            for (let index = 0; index < value.length; index += 1) {
              const next = visit(value[index], [...path, index], String(index), value, depth + 1)
              if (next !== value[index]) {
                value[index] = next
                changed = true
              }
            }
            return value
          }
          for (const childKey of Object.keys(value)) {
            const next = visit(value[childKey], [...path, childKey], childKey, value, depth + 1)
            if (next !== value[childKey]) {
              value[childKey] = next
              changed = true
            }
          }
          return value
        }
        visit(parsed, [], "", undefined)
        if (changed) output = JSON.stringify(parsed)
      } catch {
        output = text
      }
      if (state.restored > 0) log(`http.response restored ${state.restored} token(s)`)
      controller.enqueue(encoder.encode(output))
      controller.close()
    },
    cancel(reason) {
      return reader.cancel(reason)
    },
  })
}

function replaceBody(response, body) {
  const headers = new Headers(response.headers)
  // The replacement body has different framing/bytes; stale transport headers
  // would truncate or double-decode it.
  headers.delete("content-length")
  headers.delete("content-encoding")
  headers.delete("transfer-encoding")
  return new Response(body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  })
}

/**
 * Mutate event.response in place when the payload may carry tokens.
 *
 * Synchronous by design: the hook must return immediately so the host can keep
 * consuming the (still lazy) stream.
 */
export function restoreHttpResponse(event, runtime) {
  try {
    const response = event && event.response
    if (!response || !response.body) return
    if (typeof response.status === "number" && (response.status < 200 || response.status >= 300)) return
    const encoding = String(response.headers?.get?.("content-encoding") || "").toLowerCase()
    if (encoding && encoding !== "identity") {
      // The host's stream is expected to be decoded already; if it is not, a
      // text transform would corrupt compressed bytes. Leave the response as is.
      log("http.response restore skipped (encoded body)")
      return
    }
    const contentType = String(response.headers?.get?.("content-type") || "").toLowerCase()
    // Restore events carry the session that produced the response. The stream
    // transform runs after this function returns, so bind the id now instead of
    // reading a shared runtime later (concurrent sessions).
    const scoped =
      event && event.sessionID !== undefined
        ? { ...runtime, sessionId: String(event.sessionID) }
        : runtime
    if (contentType.includes("text/event-stream")) {
      event.response = replaceBody(response, createSSETransform(response, scoped))
      return
    }
    if (contentType.includes("json")) {
      event.response = replaceBody(response, createJSONTransform(response, scoped))
    }
  } catch (error) {
    log("http.response restore skipped; forwarding the original response")
  }
}

export const httpRestoreInternals = Object.freeze({ processBlock, transformEvent, isTerminalEvent })
