// Harness PII minimisation plugin (OpenCode Promise plugin API).
//
// Contract with the sibling modules (owned by the detector/vault lane):
//   detect.js  analyze(text, opts) -> Promise<Array<{ start, end, type, ruleId }>>
//   vault.js   mint(value, options) -> Promise<string>
//              resolve(token, options) -> Promise<string|undefined>
//              optional listValues(options) -> Promise<string[]>
//              optionally createVault(options) -> { mint, resolve, listValues? }
//   restore.js resolve-with-holdback for placeholders split across frames:
//              createRestorer({ resolve }) -> { push(chunk), flush() } OR
//              resolveWithHoldback(text, resolve) -> string
// The exact shape is feature-checked below. A missing/incompatible detector or
// vault is fatal: every provider-facing hook then throws, which aborts the
// call (session hooks have no typed failure channel; a throw is the only way
// to deny without dispatching). Restore failures are cosmetic and never throw
// away the response: placeholders stay in place, raw values are never emitted.
//
// Deliberate non-hook:
//   session.prompt is NOT redacted. Redaction happens on the assembled model
//   request and is restored on the provider response, so the session DB stays
//   natural in this restore mode. Editing the canonical prompt would persist
//   tokens and break restore for every later turn.
//
// Not applicable (verified in this OpenCode version):
//   session sharing was removed (the share endpoint reports discontinued and
//   only the legacy share_url column remains), and console-access.ts only
//   handles URL/headers. No share_url or console-access handling is needed.
//
// Residual risk (documented in the lane report, not fixable in a plugin):
//   bash strings can be obfuscated (base64, variable stitching, indirect
//   scripts) so a raw-value scan is a heuristic. Network-capable tool calls
//   are therefore default-deny on any detector/vault hit, and bash additionally
//   denies placeholders; non-obvious obfuscation remains a documented residual.

import { createHash } from "node:crypto"
import { readFileSync, mkdirSync, renameSync, statSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join } from "node:path"
import { brotliDecompressSync, gunzipSync, inflateSync } from "node:zlib"

const DEFAULT_MAX_REQUEST_BYTES = 8 * 1024 * 1024
const DEFAULT_MAX_TOOL_BYTES = 1 * 1024 * 1024
const DEFAULT_HEARTBEAT_MS = 5_000
const CACHE_LIMIT = 5_000
const KNOWN_RAW_LIMIT = 10_000

// Placeholder shape from the policy table (EMP_001, EMAIL_001, ...). The
// detector must not treat these as raw hits when scanning outbound text.
const PLACEHOLDER_RE = /^(?:\{\{[^{}]+\}\}|[A-Z][A-Z0-9]{0,15}_[0-9]{2,})$/
const PLACEHOLDER_SEARCH_RE = /\b[A-Z][A-Z0-9]{0,15}_[0-9]{2,}\b|\{\{[^{}]+\}\}/
const PARTIAL_PLACEHOLDER_RE = /[A-Z][A-Z0-9]{0,15}_[0-9]{0,8}$/

const NETWORK_TOOL_RE =
  /(^|[._:-])(web[-_]?search|web[-_]?fetch|exa|fetch|image[-_]?generate|imagegen|bash|shell|curl|wget)([._:-]|$)/i
const MCP_TOOL_RE = /(^|[._:-])mcp([._:-]|$)|^mcp/i
const BASH_TOOL_RE = /(^|[._:-])(bash|shell)([._:-]|$)/i
// MCP tools are flattened to `<server>_<tool>` and the hook carries no
// namespace, so an unknown tool cannot be proven local. Only these built-ins
// are treated as non-network; everything else is scanned (default deny).
const LOCAL_ONLY_TOOL_RE =
  /^(read|write|edit|multi[-_]?edit|glob|grep|list|ls|patch|apply[-_]?patch|todo[-_]?(write|read)|question|skill|task|subagent|lsp)$/i

const TEXTUAL_CONTENT_TYPE_RE = /text\/|json|event-stream|ndjson|javascript|xml|x-www-form-urlencoded/i
const BINARY_CONTENT_TYPE_RE = /image\/|audio\/|video\/|application\/octet-stream|application\/pdf/i

export default {
  id: "harness.pii",
  async setup(ctx) {
    const options = ctx.options ?? {}
    const mode = options.mode === "audit" ? "audit" : "enforce"
    const failClosed = options.failClosed !== false
    const keyId = pick(options.vault?.keyId, process.env.HARNESS_PII_VAULT_KEY_ID, "local-v1")
    const vaultPath = pick(
      options.vault?.path,
      process.env.HARNESS_PII_VAULT_PATH,
      join(process.env.XDG_CONFIG_HOME || join(homedir(), ".config"), "harness", "pii-vault.json"),
    )
    // vault.js accepts enforce|observe; the harness-facing name for observe is
    // "audit" (log-only). Default remains enforce.
    const vaultOptions = {
      failClosed,
      mode: mode === "audit" ? "observe" : "enforce",
      vault: { path: vaultPath, keyId },
    }

    const maxRequestBytes = positiveInt(options.maxRequestBytes, DEFAULT_MAX_REQUEST_BYTES)
    const maxToolBytes = positiveInt(options.maxToolBytes, DEFAULT_MAX_TOOL_BYTES)

    const heartbeatPath = pick(
      options.heartbeatPath,
      process.env.HARNESS_PII_HEARTBEAT,
      join(process.env.XDG_STATE_HOME || join(homedir(), ".local", "state"), "harness", "pii-plugin.heartbeat"),
    )

    let fatal = null
    let deps = null
    try {
      deps = await loadDeps(vaultOptions)
    } catch (error) {
      fatal = error
      console.error(`[pii-plugin] disabled hook failed closed: ${safeMessage(error)}`)
    }

    const policyVersion = pick(deps?.policyVersion, options.policyVersion, "1")
    const cache = new Map()
    const knownRaw = new Set()

    const hashText = (text) => createHash("sha256").update(text).digest("hex")
    const cacheKey = (text) => `${hashText(text)}\u0000${policyVersion}\u0000${keyId}`

    const cacheGet = (text) => cache.get(cacheKey(text))
    const cacheSet = (text, redacted) => {
      if (cache.size >= CACHE_LIMIT) {
        const oldest = cache.keys().next().value
        if (oldest !== undefined) cache.delete(oldest)
      }
      cache.set(cacheKey(text), redacted)
    }

    function assertReady() {
      if (fatal) throw new Error(`pii-plugin unavailable: ${safeMessage(fatal)}`)
    }

    async function mintValue(value, type) {
      if (!value) return value
      // vault.js requires the detected type to pick the token prefix
      // (EMP_001, EMAIL_001, ...) and returns { ok, token }.
      const result = await deps.mint(value, { type })
      const token = typeof result === "string" ? result : result?.token
      if (typeof token !== "string" || token.length === 0 || result?.ok === false) {
        throw new Error("pii-plugin: vault mint returned no placeholder")
      }
      if (knownRaw.size >= KNOWN_RAW_LIMIT) knownRaw.clear()
      knownRaw.add(value)
      return token
    }

    async function redactText(text) {
      if (typeof text !== "string" || text.length === 0) return text
      if (text.length > maxRequestBytes) {
        throw new Error(`pii-plugin: text exceeds ${maxRequestBytes} bytes and cannot be scanned`)
      }
      const cached = cacheGet(text)
      if (cached !== undefined) return cached
      const spans = await deps.analyze(text, { mode, policyVersion, keyId })
      if (!Array.isArray(spans) || spans.length === 0) {
        cacheSet(text, text)
        return text
      }
      let output = ""
      let cursor = 0
      for (const span of normalizeSpans(spans, text.length)) {
        if (PLACEHOLDER_RE.test(text.slice(span.start, span.end))) continue
        const token = await mintValue(text.slice(span.start, span.end), span.type)
        output += text.slice(cursor, span.start) + token
        cursor = span.end
      }
      output += text.slice(cursor)
      cacheSet(text, output)
      return output
    }

    async function redactDeep(value, depth = 0, seen = new WeakSet()) {
      if (typeof value === "string") return redactText(value)
      if (value === null || typeof value !== "object") return value
      if (depth > 16 || seen.has(value)) return value
      seen.add(value)
      if (Array.isArray(value)) {
        const out = []
        for (const item of value) out.push(await redactDeep(item, depth + 1, seen))
        return out
      }
      const out = {}
      for (const [key, item] of Object.entries(value)) {
        out[key] = await redactDeep(item, depth + 1, seen)
      }
      return out
    }

    async function redactToolResult(result) {
      if (!result || typeof result !== "object") return redactDeep(result)
      if (typeof result.value === "string") return { ...result, value: await redactText(result.value) }
      if (Array.isArray(result.value)) {
        const value = []
        for (const item of result.value) {
          if (item && typeof item === "object" && typeof item.text === "string") {
            value.push({ ...item, text: await redactText(item.text) })
          } else {
            value.push(await redactDeep(item))
          }
        }
        return { ...result, value }
      }
      return { ...result, value: await redactDeep(result.value) }
    }

    async function redactSystem(system) {
      if (!Array.isArray(system)) return
      for (const part of system) {
        if (!part || typeof part !== "object") continue
        if (typeof part.text === "string") part.text = await redactText(part.text)
        // The Claude Agent provider replays metadata.experimental.instructions
        // raw and ignores part.text, so it must be redacted explicitly.
        const instructions = part.metadata?.experimental?.instructions
        if (Array.isArray(instructions)) {
          for (const source of instructions) {
            if (source && typeof source === "object" && typeof source.text === "string") {
              source.text = await redactText(source.text)
            }
          }
        }
      }
    }

    async function redactMessages(messages) {
      if (!Array.isArray(messages)) return
      for (const message of messages) {
        if (!message || typeof message !== "object" || !Array.isArray(message.content)) continue
        for (const part of message.content) {
          if (!part || typeof part !== "object") continue
          switch (part.type) {
            case "text":
            case "reasoning":
              if (typeof part.text === "string") part.text = await redactText(part.text)
              break
            case "tool-call":
              part.input = await redactDeep(part.input)
              break
            case "tool-result":
              part.result = await redactToolResult(part.result)
              break
            case "compaction":
              if (typeof part.text === "string") part.text = await redactText(part.text)
              break
          }
        }
      }
    }

    async function redactRequest(event) {
      assertReady()
      await redactSystem(event.system)
      await redactMessages(event.messages)
      if (typeof event.result === "string") event.result = await redactText(event.result)
      if (event.result && typeof event.result === "object" && typeof event.result.summary === "string") {
        event.result.summary = await redactText(event.result.summary)
      }
    }

    // ---- restore ---------------------------------------------------------

    async function resolveToken(token) {
      try {
        const result = await deps.resolve(token)
        if (typeof result === "string") return result
        return result?.ok === true && typeof result.value === "string" ? result.value : undefined
      } catch {
        // Never emit raw on failure: leave the placeholder in place.
        return undefined
      }
    }

    let wsRestorers = new Map()

    function makeRestorer() {
      const factory = deps.restore?.createRestorer ?? deps.restore?.create
      if (typeof factory === "function") {
        try {
          const instance = factory({ resolve: resolveToken })
          if (instance && typeof instance.push === "function") {
            return {
              push: (chunk) => instance.push(chunk),
              flush: () => (typeof instance.flush === "function" ? instance.flush() : ""),
            }
          }
        } catch {
          // fall through to the built-in holdback
        }
      }
      if (typeof deps.restore?.resolveWithHoldback === "function") {
        let buffer = ""
        return {
          push: (chunk) => deps.restore.resolveWithHoldback((buffer += chunk), resolveToken),
          flush: () => "",
        }
      }
      return makeHoldbackRestorer(resolveToken)
    }

    // Streamed restore: keep one holdback buffer per session so a placeholder
    // split across frames is reassembled before it is handed to the driver.
    function wsRestorerFor(sessionID) {
      const key = String(sessionID ?? "unknown")
      let instance = wsRestorers.get(key)
      if (!instance) {
        if (wsRestorers.size >= 64) {
          const oldest = wsRestorers.keys().next().value
          if (oldest !== undefined) wsRestorers.delete(oldest)
        }
        instance = makeRestorer()
        wsRestorers.set(key, instance)
      }
      return instance
    }

    // ---- raw-PII scanning ------------------------------------------------

    let vaultValuesCache = { at: 0, size: -1, values: [] }

    async function vaultRawValues() {
      if (deps.listValues) {
        try {
          return normalizeRawValues(await deps.listValues())
        } catch {
          return []
        }
      }
      try {
        const stat = statSync(vaultPath)
        if (vaultValuesCache.size === stat.size && Date.now() - vaultValuesCache.at < 5_000) {
          return vaultValuesCache.values
        }
        const parsed = JSON.parse(readFileSync(vaultPath, "utf8"))
        const values = extractVaultValues(parsed)
        vaultValuesCache = { at: Date.now(), size: stat.size, values }
        return values
      } catch {
        return []
      }
    }

    async function rawValues() {
      const fromVault = await vaultRawValues()
      return [...new Set([...fromVault, ...knownRaw])]
    }

    function hasRawValue(text, values) {
      for (const value of values) {
        if (value.length >= 3 && text.includes(value)) return true
      }
      return false
    }

    async function scanOutbound(text) {
      if (typeof text !== "string" || text.length === 0) return []
      const reasons = []
      const spans = await deps.analyze(text, { mode, policyVersion, keyId })
      if (
        Array.isArray(spans) &&
        spans.some((span) => {
          if (!span || typeof span.start !== "number" || typeof span.end !== "number") return false
          return !PLACEHOLDER_RE.test(text.slice(span.start, span.end))
        })
      ) {
        reasons.push("detector")
      }
      if (hasRawValue(text, await rawValues())) reasons.push("vault")
      return reasons
    }

    // ---- hooks -----------------------------------------------------------

    // Context/title/compaction/generate: redact everything the provider will
    // see, including tool-call arguments and tool-result text. The cache is
    // load-bearing: every step reloads the full history.
    await ctx.session.hook("context", redactRequest)
    await ctx.session.hook("title", redactRequest)
    await ctx.session.hook("compaction", redactRequest)
    await ctx.session.hook("generate", redactRequest)

    // model.request is the last point before dispatch. Redact again so the
    // metadata instructions cannot bypass the context hook and to cover
    // providers that build the request from this event.
    await ctx.session.hook("model.request", redactRequest)

    // Native HTTP request: byte cap, then a wire-level raw-PII scan. A hit or
    // an oversized/undecodable body aborts the call (deny-over-threshold).
    await ctx.session.hook("http.request", async (event) => {
      assertReady()
      const request = event.request
      if (!request || !request.body) return
      const declared = Number(request.headers.get("content-length"))
      if (Number.isFinite(declared) && declared > maxRequestBytes) {
        throw new Error(`pii-plugin: outbound request declares ${declared} bytes (> ${maxRequestBytes}); refusing to send unscanned`)
      }
      const buffer = await readRequestBytes(request)
      if (buffer === null) return
      if (buffer.byteLength > maxRequestBytes) {
        throw new Error(`pii-plugin: outbound request exceeds ${maxRequestBytes} bytes; refusing to send unscanned`)
      }
      const text = decodeBody(buffer, request.headers.get("content-encoding"))
      if (text === null) {
        throw new Error("pii-plugin: unsupported request body encoding; refusing to send unscanned")
      }
      const reasons = await scanOutbound(text)
      if (reasons.length > 0) {
        throw new Error(`pii-plugin: outbound request carries raw PII (${reasons.join(",")})`)
      }
    })

    // Native HTTP response: replace the Response object with a stream that
    // restores placeholders as they arrive. Tokens split across chunks are
    // reassembled by restore.js; a failed resolve leaves the token in place.
    await ctx.session.hook("http.response", async (event) => {
      const response = event.response
      if (!response || !response.body) return
      if ([204, 205, 304].includes(response.status)) return
      const contentType = response.headers.get("content-type") ?? ""
      if (BINARY_CONTENT_TYPE_RE.test(contentType)) return
      if (contentType && !TEXTUAL_CONTENT_TYPE_RE.test(contentType)) return
      let restorer
      try {
        restorer = makeRestorer()
      } catch {
        return
      }
      const decoder = new TextDecoder()
      const encoder = new TextEncoder()
      const transform = new TransformStream({
        async transform(chunk, controller) {
          const text = decoder.decode(chunk, { stream: true })
          const restored = await restorer.push(text)
          if (typeof restored === "string" && restored.length > 0) {
            controller.enqueue(encoder.encode(restored))
          }
        },
        async flush(controller) {
          const tail = await restorer.flush()
          if (typeof tail === "string" && tail.length > 0) controller.enqueue(encoder.encode(tail))
        },
      })
      const headers = new Headers(response.headers)
      // Raw values have a different length than placeholders; a copied
      // content-length would truncate the restored body.
      headers.delete("content-length")
      event.response = new Response(response.body.pipeThrough(transform), {
        status: response.status,
        statusText: response.statusText,
        headers,
      })
    })

    // WebSocket transport (only active when the provider uses it).
    await ctx.session.hook("experimental.ws.send", async (event) => {
      assertReady()
      const reasons = await scanOutbound(event.frame)
      if (reasons.length > 0) {
        throw new Error(`pii-plugin: outbound websocket frame carries raw PII (${reasons.join(",")})`)
      }
    })
    await ctx.session.hook("experimental.ws.receive", async (event) => {
      try {
        const restored = await wsRestorerFor(event.sessionID).push(event.frame)
        if (typeof restored === "string" && restored.length > 0) event.frame = restored
      } catch {
        // Keep the tokenised frame: never drop or corrupt a provider frame
        // because restoration failed.
      }
    })

    // Tool dispatch: default-deny shape for network-capable tools. Anything
    // that can leave the process (websearch/exa/fetch/image-generate/bash and
    // every MCP tool) is scanned for raw PII and, for bash, for placeholders.
    // Throwing from execute.before rejects that one tool call.
    await ctx.tool.hook("execute.before", async (event) => {
      assertReady()
      if (!isNetworkTool(event.tool)) return
      const serialized = serializeInput(event.input, maxToolBytes)
      if (serialized === null) {
        throw new Error(`pii-plugin: ${event.tool} input is too large or unserialisable; refusing unscanned`)
      }
      const reasons = await scanOutbound(serialized)
      if (BASH_TOOL_RE.test(event.tool) && PLACEHOLDER_SEARCH_RE.test(serialized)) {
        reasons.push("placeholder-in-bash")
      }
      if (reasons.length === 0) return
      const message = `pii-plugin: ${mode === "audit" ? "audit would deny" : "denied"} ${event.tool} (${reasons.join(",")})`
      if (mode === "audit") {
        console.error(message)
        return
      }
      throw new Error(message)
    })

    // Heartbeat: the entrypoint monitor treats a stale file as an unloaded
    // plugin and restarts the container (the restart policy then re-applies
    // the config entry).
    const heartbeatMs = positiveInt(options.heartbeatMs, DEFAULT_HEARTBEAT_MS)
    const beat = () => {
      // No heartbeat while fail-closed-dead: the entrypoint monitor must see
      // the stale file and restart the container (which retries the load).
      if (fatal) return
      try {
        mkdirSync(dirname(heartbeatPath), { recursive: true, mode: 0o700 })
        const tmp = `${heartbeatPath}.${process.pid}.tmp`
        writeFileSync(tmp, `${Date.now()}\n`, { mode: 0o600 })
        renameSync(tmp, heartbeatPath)
      } catch (error) {
        console.error(`[pii-plugin] heartbeat write failed: ${safeMessage(error)}`)
      }
    }
    beat()
    const timer = setInterval(beat, heartbeatMs)
    if (typeof timer.unref === "function") timer.unref()

    return () => {
      clearInterval(timer)
      cache.clear()
      knownRaw.clear()
    }
  },
}

async function loadDeps(vaultOptions) {
  const detect = await import("./detect.js")
  const vault = await import("./vault.js")
  const restore = await import("./restore.js")

  if (typeof detect.analyze !== "function") {
    throw new Error("detect.js does not export analyze(text, opts)")
  }

  const factory = vault.createVault ?? vault.create
  let api = null
  if (typeof factory === "function") {
    api = await factory(vaultOptions)
    if (!api || typeof api.mint !== "function" || typeof api.resolve !== "function") {
      throw new Error("vault.js factory did not return { mint, resolve }")
    }
  }
  const mint = api ? (value, mintOptions) => api.mint(value, mintOptions) : vault.mint
  const resolve = api ? (token, resolveOptions) => api.resolve(token, resolveOptions) : vault.resolve
  if (typeof mint !== "function" || typeof resolve !== "function") {
    throw new Error("vault.js does not export mint/resolve")
  }

  return {
    analyze: detect.analyze,
    mint,
    resolve,
    listValues: api?.listValues ?? vault.listValues ?? vault.rawValues ?? vault.values,
    restore,
    policyVersion: detect.POLICY_VERSION ?? detect.policyVersion,
  }
}

function makeHoldbackRestorer(resolveToken) {
  let pending = ""
  return {
    async push(chunk) {
      const text = pending + chunk
      pending = ""
      let body = text
      // Hold back a trailing partial placeholder so a token split across
      // frames can still resolve on the next chunk.
      const tail = body.match(PARTIAL_PLACEHOLDER_RE)
      if (tail && tail.index !== undefined) {
        const candidate = tail[0]
        const resolved = await resolveToken(candidate)
        if (resolved === undefined) {
          body = body.slice(0, tail.index)
          pending = candidate
        }
      }
      return replacePlaceholders(body, resolveToken)
    },
    async flush() {
      const rest = pending
      pending = ""
      return replacePlaceholders(rest, resolveToken)
    },
  }
}

async function replacePlaceholders(text, resolveToken) {
  if (!text) return text
  let output = ""
  let cursor = 0
  for (const match of text.matchAll(new RegExp(PLACEHOLDER_SEARCH_RE.source, "g"))) {
    const token = match[0]
    const value = await resolveToken(token)
    if (value === undefined) continue
    output += text.slice(cursor, match.index) + value
    cursor = match.index + token.length
  }
  if (cursor === 0) return text
  return output + text.slice(cursor)
}

function normalizeSpans(spans, length) {
  const valid = spans
    .filter(
      (span) =>
        span &&
        Number.isInteger(span.start) &&
        Number.isInteger(span.end) &&
        span.start >= 0 &&
        span.end <= length &&
        span.end > span.start,
    )
    .sort((a, b) => a.start - b.start || b.end - a.end)
  const merged = []
  for (const span of valid) {
    const last = merged[merged.length - 1]
    if (last && span.start < last.end) {
      last.end = Math.max(last.end, span.end)
      continue
    }
    merged.push({ start: span.start, end: span.end, type: span.type, ruleId: span.ruleId })
  }
  return merged
}

function normalizeRawValues(values) {
  if (!Array.isArray(values)) {
    if (values && typeof values === "object") return normalizeRawValues(collectStrings(values))
    return []
  }
  const out = []
  for (const value of values) {
    if (typeof value !== "string" || value.length < 3) continue
    if (PLACEHOLDER_RE.test(value)) continue
    out.push(value)
  }
  return out
}

// vault.js stores entries under an HMAC id and keeps indices under `tokens`.
// Only entry.value is a raw secret; tenant/type/token strings must not become
// scan needles.
function extractVaultValues(parsed) {
  if (!parsed || typeof parsed !== "object") return []
  const entries = parsed.entries
  if (entries && typeof entries === "object" && !Array.isArray(entries)) {
    const values = []
    for (const entry of Object.values(entries)) {
      if (entry && typeof entry === "object" && typeof entry.value === "string") values.push(entry.value)
    }
    return normalizeRawValues(values)
  }
  // Fallback for a simple map-shaped vault (raw value -> token).
  return normalizeRawValues(collectStrings(parsed))
}

const VAULT_META_KEYS = new Set([
  "version",
  "keyid",
  "hmac",
  "salt",
  "createdat",
  "updatedat",
  "tokens",
  "values",
  "entries",
  "vault",
  "value",
  "token",
  "type",
  "ruleid",
  "tenant",
  "purpose",
  "expiresat",
])

function collectStrings(value, depth = 0, out = []) {
  if (depth > 12 || value === null) return out
  if (typeof value === "string") {
    out.push(value)
    return out
  }
  if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, depth + 1, out)
    return out
  }
  if (typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      if (typeof item === "string") out.push(item)
      if (typeof item === "string" && !PLACEHOLDER_RE.test(key) && !VAULT_META_KEYS.has(key.toLowerCase())) {
        // Map-shaped vaults key by raw value; keep those too.
        if (!PLACEHOLDER_RE.test(item)) out.push(key)
      } else if (item && typeof item === "object") {
        collectStrings(item, depth + 1, out)
      }
    }
  }
  return out
}

function isNetworkTool(tool) {
  if (typeof tool !== "string" || tool.length === 0) return false
  if (MCP_TOOL_RE.test(tool)) return true
  if (NETWORK_TOOL_RE.test(tool)) return true
  // Unknown tools may be MCP (`<server>_<tool>`): scan unless it is a known
  // local built-in. This is the "all MCP" default-deny without a namespace.
  return !LOCAL_ONLY_TOOL_RE.test(tool)
}

function serializeInput(input, maxBytes) {
  if (input === undefined) return ""
  if (typeof input === "string") return input.length > maxBytes ? null : input
  try {
    const seen = new WeakSet()
    const text = JSON.stringify(input, (_key, value) => {
      if (typeof value === "bigint") return value.toString()
      if (value && typeof value === "object") {
        if (seen.has(value)) return "[circular]"
        seen.add(value)
      }
      return value
    })
    if (typeof text !== "string" || text.length > maxBytes) return null
    return text
  } catch {
    return null
  }
}

async function readRequestBytes(request) {
  try {
    const clone = request.clone()
    const buffer = Buffer.from(await clone.arrayBuffer())
    return buffer
  } catch (error) {
    throw new Error(`pii-plugin: cannot read outbound request body: ${safeMessage(error)}`)
  }
}

function decodeBody(buffer, encoding) {
  const value = (encoding ?? "").trim().toLowerCase()
  try {
    if (value === "" || value === "identity") return buffer.toString("utf8")
    if (value === "gzip" || value === "x-gzip") return gunzipSync(buffer).toString("utf8")
    if (value === "deflate") return inflateSync(buffer).toString("utf8")
    if (value === "br") return brotliDecompressSync(buffer).toString("utf8")
    return null
  } catch {
    return null
  }
}

function positiveInt(value, fallback) {
  const parsed = Number(value)
  return Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : fallback
}

function pick(...values) {
  for (const value of values) {
    if (typeof value === "string" && value.length > 0) return value
  }
  return undefined
}

function safeMessage(error) {
  if (error instanceof Error) return error.message
  return String(error)
}
