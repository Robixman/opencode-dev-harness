/**
 * Un-redaction (restore) for model output and tool inputs.
 *
 * The plugin tokenises only the provider-bound copy of a request. When the
 * model echoes a token back (a subagent prompt, a quoted answer, a tool input),
 * the token would otherwise be persisted verbatim and shown in the UI. This
 * module turns vault-known tokens back into their raw values at the output
 * boundary, before the host persists the assistant text/tool-input deltas.
 *
 * It is deliberately dependency-free apart from the caller-provided vault so
 * the offline self-test can exercise it directly.
 *
 * Restore is exact and vault-gated:
 *   - a token-shaped string is replaced only when the vault knows it;
 *   - a token-shaped string with a vault-known *label suffix* is also repaired
 *     (LLM copy slips such as EMAILEMAIL_<hex> keep the same hex tail);
 *   - everything else is left untouched, including [X_BLOCKED] markers and
 *     legacy sequence placeholders that have no vault mapping.
 */

const TOKEN_SHAPE_GLOBAL = /[A-Z][A-Z0-9_]{0,40}_[0-9A-F]{8,16}/g
const TOKEN_SHAPE_ANCHORED = /^[A-Z][A-Z0-9_]{0,40}_[0-9A-F]{8,16}$/

/** Longest possible minted token: 41-char label + "_" + 16 hex. */
const MAX_TOKEN_LENGTH = 58

/**
 * Field names whose deltas may split a token across provider chunks. Only
 * these are held back; metadata fields are restored whole or not at all.
 */
export const STREAMED_FIELDS = new Set([
  "content",
  "text",
  "delta",
  "thinking",
  "reasoning",
  "reasoning_content",
  "output_text",
  "arguments",
  "partial_json",
  "partial_json_string",
])

/** Tool-argument fields carry JSON text, so restored values need inner escaping. */
const TOOL_ARGUMENT_FIELDS = new Set(["arguments", "partial_json", "partial_json_string"])

export function isToolArgumentPath(path) {
  const last = path && path.length > 0 ? path[path.length - 1] : ""
  return typeof last === "string" && TOOL_ARGUMENT_FIELDS.has(last)
}

function escapeJsonString(text) {
  return JSON.stringify(String(text)).slice(1, -1)
}

/**
 * Exact lookup first, then label-suffix repair for duplicated prefixes.
 *
 * `EMAILEMAIL_<hex>` -> try `MAILEMAIL_<hex>`, `AILEMAIL_<hex>`, ... and return
 * the longest known suffix (leftmost split). The hex tail never changes, so a
 * wrong repair needs two minted tokens with the same 48-bit tail.
 */
function resolveRestoredTokenInfo(token, vault) {
  const direct = vault.lookup(token)
  if (direct !== undefined) return { token, raw: direct }
  const underscore = token.lastIndexOf("_")
  if (underscore <= 0 || underscore >= token.length - 1) return undefined
  const label = token.slice(0, underscore)
  const tail = token.slice(underscore)
  for (let index = 1; index < label.length; index += 1) {
    const code = label.charCodeAt(index)
    // A candidate label starts uppercase; skip digits/underscores.
    if (code < 65 || code > 90) continue
    const candidate = label.slice(index) + tail
    if (!TOKEN_SHAPE_ANCHORED.test(candidate)) continue
    try {
      if (!vault.has(candidate)) continue
    } catch {
      continue
    }
    const raw = vault.lookup(candidate)
    // Report the vault-known token, not the duplicated-label copy: audit rows
    // must join back to the mint row that created the mapping.
    if (raw !== undefined) return { token: candidate, raw }
  }
  return undefined
}

function resolveRestoredToken(token, vault) {
  return resolveRestoredTokenInfo(token, vault)?.raw
}

/**
 * Replace vault-known tokens in one string.
 *
 * @param {string} text
 * @param {{lookup(token: string): string | undefined, has(token: string): boolean}} vault
 * @param {{jsonEscape?: boolean, onRestore?: (token: string, raw: string) => void}} [options]
 * @returns {{text: string, restored: Array<{token: string, raw: string}>}}
 */
export function restoreTokens(text, vault, options = {}) {
  const input = String(text ?? "")
  if (input === "" || !vault) return { text: input, restored: [] }
  const restore = []
  const escape = options.jsonEscape === true
  const output = input.replace(TOKEN_SHAPE_GLOBAL, (hit) => {
    const match = resolveRestoredTokenInfo(hit, vault)
    if (match === undefined) return hit
    const { token, raw } = match
    restore.push({ token, raw })
    if (typeof options.onRestore === "function") {
      try {
        options.onRestore(token, raw)
      } catch {
        // Restore must never fail the stream because a bookkeeping callback threw.
      }
    }
    return escape ? escapeJsonString(raw) : raw
  })
  return { text: output, restored: restore }
}

/**
 * Index of the trailing text that may still grow into a token. We hold only a
 * suffix that can start a token whose label the vault actually uses; an
 * arbitrary uppercase word ("OK", "README") is emitted immediately instead of
 * being delayed to the end of the stream.
 */
export function holdStart(text, labels) {
  const input = String(text ?? "")
  const known = labels instanceof Set ? labels : null
  if (!known || known.size === 0) return input.length
  let start = input.length
  while (start > 0 && /[A-Z0-9_]/.test(input[start - 1])) start -= 1
  if (start >= input.length) return input.length
  const from = Math.max(start, input.length - MAX_TOKEN_LENGTH)
  for (let index = from; index < input.length; index += 1) {
    if (!/[A-Z]/.test(input[index])) continue
    if (isTokenPrefix(input.slice(index), known)) return index
  }
  return input.length
}

function isTokenPrefix(tail, labels) {
  if (tail === "") return false
  for (const label of labels) {
    if (label.startsWith(tail)) return true
    if (tail === label) return true
    if (tail.startsWith(label)) {
      const rest = tail.slice(label.length)
      // A duplicated label prefix (EMAILEMAIL_<hex>) or a label plus the hex
      // part / its beginning. A different continuation is not a token.
      if (rest === "" || label.startsWith(rest) || rest.startsWith("_")) {
        if (rest.startsWith("_")) {
          const hex = rest.slice(1)
          if (hex.length > 16 || !/^[0-9A-F]*$/.test(hex)) continue
        }
        return true
      }
    }
  }
  return false
}

/**
 * Per-field tail buffer for streaming providers. Deltas arrive one fragment at
 * a time; a minted token may straddle any fragment boundary.
 */
export class StreamingRestorer {
  constructor(labels) {
    this.labels = labels instanceof Set ? labels : new Set()
    this.fields = new Map()
  }

  /**
   * @param {string} key stable JSON path key
   * @param {string} text the incoming delta for that field
   * @param {() => unknown} [makeTemplate] cloned event used to flush the tail
   * @returns {string} the part that is safe to restore and emit now
   */
  push(key, text, makeTemplate, identity) {
    const previous = this.fields.get(key)
    const combined = (previous ? previous.text : "") + String(text ?? "")
    const start = holdStart(combined, this.labels)
    const ready = combined.slice(0, start)
    const held = combined.slice(start)
    if (held === "") {
      if (previous) this.fields.delete(key)
      return ready
    }
    let template = previous ? previous.template : undefined
    if (template === undefined && typeof makeTemplate === "function") {
      try {
        template = makeTemplate()
      } catch {
        template = undefined
      }
    }
    this.fields.set(key, { text: held, template, identity })
    return ready
  }

  /** Take and remove one field's held tail (closing event completes it). */
  take(key) {
    const field = this.fields.get(key)
    if (!field) return undefined
    this.fields.delete(key)
    return field
  }

  /** Drop held tails belonging to one block/item that a `.done` event replaces. */
  dropIdentity(identity) {
    if (identity === undefined) return
    for (const [key, field] of this.fields.entries()) {
      if (field.identity === identity) this.fields.delete(key)
    }
  }

  entries() {
    return this.fields.entries()
  }

  clear() {
    this.fields.clear()
  }
}

function escapeRegExp(text) {
  return String(text).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}

/**
 * Reverse index for values this process has restored.
 *
 * Tool-call arguments are redacted with the pattern engine only (no NER) so a
 * restored PERSON/ORG/LOCATION would otherwise reach the provider raw on the
 * next step. Remembering raw -> token lets the primary and second-chance seams
 * put the exact same token back. Deterministic HMAC tokens mean the provider
 * payload (and prompt cache) stays byte-stable.
 *
 * Values live in memory only and are capped; the vault remains the only
 * persistent record of raw values.
 */
export class RetokenizeIndex {
  constructor(limit = 512) {
    this.limit = limit
    this.values = new Map()
    this.pattern = null
  }

  remember(token, raw) {
    if (typeof token !== "string" || typeof raw !== "string") return
    if (raw.length < 4 || raw.length > 160) return
    // Never re-tokenise something that already looks like a token/marker.
    if (TOKEN_SHAPE_ANCHORED.test(raw)) return
    if (/^\[[A-Z][A-Z0-9_]*_(?:BLOCKED|REDACTED)\]$/.test(raw)) return
    if (this.values.get(raw) === token) {
      this.values.delete(raw)
      this.values.set(raw, token)
      return
    }
    this.values.set(raw, token)
    if (this.values.size > this.limit) {
      const oldest = this.values.keys().next().value
      if (oldest !== undefined) this.values.delete(oldest)
    }
    this.pattern = null
  }

  apply(text) {
    const input = String(text ?? "")
    if (input === "" || this.values.size === 0) return input
    if (this.pattern === null) {
      const raws = [...this.values.keys()].sort((left, right) => right.length - left.length)
      // Word boundaries keep a short name ("Jan") out of longer words
      // ("January"). A hyphen also counts as an attachment character so a
      // fragment cannot corrupt identifiers or model IDs such as
      // "glm-5.3-flash"; only the edges are tested, so a value that itself
      // contains hyphens ("Jean-Pierre") still matches whole.
      this.pattern = new RegExp(
        raws.map((raw) => `(?<![\\w-])${escapeRegExp(raw)}(?![\\w-])`).join("|"),
        "g",
      )
    }
    return input.replace(this.pattern, (hit) => this.values.get(hit) ?? hit)
  }

  clear() {
    this.values.clear()
    this.pattern = null
  }
}

/**
 * Entity prefixes whose values the in-plugin pattern engine cannot recover on
 * its own. Seeding these from the vault closes the "plugin restarted after a
 * tool-call argument was restored" gap: the persisted transcript is raw, and a
 * patterns-only unit would otherwise send PERSON/ORG/LOCATION to the provider.
 *
 * Pattern-covered entities (email/phone/card/IBAN/IP/IDs) are deliberately
 * omitted; the pattern engine re-mints them deterministically without the cost.
 */
const NER_TOKEN_PREFIXES = new Set([
  "PERSON",
  "LOCATION",
  "ORG",
  "DATE_TIME",
  "NRP",
  "MEDICAL",
  "PASSPORT",
  "SSN",
])

/**
 * @param {RetokenizeIndex} index
 * @param {{tokens(): Iterable<string>, lookup(token: string): string | undefined}} vault
 * @param {(type: string, raw: string) => boolean} [plausibility] optional
 *   NER plausibility gate for the token's entity prefix. The module stays
 *   dependency-free, so the caller supplies nerSpanPlausible(); a false result
 *   skips the vault value instead of seeding a code fragment or model ID.
 * @returns {number} number of values remembered
 */
export function seedRetokenizeIndex(index, vault, plausibility) {
  if (!index || !vault || typeof vault.tokens !== "function") return 0
  let seeded = 0
  for (const token of vault.tokens()) {
    const separator = token.indexOf("_")
    if (separator <= 0) continue
    const prefix = token.slice(0, separator)
    if (!NER_TOKEN_PREFIXES.has(prefix)) continue
    let raw
    try {
      raw = vault.lookup(token)
    } catch {
      continue
    }
    if (typeof raw !== "string" || raw === "") continue
    if (typeof plausibility === "function" && !plausibility(prefix, raw)) continue
    index.remember(token, raw)
    seeded += 1
  }
  return seeded
}

function mapStrings(value, visit, depth = 0) {
  if (typeof value === "string") return visit(value)
  if (depth > 32 || value === null || typeof value !== "object") return value
  if (Array.isArray(value)) {
    let changed = false
    const next = value.map((item) => {
      const result = mapStrings(item, visit, depth + 1)
      if (result !== item) changed = true
      return result
    })
    return changed ? next : value
  }
  let changed = false
  const next = {}
  for (const key of Object.keys(value)) {
    const result = mapStrings(value[key], visit, depth + 1)
    if (result !== value[key]) changed = true
    // defineProperty keeps a parsed "__proto__" key an own property.
    Object.defineProperty(next, key, {
      value: result,
      writable: true,
      enumerable: true,
      configurable: true,
    })
  }
  return changed ? next : value
}

/**
 * Restore tokens in every string leaf of a tool input, returning the original
 * reference when nothing changed.
 *
 * @param {unknown} input
 * @param {{restore: (text: string) => {text: string, restored: Array}, onRestore?: (token: string, raw: string) => void}} handler
 */
export function restoreToolInput(input, handler) {
  return mapStrings(input, (text) => {
    const result = handler.restore(text)
    for (const item of result.restored) {
      if (typeof handler.onRestore === "function") handler.onRestore(item.token, item.raw)
    }
    return result.text
  })
}

/** Same walk, but only puts known raw values back to their tokens (egress tools). */
export function retokenizeToolInput(input, retokenize) {
  if (typeof retokenize !== "function") return input
  return mapStrings(input, (text) => retokenize(text))
}

export const restoreTextInternals = Object.freeze({
  escapeJsonString,
  resolveRestoredToken,
  TOKEN_SHAPE_ANCHORED,
})
