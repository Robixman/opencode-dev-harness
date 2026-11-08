/**
 * In-plugin pattern engine.
 *
 * The recognizer definitions are fetched once from the sidecar's GET
 * /recognizers and compiled here. The same compiled engine is used by the
 * primary session.context seam and the second-chance http.request seam, so the
 * two cannot drift. An embedded copy is used when the sidecar is unreachable at
 * boot; live /analyze calls still add Presidio NER and sidecar-only recognizers.
 */

import { fetchRecognizers } from "./analyze-client.ts"
import { canonicalEntityType, isIpAddress } from "./tokenize.ts"

const MAX_MATCHES_PER_PATTERN = 5000

const BUILTIN_ENTITIES = new Set([
  "EMAIL",
  "PHONE",
  "CREDIT_CARD",
  "IBAN",
  "PERSON",
  "LOCATION",
  "ORG",
  "IP_ADDRESS",
  "US_SSN",
  "US_PASSPORT",
  "MEDICAL_LICENSE",
  "NRP",
  "DATE_TIME",
  "URL",
])

export const EMBEDDED_RECOGNIZERS = Object.freeze([
  {
    name: "email",
    entity: "EMAIL_ADDRESS",
    patterns: [
      {
        name: "email_address",
        regex: String.raw`[A-Za-z0-9.!#$%&'*+/^_{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+`,
        score: 0.9,
      },
    ],
  },
  {
    name: "phone",
    entity: "PHONE_NUMBER",
    patterns: [
      {
        name: "phone_e164",
        regex: String.raw`\+\d{1,3}[\s.\-]?(?:\(\d{1,4}\)[\s.\-]?)?(?:\d[\s.\-]?){6,12}\d`,
        score: 0.75,
      },
      {
        name: "phone_nanp",
        regex: String.raw`(?<!\d)(?:\+?1[\s.\-]?)?\(?\d{3}\)?[\s.\-]\d{3}[\s.\-]\d{4}(?!\d)`,
        score: 0.7,
      },
      {
        name: "phone_groups",
        regex: String.raw`(?<![\w.])\d{2,4}[\s.\-]\d{3,4}[\s.\-]\d{3,4}(?![\w.])`,
        score: 0.6,
      },
    ],
  },
  {
    name: "credit_card",
    entity: "CREDIT_CARD",
    patterns: [
      {
        name: "credit_card_digits",
        regex: String.raw`(?<!\d)(?:\d[ \-]?){13,19}(?!\d)`,
        score: 0.85,
      },
    ],
  },
  {
    name: "iban",
    entity: "IBAN_CODE",
    patterns: [
      {
        name: "iban",
        regex: String.raw`(?<![A-Z0-9])[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?(?![A-Z0-9])`,
        score: 0.85,
      },
    ],
  },
  {
    name: "ipv4",
    entity: "IP_ADDRESS",
    patterns: [
      {
        name: "ipv4",
        regex: String.raw`(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])`,
        score: 0.7,
      },
    ],
  },
  {
    name: "ipv6",
    entity: "IP_ADDRESS",
    patterns: [
      {
        name: "ipv6_loopback",
        regex: String.raw`(?<![0-9A-Fa-f:])(?:\[)?::1(?:\])?(?![0-9A-Fa-f:])`,
        score: 0.8,
      },
      {
        name: "ipv6_ula",
        regex: String.raw`(?<![0-9A-Fa-f:])(?:\[)?(?:fc|fd)[0-9A-Fa-f]{2}:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}(?:\])?(?![0-9A-Fa-f:])`,
        score: 0.75,
      },
      {
        name: "ipv6_full",
        regex: String.raw`(?<![0-9A-Fa-f:])(?:\[)?(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}(?:\])?(?![0-9A-Fa-f:])`,
        score: 0.75,
      },
      {
        name: "ipv6_compressed",
        regex: String.raw`(?<![0-9A-Fa-f:])(?:\[)?(?:[0-9A-Fa-f]{1,4}:){1,7}:(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4}(?:\])?(?![0-9A-Fa-f:])`,
        score: 0.7,
      },
    ],
  },
  {
    name: "secret_private_key",
    entity: "SECRET",
    patterns: [
      {
        name: "private_key_block",
        regex: String.raw`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`,
        score: 0.99,
      },
    ],
  },
  {
    name: "secret_cloud_keys",
    entity: "SECRET",
    patterns: [
      {
        name: "aws_access_key",
        regex: String.raw`(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])`,
        score: 0.95,
      },
      {
        name: "openai_key",
        regex: String.raw`(?<![A-Za-z0-9])(?:sk|rk)-(?:ant-)?[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])`,
        score: 0.95,
      },
      {
        name: "github_token",
        regex: String.raw`(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9])`,
        score: 0.95,
      },
      {
        name: "github_pat",
        regex: String.raw`github_pat_[A-Za-z0-9_]{20,}`,
        score: 0.95,
      },
      {
        name: "slack_token",
        regex: String.raw`xox[abposr]-[A-Za-z0-9-]{10,}`,
        score: 0.9,
      },
      {
        name: "google_api_key",
        regex: String.raw`AIza[0-9A-Za-z_-]{35}`,
        score: 0.9,
      },
      {
        name: "stripe_key",
        regex: String.raw`(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}`,
        score: 0.9,
      },
      {
        name: "jwt",
        regex: String.raw`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`,
        score: 0.85,
      },
      {
        name: "bearer_token",
        regex: String.raw`(?i)\bBearer\s+[A-Za-z0-9._~+/-]{20,}`,
        score: 0.8,
      },
    ],
  },
  {
    name: "internal_employee",
    entity: "EMPLOYEE_ID",
    patterns: [
      {
        name: "employee_id",
        regex: String.raw`(?<![A-Za-z0-9])EMP-\d{3,8}(?![A-Za-z0-9])`,
        score: 0.95,
      },
      {
        name: "operator_ref",
        regex: String.raw`(?<![A-Za-z0-9])op_\d{1,8}(?![A-Za-z0-9])`,
        score: 0.9,
      },
    ],
  },
  {
    name: "internal_sku",
    entity: "SKU",
    patterns: [
      {
        name: "sku",
        regex: String.raw`(?<![A-Za-z0-9])(?:[A-Z0-9]{2,}-)?SKU-\d{3,10}(?![A-Za-z0-9])`,
        score: 0.9,
      },
    ],
  },
  {
    name: "internal_order",
    entity: "ORDER",
    patterns: [
      {
        name: "order_ref",
        regex: String.raw`(?<![A-Za-z0-9])ORDER-\d{4}-\d{3,8}(?![A-Za-z0-9])`,
        score: 0.9,
      },
    ],
  },
  {
    name: "internal_site",
    entity: "SITE",
    patterns: [
      {
        name: "site_id",
        regex: String.raw`(?<![A-Za-z0-9])SITE-[A-Z]{2,5}-\d{2,6}(?![A-Za-z0-9])`,
        score: 0.9,
      },
    ],
  },
  {
    name: "internal_tenant",
    entity: "TENANT",
    patterns: [
      {
        name: "tenant_id",
        regex: String.raw`(?<![A-Za-z0-9])TENANT-[A-Z0-9][A-Z0-9-]{1,30}(?![A-Za-z0-9])`,
        score: 0.9,
      },
    ],
  },
  {
    name: "internal_bin",
    entity: "BIN",
    patterns: [
      {
        name: "bin_id",
        regex: String.raw`(?<![A-Za-z0-9])L-\d{2,6}(?![A-Za-z0-9])`,
        score: 0.8,
      },
    ],
  },
  {
    name: "internal_shift",
    entity: "SHIFT",
    patterns: [
      {
        name: "shift_window",
        regex: String.raw`(?<!\d)(?:[01]\d|2[0-3]):[0-5]\d-(?:[01]\d|2[0-3]):[0-5]\d(?!\d)`,
        score: 0.8,
      },
    ],
  },
])

function inlineFlags(source) {
  let text = String(source)
  let flags = ""
  let changed = true
  while (changed) {
    changed = false
    const match = /^\(\?([ims]+)\)/.exec(text)
    if (match) {
      for (const flag of match[1]) if (!flags.includes(flag)) flags += flag
      text = text.slice(match[0].length)
      changed = true
    }
  }
  text = text.replace(/\(\?P</g, "(?<")
  return { source: text, flags }
}

function compilePattern(pattern, fallbackEntity) {
  if (!pattern || typeof pattern !== "object") return null
  const source = pattern.regex ?? pattern.pattern ?? pattern.re
  if (typeof source !== "string" || source.trim() === "") return null
  const entity = canonicalEntityType(
    pattern.entity ??
      pattern.supported_entity ??
      pattern.entity_type ??
      pattern.type ??
      fallbackEntity,
  )
  const name = String(pattern.name ?? pattern.rule ?? entity).trim() || entity
  const prepared = inlineFlags(source)
  const wanted = new Set(["g", ...prepared.flags, ...String(pattern.flags ?? "")])
  const flags = [...wanted].filter((flag) => "gimsu".includes(flag)).join("")
  let regex = null
  try {
    regex = new RegExp(prepared.source, flags.includes("u") ? flags : `${flags}u`)
  } catch {
    try {
      regex = new RegExp(prepared.source, flags)
    } catch {
      regex = null
    }
  }
  if (!regex) return null
  return {
    name,
    entity,
    regex,
    source: prepared.source,
    flags,
    score: Number.isFinite(Number(pattern.score)) ? Number(pattern.score) : 0.5,
  }
}

function recognizerEntity(recognizer) {
  const raw =
    recognizer?.supported_entity ??
    recognizer?.entity ??
    recognizer?.entity_type ??
    recognizer?.type ??
    recognizer?.name
  const canonical = canonicalEntityType(raw)
  if (["CUSTOM", "PATTERN", "REGEX", "PATTERN_RECOGNIZER"].includes(canonical)) {
    return canonicalEntityType(recognizer?.name ?? "PII")
  }
  return canonical
}

function extractRecognizers(payload) {
  if (payload === undefined || payload === null) return []
  if (Array.isArray(payload)) return payload
  if (typeof payload !== "object") return []
  for (const key of ["recognizers", "registry", "analyzer_recognizers", "items", "data"]) {
    if (Array.isArray(payload[key])) return payload[key]
    if (payload[key] && typeof payload[key] === "object" && !Array.isArray(payload[key])) {
      const nested = extractRecognizers(payload[key])
      if (nested.length > 0) return nested
    }
  }
  if (Array.isArray(payload.patterns)) {
    return [{ name: "patterns", entity: "PII", patterns: payload.patterns }]
  }
  // Object map form: { EMAIL_ADDRESS: "regex" } or { EMAIL_ADDRESS: ["regex", ...] }.
  const mapped = []
  for (const [key, value] of Object.entries(payload)) {
    if (typeof value === "string") {
      mapped.push({ name: key, entity: key, patterns: [{ name: key, regex: value }] })
    } else if (Array.isArray(value)) {
      mapped.push({
        name: key,
        entity: key,
        patterns: value.map((item, index) =>
          typeof item === "string"
            ? { name: `${key}_${index}`, regex: item }
            : { ...item, name: item?.name ?? `${key}_${index}` },
        ),
      })
    }
  }
  return mapped
}

export function normalizeRecognizerPayload(payload) {
  const definitions = []
  for (const recognizer of extractRecognizers(payload)) {
    if (!recognizer || typeof recognizer !== "object") continue
    const entity = recognizerEntity(recognizer)
    let patterns = []
    if (Array.isArray(recognizer.patterns)) {
      patterns = recognizer.patterns.map((item) =>
        typeof item === "string" ? { name: recognizer.name, regex: item } : item,
      )
    } else if (typeof recognizer.regex === "string") {
      patterns = [{ name: recognizer.name, regex: recognizer.regex, score: recognizer.score }]
    }
    if (patterns.length === 0) continue
    definitions.push({
      name: String(recognizer.name ?? entity),
      entity,
      patterns,
    })
  }
  return definitions
}

export function compileEngine(definitions, source = "embedded") {
  const patterns = []
  for (const definition of definitions ?? []) {
    const fallbackEntity = recognizerEntity(definition)
    for (const pattern of definition.patterns ?? []) {
      const compiled = compilePattern(pattern, fallbackEntity)
      if (compiled) patterns.push(compiled)
    }
  }
  return Object.freeze({ source, patterns })
}

export function fallbackEngine() {
  return compileEngine(normalizeRecognizerPayload(EMBEDDED_RECOGNIZERS), "embedded")
}

function recognizerNameList(payload) {
  const list = Array.isArray(payload)
    ? payload
    : Array.isArray(payload?.recognizers)
      ? payload.recognizers
      : null
  if (!list || list.length === 0) return null
  if (list.every((item) => typeof item === "string")) return list
  if (
    list.every(
      (item) =>
        item &&
        typeof item === "object" &&
        typeof item.name === "string" &&
        !item.patterns &&
        !item.regex,
    )
  ) {
    return list.map((item) => item.name)
  }
  return null
}

const NAME_HINTS = [
  [/email/i, "EMAIL"],
  [/phone|telephone|mobile/i, "PHONE"],
  [/credit|card|payment/i, "CREDIT_CARD"],
  [/iban/i, "IBAN"],
  [/ip(v4|v6)?|ip_?address/i, "IP_ADDRESS"],
  [/employee|operator|staff/i, "EMPLOYEE_ID"],
  [/sku|product|article|catalog/i, "SKU"],
  [/order|shipment|delivery/i, "ORDER"],
  [/bin|locker|shelf|slot/i, "BIN"],
  [/tenant|partner/i, "TENANT"],
  [/site|warehouse/i, "SITE"],
  [/shift/i, "SHIFT"],
]

/**
 * Union the embedded harness-only patterns into a synced engine.
 *
 * The sidecar registry only knows the recognizers its YAML lists, and a
 * names-only GET /recognizers payload carries no SECRET entry at all (its
 * NAME_HINTS have no secret mapping). Building the primary engine from the
 * synced names alone therefore dropped in-plugin detection entirely: the
 * SECRET patterns (secret_private_key, secret_cloud_keys) vanished from
 * production even though they exist in EMBEDDED_RECOGNIZERS. Mirror
 * adHocRecognizers: always keep the entities the harness defines itself, plus
 * any builtin entity the sync happened not to return.
 *
 * The returned `source` in loadPatternEngine's result is kept as
 * "sidecar-names" for compatibility; the engine's own label records the union.
 */
export function withEmbeddedCustomPatterns(engine) {
  const patterns = [...(engine?.patterns ?? [])]
  const seen = new Set()
  const syncedEntities = new Set()
  for (const pattern of patterns) {
    seen.add(`${pattern.entity}\u0000${pattern.name}\u0000${pattern.source}`)
    syncedEntities.add(pattern.entity)
  }
  for (const pattern of fallbackEngine().patterns) {
    // Every non-builtin entity is harness-owned and must survive a names-only
    // sync; a builtin is only added back when the sync omitted it.
    if (BUILTIN_ENTITIES.has(pattern.entity) && syncedEntities.has(pattern.entity)) continue
    const key = `${pattern.entity}\u0000${pattern.name}\u0000${pattern.source}`
    if (seen.has(key)) continue
    seen.add(key)
    patterns.push(pattern)
  }
  return Object.freeze({ source: `${engine?.source ?? "embedded"}+embedded-custom`, patterns })
}

const EMAIL_VALUE_SOURCE = String.raw`[A-Za-z0-9.!#$%&'*+/^_{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+`
const EMAIL_VALUE = new RegExp(EMAIL_VALUE_SOURCE)
const EMAIL_LABEL_PREFIX = /^[A-Za-z][A-Za-z0-9_.-]{1,31}=$/
const ID_LABEL = /^(?:SKU|EMP(?:LOYEE)?|OPERATOR|OP|ORDER|ORD|BIN|LOCKER|SHELF|SHLF)[ \t]+/i
const ID_VALUE = new Map([
  ["SKU", /^[A-Z0-9][A-Z0-9-]{1,19}$/i],
  ["ORDER", /^[A-Z0-9][A-Z0-9-]{2,23}$/i],
  ["BIN", /^(?:[A-Z0-9][A-Z0-9-]{0,11}|L[- ]?\d{2,4})$/i],
  ["EMPLOYEE_ID", /^(?:\d{1,8}|EMP[- ]?\d{2,8}|OP[-_ ]?\d{1,8})$/i],
])

/**
 * Shrink an over-wide sidecar span to the value it actually names.
 *
 * Presidio's EmailRecognizer uses RFC-5322 atext (which includes "=") and its
 * PatternRecognizers emit the whole match rather than a capture group, so a
 * span can swallow a preceding label ("ECHO_ME=..." or "SKU SKU-7781"). The
 * sidecar deletes recognition_metadata before serializing, so this must key on
 * the canonical entity type, never the recognizer name.
 *
 * Shrink-only by contract: any no-match or invalid input is returned unchanged,
 * so a detection is never dropped or expanded here. Callers may still drop the
 * tightened sidecar span on the NER plausibility gate (nerSpanPlausible()).
 */
export function tightenSidecarSpan(text, type, start, end) {
  const input = String(text ?? "")
  const from = Number(start)
  const to = Number(end)
  if (!Number.isFinite(from) || !Number.isFinite(to)) return { start, end }
  if (from < 0 || to > input.length || to <= from) return { start, end }
  const canonical = canonicalEntityType(type)
  const slice = input.slice(from, to)
  if (canonical === "EMAIL") {
    const match = EMAIL_VALUE.exec(slice)
    if (!match || match.index === 0) return { start: from, end: to }
    const prefix = slice.slice(0, match.index)
    if (!EMAIL_LABEL_PREFIX.test(prefix)) return { start: from, end: to }
    const nextStart = from + match.index
    const nextEnd = nextStart + match[0].length
    if (nextStart < from || nextEnd > to || nextEnd <= nextStart) {
      return { start: from, end: to }
    }
    return { start: nextStart, end: nextEnd }
  }
  const value = ID_VALUE.get(canonical)
  if (!value) return { start: from, end: to }
  const label = ID_LABEL.exec(slice)
  if (!label) return { start: from, end: to }
  const remainder = slice.slice(label[0].length)
  if (remainder === "" || !value.test(remainder)) return { start: from, end: to }
  const nextStart = from + label[0].length
  if (nextStart <= from || nextStart >= to) return { start: from, end: to }
  return { start: nextStart, end: to }
}

/**
 * Upstream Presidio's GET /recognizers returns recognizer *names* only. Use the
 * names to select the matching embedded definitions; a sidecar that returns full
 * definitions is handled by normalizeRecognizerPayload instead.
 */
export function definitionsFromNames(names) {
  const definitions = []
  const seen = new Set()
  for (const name of names ?? []) {
    const entity = NAME_HINTS.find(([pattern]) => pattern.test(String(name)))?.[1]
    if (!entity) continue
    for (const definition of EMBEDDED_RECOGNIZERS) {
      if (recognizerEntity(definition) !== entity) continue
      if (seen.has(definition.name)) continue
      seen.add(definition.name)
      definitions.push(definition)
    }
  }
  return definitions
}

export async function loadPatternEngine({ url, timeoutMs = 3000 } = {}) {
  try {
    const payload = await fetchRecognizers({ url, timeoutMs })
    const definitions = normalizeRecognizerPayload(payload)
    const engine = compileEngine(definitions, "sidecar")
    if (engine.patterns.length > 0) {
      return { engine, source: "sidecar", error: null }
    }
    const names = recognizerNameList(payload)
    if (names) {
      const named = compileEngine(definitionsFromNames(names), "sidecar-names")
      if (named.patterns.length > 0) {
        // A names-only sync must never drop in-plugin detection: keep the
        // embedded harness-only patterns in the primary engine too.
        return {
          engine: withEmbeddedCustomPatterns(named),
          source: "sidecar-names",
          error: null,
        }
      }
    }
    return {
      engine: fallbackEngine(),
      source: "embedded",
      error: "sidecar returned no compilable recognizers",
    }
  } catch (error) {
    return {
      engine: fallbackEngine(),
      source: "embedded",
      error: `${error?.code ?? error?.name ?? "error"}: ${String(error?.message ?? error).slice(0, 200)}`,
    }
  }
}

function luhnValid(value) {
  const digits = String(value).replace(/\D/g, "")
  if (digits.length < 13 || digits.length > 19) return false
  let sum = 0
  let double = false
  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = Number(digits[index])
    if (double) {
      digit *= 2
      if (digit > 9) digit -= 9
    }
    sum += digit
    double = !double
  }
  return sum % 10 === 0
}

function ibanValid(value) {
  const compact = String(value).replace(/\s+/g, "").toUpperCase()
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/.test(compact)) return false
  const rearranged = `${compact.slice(4)}${compact.slice(0, 4)}`
  let remainder = 0
  for (const character of rearranged) {
    const code = character >= "A" && character <= "Z" ? String(character.charCodeAt(0) - 55) : character
    for (const digit of code) remainder = (remainder * 10 + Number(digit)) % 97
  }
  return remainder === 1
}

function phonePlausible(value) {
  const digits = String(value).replace(/\D/g, "")
  if (digits.length < 7 || digits.length > 15) return false
  if (/^\d{4}[-/.]\d{1,2}[-/.]\d{1,2}$/.test(String(value).trim())) return false
  if (/^\d+(?:\.\d+){3}$/.test(String(value).trim())) return false
  return true
}

function validateSpan(entity, raw) {
  switch (canonicalEntityType(entity)) {
    case "CREDIT_CARD":
      return luhnValid(raw)
    case "IBAN":
      return ibanValid(raw)
    case "PHONE":
      return phonePlausible(raw)
    case "IP_ADDRESS":
      return isIpAddress(raw)
    default:
      return true
  }
}

/**
 * Plausibility gate for sidecar NER hits of PERSON, LOCATION and ORG.
 *
 * spaCy mislabels code fragments and model IDs as names ("hostRequest(",
 * "DEGRADE_SECOND_CHANCE=0", "glm-5.3"). Minting one is expensive: the vault is
 * append-only and encrypted, and the value is seeded into the retokenize index,
 * so a bad span both pollutes the vault and rewrites identifiers later. This
 * gate runs on sidecar NER spans only; pattern-engine spans are exact by
 * construction and are never subject to it.
 *
 * Rejects structural punctuation, SCREAMING_SNAKE fragments, camelCase and
 * values shorter than two characters, plus values whose letter ratio is below
 * 0.5 ("glm-5.3" is 0.43; "3M" is exactly 0.5 and survives).
 *
 * Deliberate false-passes: O'Brien, Jean-Pierre, St. Mary's and P&G keep their
 * apostrophe, hyphen, dot and ampersand, and "/" is not rejected. Deliberate
 * false-negative cost: a parenthetical label such as "Muhammad Ali (boxer)" is
 * dropped along with the code fragments. That recall trade is accepted because
 * a dropped span only leaves text raw, while a false token persists a durable
 * vault entry and can corrupt a model ID or identifier downstream.
 */
export function nerSpanPlausible(type, value) {
  const canonical = canonicalEntityType(type)
  if (canonical !== "PERSON" && canonical !== "LOCATION" && canonical !== "ORG") return true
  const raw = String(value ?? "")
  if (raw.length < 2) return false
  // Structural code punctuation; apostrophe is intentionally absent so names
  // such as O'Brien and St. Mary's pass.
  if (/[(){}\[\]"`=<>;\\|]/.test(raw)) return false
  if (raw.includes("_")) return false
  if (/^[a-z][a-z0-9]*[A-Z]/.test(raw)) return false
  const letters = (raw.match(/[A-Za-z]/g) ?? []).length
  return letters / raw.length >= 0.5
}

export function scan(text, engine) {
  const input = String(text ?? "")
  const spans = []
  const seen = new Set()
  if (!engine || !Array.isArray(engine.patterns)) return spans
  for (const pattern of engine.patterns) {
    pattern.regex.lastIndex = 0
    let match
    let count = 0
    while ((match = pattern.regex.exec(input)) !== null) {
      count += 1
      if (count > MAX_MATCHES_PER_PATTERN) break
      const raw = match[0]
      if (raw.length === 0) {
        pattern.regex.lastIndex += 1
        continue
      }
      let start = match.index
      let end = match.index + raw.length
      while (start < end && /\s/.test(input[start])) start += 1
      while (end > start && /\s/.test(input[end - 1])) end -= 1
      if (end > start) {
        const value = input.slice(start, end)
        if (validateSpan(pattern.entity, value)) {
          const key = `${start}:${end}:${pattern.entity}`
          if (!seen.has(key)) {
            seen.add(key)
            spans.push({
              start,
              end,
              type: pattern.entity,
              rule: pattern.name,
              score: pattern.score,
            })
          }
        }
      }
      if (match.index === pattern.regex.lastIndex) pattern.regex.lastIndex += 1
    }
  }
  return spans
}

export function adHocRecognizers(engine) {
  const groups = new Map()
  const seen = new Set()
  const add = (pattern) => {
    if (!pattern || typeof pattern !== "object") return
    if (BUILTIN_ENTITIES.has(pattern.entity)) return
    const key = `${pattern.entity}\u0000${pattern.name}\u0000${pattern.source}`
    if (seen.has(key)) return
    seen.add(key)
    const list = groups.get(pattern.entity) ?? []
    list.push({
      name: pattern.name,
      regex: pattern.flags.includes("i") ? `(?i)${pattern.source}` : pattern.source,
      score: pattern.score,
    })
    groups.set(pattern.entity, list)
  }
  if (engine && Array.isArray(engine.patterns)) {
    for (const pattern of engine.patterns) add(pattern)
  }
  // Always extend the sidecar with the embedded patterns, not just the ones a
  // successful /recognizers sync happened to return. The sidecar registry only
  // knows the recognizers its YAML lists; entities the harness defines itself
  // (SITE, TENANT, SECRET, SHIFT, ...) exist only here, and building the
  // ad-hoc set from the synced engine alone silently dropped them from live
  // traffic (offline/embedded runs still caught them, which hid the gap).
  for (const pattern of fallbackEngine().patterns) add(pattern)
  return [...groups.entries()].map(([entity, patterns]) => ({
    name: `harness_${entity.toLowerCase()}`,
    supported_entity: entity,
    // Singular: Presidio's /analyze builds these with PatternRecognizer(**dict),
    // which takes supported_language only. The plural key raises TypeError and
    // the sidecar answers HTTP 400 for every call that carries ad-hoc entries.
    supported_language: "en",
    patterns,
  }))
}

export function isBuiltinEntity(entity) {
  return BUILTIN_ENTITIES.has(canonicalEntityType(entity))
}
