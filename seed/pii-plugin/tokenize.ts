/**
 * Deterministic token minting, value normalisation, placeholder pass-through,
 * URL protection and the IP allowlist.
 *
 * Token format: TYPE_ + first 12 hex characters of
 *   HMAC-SHA256(key, scope + "\\0" + type + "\\0" + normalised)
 *
 * The 12-hex (48-bit) width is deliberate: enough collision resistance for an
 * install-sized mapping journal while staying short enough for prompts.
 */

import { createHmac } from "node:crypto"

const TOKEN_HEX_LENGTH = 12

/** Tokens minted by this plugin. */
const TOKEN_PATTERN =
  /[A-Z][A-Z0-9_]{0,40}_[0-9A-F]{8,16}/g
/** Legacy/phase-0 sequence placeholders; never re-minted. */
const SEQUENCE_PATTERN =
  /(?:EMP|EMAIL|SKU|BIN|ORDER|SITE|TENANT|PHONE|SHIFT|CREDIT_CARD|IBAN|PERSON|LOCATION|ORG|IP|SSN|SECRET)_[0-9]{3,}/g
/** Fixed block markers produced by this plugin (and policy documents). */
const MARKER_PATTERN =
  /\[(?:[A-Z][A-Z0-9_]*_BLOCKED|[A-Z][A-Z0-9_]*_REDACTED)\]/g

const PLACEHOLDER_HEX_ANCHORED = /^[A-Z][A-Z0-9_]{0,40}_[0-9A-F]{8,16}$/
const PLACEHOLDER_SEQUENCE_ANCHORED =
  /^(?:EMP|EMAIL|SKU|BIN|ORDER|SITE|TENANT|PHONE|SHIFT|CREDIT_CARD|IBAN|PERSON|LOCATION|ORG|IP|SSN|SECRET)_[0-9]{3,}$/
const PLACEHOLDER_MARKER_ANCHORED =
  /^\[(?:[A-Z][A-Z0-9_]*_BLOCKED|[A-Z][A-Z0-9_]*_REDACTED)\]$/

const URL_PATTERN =
  /\b(?:https?|ftp|wss?):\/\/[^\s<>"'`]+|\bmailto:[^\s<>"'`]+/gi

const TYPE_ALIASES = new Map(
  Object.entries({
    EMAIL: "EMAIL",
    EMAIL_ADDRESS: "EMAIL",
    EMAILADDRESS: "EMAIL",
    MAIL: "EMAIL",
    PHONE: "PHONE",
    PHONE_NUMBER: "PHONE",
    PHONENUMBER: "PHONE",
    TELEPHONE: "PHONE",
    TEL: "PHONE",
    CREDIT_CARD: "CREDIT_CARD",
    CREDITCARD: "CREDIT_CARD",
    CARD: "CREDIT_CARD",
    IBAN: "IBAN",
    IBAN_CODE: "IBAN",
    IBANCODE: "IBAN",
    IP: "IP_ADDRESS",
    IP_ADDRESS: "IP_ADDRESS",
    IPADDRESS: "IP_ADDRESS",
    IPV4: "IP_ADDRESS",
    IPV6: "IP_ADDRESS",
    PERSON: "PERSON",
    NAME: "PERSON",
    PERSON_NAME: "PERSON",
    EMPLOYEE_NAME: "PERSON",
    LOCATION: "LOCATION",
    GPE: "LOCATION",
    ORGANIZATION: "ORG",
    ORGANISATION: "ORG",
    ORG: "ORG",
    SECRET: "SECRET",
    API_KEY: "SECRET",
    APIKEY: "SECRET",
    CREDENTIAL: "SECRET",
    PASSWORD: "SECRET",
    URL: "URL",
    URI: "URL",
    US_SSN: "US_SSN",
    SSN: "US_SSN",
    US_PASSPORT: "US_PASSPORT",
    MEDICAL_LICENSE: "MEDICAL_LICENSE",
    EMPLOYEE_ID: "EMPLOYEE_ID",
    EMPLOYEEID: "EMPLOYEE_ID",
    EMP_ID: "EMPLOYEE_ID",
    EMP: "EMPLOYEE_ID",
    OPERATOR: "EMPLOYEE_ID",
    OPERATOR_ID: "EMPLOYEE_ID",
    OPERATOR_REF: "EMPLOYEE_ID",
    OP: "EMPLOYEE_ID",
    STAFF: "EMPLOYEE_ID",
    STAFF_ID: "EMPLOYEE_ID",
    SKU: "SKU",
    PRODUCT_SKU: "SKU",
    PARTNER_SKU: "SKU",
    SKU_ID: "SKU",
    BIN: "BIN",
    BIN_ID: "BIN",
    SHELF: "BIN",
    LOCKER: "BIN",
    BAG: "BIN",
    ORDER: "ORDER",
    ORDER_ID: "ORDER",
    ORDER_REF: "ORDER",
    ORDER_REFERENCE: "ORDER",
    PO: "ORDER",
    SITE: "SITE",
    SITE_ID: "SITE",
    TENANT: "TENANT",
    TENANT_ID: "TENANT",
    SHIFT: "SHIFT",
    SHIFT_TIME: "SHIFT",
    SHIFTTIME: "SHIFT",
  }),
)

const TYPE_PRIORITY = new Map(
  Object.entries({
    SECRET: 100,
    EMAIL: 90,
    CREDIT_CARD: 80,
    IBAN: 75,
    US_SSN: 74,
    US_PASSPORT: 73,
    MEDICAL_LICENSE: 72,
    IP_ADDRESS: 70,
    PERSON: 60,
    LOCATION: 55,
    ORG: 55,
    PHONE: 50,
    // Internal-ID family: above PERSON/LOCATION/ORG so a precise recognizer
    // beats a broader NER span over the same range, but below IP_ADDRESS (70)
    // and the secret/email classes (90/100).
    EMPLOYEE_ID: 65,
    SKU: 65,
    ORDER: 65,
    SITE: 65,
    TENANT: 65,
    SHIFT: 65,
    BIN: 65,
  }),
)

const TOKEN_PREFIX = new Map(
  Object.entries({
    EMAIL: "EMAIL",
    PHONE: "PHONE",
    CREDIT_CARD: "CREDIT_CARD",
    IBAN: "IBAN",
    IP_ADDRESS: "IP",
    PERSON: "PERSON",
    LOCATION: "LOCATION",
    ORG: "ORG",
    SECRET: "SECRET",
    US_SSN: "SSN",
    US_PASSPORT: "PASSPORT",
    MEDICAL_LICENSE: "MEDICAL",
    EMPLOYEE_ID: "EMP",
    SKU: "SKU",
    BIN: "BIN",
    ORDER: "ORDER",
    SITE: "SITE",
    TENANT: "TENANT",
    SHIFT: "SHIFT",
    URL: "URL",
  }),
)

export function canonicalEntityType(raw) {
  if (raw === undefined || raw === null) return "PII"
  const key = String(raw).trim().toUpperCase().replace(/[-\s]+/g, "_")
  if (key === "") return "PII"
  return TYPE_ALIASES.get(key) || key
}

/** Reverse of TOKEN_PREFIX for restore-time audit rows (prefix -> entity type). */
const TYPE_FOR_TOKEN_PREFIX = new Map(
  [...TOKEN_PREFIX.entries()].map(([type, prefix]) => [prefix, type]),
)

/**
 * Entity type implied by a minted token's label. Restore paths hold only the
 * vault token, so the audit row's entity_type (and therefore its value_hmac)
 * must be rebuilt from that label.
 */
export function entityTypeForToken(token) {
  const text = String(token ?? "")
  const separator = text.indexOf("_")
  if (separator <= 0) return "PII"
  const prefix = text.slice(0, separator).toUpperCase()
  return TYPE_FOR_TOKEN_PREFIX.get(prefix) ?? canonicalEntityType(prefix)
}

export function tokenPrefixFor(type) {
  const canonical = canonicalEntityType(type)
  const mapped = TOKEN_PREFIX.get(canonical)
  if (mapped) return mapped
  const sanitised = canonical.replace(/[^A-Z0-9]+/g, "_").replace(/^_+|_+$/g, "")
  return sanitised === "" ? "PII" : sanitised
}

function comparedNormalised(type, raw) {
  const value = String(raw ?? "")
    .replace(/\u00a0/g, " ")
    .normalize("NFKC")
    .trim()
    .replace(/\s+/g, " ")
  if (value === "") return ""
  switch (canonicalEntityType(type)) {
    case "EMAIL":
      return value.toLowerCase()
    case "PHONE": {
      const hadPlus = value.trimStart().startsWith("+")
      const digits = value.replace(/\D/g, "")
      return `${hadPlus ? "+" : ""}${digits}`
    }
    case "PERSON":
    case "LOCATION":
    case "ORG":
      return value.toLowerCase()
    case "CREDIT_CARD":
      return value.replace(/[\s-]+/g, "")
    case "IBAN":
      return value.replace(/\s+/g, "").toUpperCase()
    case "IP_ADDRESS":
      return value.replace(/^\[|\]$/g, "").toLowerCase()
    case "SECRET":
      // Secrets are always blocked, never minted. Keep the value opaque.
      return value
    default:
      return value.toUpperCase()
  }
}

export function normaliseValue(type, raw) {
  return comparedNormalised(type, raw)
}

export function createTokenService({ key, scope = "global", isKnownToken } = {}) {
  if (!key || key.length < 16) {
    throw new Error("harness-pii: token key material is missing or too short")
  }
  const scopeValue = String(scope ?? "global")
  const knownToken =
    typeof isKnownToken === "function" ? isKnownToken : undefined
  const tokenFor = (type, raw) => {
    const trimmed = String(raw ?? "").trim()
    if (trimmed === "" || isProtectedPlaceholder(trimmed, knownToken)) return trimmed
    const canonical = canonicalEntityType(type)
    // URLs are never tokenised (span type guards skip them upstream), so a URL
    // lookup returns the input unchanged. Secrets mint normally by default
    // (restorable; the provider sees only the token) — the block posture is
    // decided in applyRedactions, not here.
    if (canonical === "URL") return trimmed
    const normalised = comparedNormalised(canonical, trimmed)
    const digest = createHmac("sha256", key)
      .update(`${scopeValue}\u0000${canonical}\u0000${normalised}`, "utf8")
      .digest("hex")
    return `${tokenPrefixFor(canonical)}_${digest
      .slice(0, TOKEN_HEX_LENGTH)
      .toUpperCase()}`
  }
  const valueHmac = (type, raw) => {
    const canonical = canonicalEntityType(type)
    const normalised = comparedNormalised(canonical, raw)
    return createHmac("sha256", key)
      .update(`audit\u0000${scopeValue}\u0000${canonical}\u0000${normalised}`, "utf8")
      .digest("hex")
  }
  return Object.freeze({
    key,
    scope: scopeValue,
    tokenFor,
    valueHmac,
    isKnownToken: knownToken,
  })
}

/**
 * Shape-only placeholder check (legacy semantics). A hex-token shape counts
 * here regardless of whether the vault knows it, so callers that have no vault
 * membership predicate keep the conservative pass-through.
 */
export function isPlaceholder(value) {
  const trimmed = String(value ?? "").trim()
  return (
    PLACEHOLDER_HEX_ANCHORED.test(trimmed) ||
    PLACEHOLDER_SEQUENCE_ANCHORED.test(trimmed) ||
    PLACEHOLDER_MARKER_ANCHORED.test(trimmed)
  )
}

/**
 * Protected-placeholder check used by the tokenizer.
 *
 * Sequence tokens and block markers are always protected (never re-minted).
 * A hex-token shape is protected only when the vault knows the token, so a real
 * internal ID such as EMP_8FC6ED035FD3 cannot masquerade as a placeholder. When
 * no predicate is supplied, hex-token shapes stay protected (legacy behavior).
 */
export function isProtectedPlaceholder(value, isKnownToken) {
  const trimmed = String(value ?? "").trim()
  if (
    PLACEHOLDER_SEQUENCE_ANCHORED.test(trimmed) ||
    PLACEHOLDER_MARKER_ANCHORED.test(trimmed)
  ) {
    return true
  }
  if (!PLACEHOLDER_HEX_ANCHORED.test(trimmed)) return false
  if (typeof isKnownToken !== "function") return true
  try {
    return isKnownToken(trimmed) === true
  } catch {
    // A failure to inspect membership must not cause a known token to be
    // re-minted; stay conservative.
    return true
  }
}

export function extractTokens(text) {
  const found = new Set()
  const input = String(text ?? "")
  for (const pattern of [TOKEN_PATTERN, SEQUENCE_PATTERN]) {
    pattern.lastIndex = 0
    let match
    while ((match = pattern.exec(input)) !== null) {
      found.add(match[0])
      if (match.index === pattern.lastIndex) pattern.lastIndex += 1
    }
  }
  return [...found]
}

function trimUrlRange(text, start, end) {
  let stop = end
  while (stop > start && /[.,;:!?]/.test(text[stop - 1])) stop -= 1
  // Drop a trailing closing bracket only when the URL does not contain the
  // matching opening bracket itself.
  while (stop > start && /[)\]}]/.test(text[stop - 1])) {
    const char = text[stop - 1]
    const open = char === ")" ? "(" : char === "]" ? "[" : "{"
    const openCount = text.slice(start, stop - 1).split(open).length - 1
    const closeCount = text.slice(start, stop - 1).split(char).length - 1
    if (closeCount >= openCount) stop -= 1
    else break
  }
  return [start, stop]
}

export function urlRanges(text) {
  const input = String(text ?? "")
  const ranges = []
  URL_PATTERN.lastIndex = 0
  let match
  while ((match = URL_PATTERN.exec(input)) !== null) {
    const [start, end] = trimUrlRange(input, match.index, match.index + match[0].length)
    if (end > start) ranges.push([start, end])
    if (match.index === URL_PATTERN.lastIndex) URL_PATTERN.lastIndex += 1
  }
  return ranges
}

export function placeholderRanges(text, isKnownToken) {
  const input = String(text ?? "")
  const ranges = []
  const known = typeof isKnownToken === "function" ? isKnownToken : undefined
  // Hex-token shapes first, so a sequence match cannot claim only the
  // digit-leading prefix of a hex-shaped internal ID (PHONE_5120390B10B1).
  const hexRanges = []
  TOKEN_PATTERN.lastIndex = 0
  let match
  while ((match = TOKEN_PATTERN.exec(input)) !== null) {
    hexRanges.push([match.index, match.index + match[0].length])
    if (match.index === TOKEN_PATTERN.lastIndex) TOKEN_PATTERN.lastIndex += 1
  }
  for (const [start, end] of hexRanges) {
    // A hex-token range is protected only when the vault knows the token;
    // otherwise a real internal ID would slip through as a placeholder.
    let protect = true
    if (known) {
      try {
        protect = known(input.slice(start, end)) === true
      } catch {
        protect = true
      }
    }
    if (protect) ranges.push([start, end])
  }
  for (const pattern of [SEQUENCE_PATTERN, MARKER_PATTERN]) {
    pattern.lastIndex = 0
    while ((match = pattern.exec(input)) !== null) {
      const start = match.index
      const end = start + match[0].length
      if (pattern === SEQUENCE_PATTERN && overlaps(hexRanges, start, end)) {
        // Part of a hex-token shape; the hex rule above decides protection.
      } else {
        ranges.push([start, end])
      }
      if (match.index === pattern.lastIndex) pattern.lastIndex += 1
    }
  }
  return ranges
}

export function protectedRanges(text, isKnownToken) {
  return [...urlRanges(text), ...placeholderRanges(text, isKnownToken)].sort(
    (a, b) => a[0] - b[0] || a[1] - b[1],
  )
}

function overlaps(ranges, start, end) {
  for (const [from, to] of ranges) {
    if (start < to && end > from) return true
  }
  return false
}

export function parseIpv4(value) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(value ?? ""))
  if (!match) return null
  const parts = match.slice(1).map((item) => Number(item))
  if (parts.some((item) => !Number.isFinite(item) || item < 0 || item > 255)) return null
  return parts
}

function isAllowlistedIpv4(parts) {
  const [a, b] = parts
  if (a === 0) return true // unspecified / "this network"
  if (a === 127) return true // loopback 127/8
  if (a === 10) return true // private 10/8
  if (a === 172 && b >= 16 && b <= 31) return true // private 172.16/12
  if (a === 192 && b === 168) return true // private 192.168/16
  if (a === 169 && b === 254) return true // link-local 169.254/16
  return false
}

export function isIpAddress(value) {
  const text = String(value ?? "").trim().replace(/^\[|\]$/g, "")
  if (parseIpv4(text)) return true
  return (
    text === "::" ||
    text === "::1" ||
    /^(?:fc|fd)[0-9a-f]{2}:/i.test(text) ||
    /^fe[89ab][0-9a-f]:/i.test(text) ||
    /^(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}$/i.test(text) ||
    /^(?:[0-9a-f]{1,4}:){1,7}:$/i.test(text) ||
    /^:(?::[0-9a-f]{1,4}){1,7}$/i.test(text) ||
    /^(?:[0-9a-f]{1,4}:){1,7}(?::[0-9a-f]{1,4}){1,7}$/i.test(text) ||
    /^(?:[0-9a-f]{1,4}:){1,7}[0-9a-f]{1,4}$/i.test(text)
  )
}

function matchesIpv4Cidr(value, entry) {
  const slash = entry.indexOf("/")
  if (slash <= 0 || !entry.slice(0, slash).includes(".")) return false
  const network = parseIpv4(entry.slice(0, slash))
  const prefix = Number(entry.slice(slash + 1))
  const address = parseIpv4(value)
  if (!network || !address || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false
  const toInt = (parts) =>
    ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
  return (toInt(address) & mask) === (toInt(network) & mask)
}

function matchesAllowlistEntry(value, entryRaw) {
  const entry = String(entryRaw ?? "").trim().toLowerCase()
  if (entry === "") return false
  if (entry === value) return true
  if (entry.includes("/")) {
    if (matchesIpv4Cidr(value, entry)) return true
    if (entry === "::1/128" && value === "::1") return true
    if (entry === "fc00::/7" && /^(?:fc|fd)[0-9a-f]{2}:/i.test(value)) return true
    if (entry === "fe80::/10" && /^fe[89ab][0-9a-f]:/i.test(value)) return true
    return false
  }
  // Hostname entries (host.docker.internal, localhost).
  return /^[a-z0-9.-]+$/.test(entry) && entry === value
}

export function isAllowlistedIp(value, extraEntries = []) {
  let text = String(value ?? "")
    .trim()
    .toLowerCase()
    .replace(/%.+$/, "")
  const bracketed = /^\[([^\]]+)\](?::\d+)?$/.exec(text)
  if (bracketed) text = bracketed[1]
  if (text === "localhost" || text === "host.docker.internal") return true
  // Strip a trailing port only from IPv4 / hostname forms; an unbracketed IPv6
  // address ends in a group, not in a port.
  if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(text)) text = text.replace(/:\d+$/, "")
  else if (/^[a-z0-9.-]+:\d+$/.test(text) && text.split(":").length === 2) text = text.replace(/:\d+$/, "")
  if (text.startsWith("::ffff:")) text = text.slice("::ffff:".length)
  for (const entry of extraEntries ?? []) {
    if (matchesAllowlistEntry(text, entry)) return true
  }
  const ipv4 = parseIpv4(text)
  if (ipv4) return isAllowlistedIpv4(ipv4)
  if (text === "::" || text === "::1") return true
  if (/^(?:fc|fd)[0-9a-f]{2}:/i.test(text)) return true // fc00::/7 unique-local
  if (/^fe[89ab][0-9a-f]:/i.test(text)) return true // link-local, kept like 169.254/16
  return false
}

function priorityOf(type) {
  return TYPE_PRIORITY.get(canonicalEntityType(type)) ?? 30
}

function normaliseSpan(text, span) {
  if (!span || typeof span !== "object") return null
  let start = Number(span.start)
  let end = Number(span.end)
  if (!Number.isFinite(start) || !Number.isFinite(end)) return null
  if (start < 0 || end > text.length || end <= start) return null
  while (start < end && /\s/.test(text[start])) start += 1
  while (end > start && /\s/.test(text[end - 1])) end -= 1
  if (end <= start) return null
  return {
    start,
    end,
    raw: text.slice(start, end),
    type: canonicalEntityType(span.type ?? span.entity_type ?? span.entity ?? span.type),
    rule: String(span.rule ?? span.recognizer ?? span.pattern ?? "pattern"),
    score: Number.isFinite(Number(span.score)) ? Number(span.score) : 0.5,
  }
}

/**
 * Apply merged spans to text. Already-tokenised values, URLs and block markers
 * are protected from every matcher, so re-redaction is stable.
 */
export function applyRedactions(text, spans, tokenService, options = {}) {
  const input = String(text ?? "")
  const isKnownToken =
    tokenService && typeof tokenService.isKnownToken === "function"
      ? tokenService.isKnownToken
      : undefined
  const placeholders = options.placeholderRanges ?? placeholderRanges(input, isKnownToken)
  const urls = options.urlRanges ?? urlRanges(input)
  const candidates = []
  for (const item of spans ?? []) {
    const span = normaliseSpan(input, item)
    if (!span) continue
    if (isProtectedPlaceholder(span.raw, isKnownToken)) continue
    // URLs are never tokenised, but a secret embedded in a URL query is still a
    // secret incident: allow SECRET spans through the URL guard.
    if (overlaps(placeholders, span.start, span.end)) continue
    if (span.type !== "SECRET" && overlaps(urls, span.start, span.end)) continue
    if (span.type === "URL") continue
    candidates.push(span)
  }
  candidates.sort(
    (a, b) =>
      priorityOf(b.type) - priorityOf(a.type) ||
      b.end - b.start - (a.end - a.start) ||
      a.start - b.start,
  )
  const accepted = []
  for (const candidate of candidates) {
    if (accepted.some((item) => candidate.start < item.end && candidate.end > item.start)) continue
    accepted.push(candidate)
  }
  accepted.sort((a, b) => b.start - a.start)
  let output = input
  const decisions = []
  for (const span of accepted) {
    let replacement = null
    let token = null
    let decision = "keep"
    // No block decision exists: every detected value that reaches this point
    // mints a token and a vault entry, so it is restorable at every output
    // seam. Secrets and public IPs included — the provider only ever receives
    // token bytes either way. The two "keep" cases below pass deliberately raw:
    // allowlisted hosts/private IPs (operator-facing infrastructure, prompt
    // cache stability) and protected placeholders. Legacy [*_BLOCKED] markers
    // from older deployments are placeholder-protected, never re-minted, and
    // never vaulted; nothing produces them anymore.
    if (span.type === "IP_ADDRESS" || span.type === "IP") {
      if (isAllowlistedIp(span.raw, options.ipAllowlist)) {
        decision = "keep"
        replacement = null
      } else {
        token = tokenService.tokenFor(span.type, span.raw)
        replacement = token !== span.raw ? token : null
        decision = token !== span.raw ? "tokenize" : "keep"
      }
    } else {
      token = tokenService.tokenFor(span.type, span.raw)
      if (token !== span.raw) {
        replacement = token
        decision = "tokenize"
      }
    }
    if (replacement !== null && replacement !== span.raw) {
      output = `${output.slice(0, span.start)}${replacement}${output.slice(span.end)}`
    }
    decisions.push({
      entity_type: span.type,
      token,
      decision,
      rule: span.rule,
      score: span.score,
      raw: span.raw,
      start: span.start,
      end: span.end,
      replacement,
    })
  }
  decisions.sort((a, b) => a.start - b.start)
  return { text: output, decisions }
}
