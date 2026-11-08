#!/usr/bin/env node
/**
 * Synthetic PII fixture evaluator (offline by default).
 *
 * Purpose
 *   Gate the two tiers of the Presidio redaction plan on committed fixtures:
 *     pattern  email / phone / credit-card / IBAN / public IP / secret /
 *              internal IDs (EMP, OP, SKU, ORDER, BIN, SITE, TENANT)
 *     ner      PERSON / ORGANIZATION names
 *   Pattern precision >= 0.95 and recall >= 0.90 are enforced by default.
 *   The pattern tier is scored by the embedded pattern engine only; analyzer
 *   pattern recognizers are a separate production layer and are not mixed into
 *   this gate (their false positives are over-redaction, not pattern-engine
 *   failures). PERSON/ORGANIZATION recall is a Presidio-NER gate and is
 *   enforced only when --analyzer-url is supplied: the analyzer contributes
 *   NER spans only, scored against the NER tier. Offline the embedded pattern
 *   engine has no NER, so the tier is reported as unmeasured instead of
 *   scoring a synthetic gazetteer against itself.
 *
 *   The corpus also contains negatives: code identifiers, TYPE_<12hex>
 *   placeholders, allowlisted private IPs (10/172.16/192.168), common-word
 *   names, dates/times/counts, invalid Luhn cards and non-email text. Any
 *   detection on a negative case is a false positive.
 *
 * Modes
 *   The script asserts the runtime contract without a daemon:
 *     off      returns the text untouched and never calls the analyzer
 *     shadow   audits both seams (session.context + http.request) but returns
 *              the original text
 *     enforce  replaces detections with TYPE_<12 uppercase hex> tokens
 *   A second-chance check tokenises a synthetic leak that bypassed the primary
 *   seam and proves the proxied call still succeeds. An unreachable analyzer
 *   must fail a new prompt in enforce and must not fail in shadow/off.
 *
 * Usage
 *   node scratch/pii-eval/eval.mjs
 *   node scratch/pii-eval/eval.mjs --detector seed/pii-plugin/detect.js
 *   node scratch/pii-eval/eval.mjs --analyzer-url http://127.0.0.1:8765
 *   node scratch/pii-eval/eval.mjs --min-pattern-precision 0.95 \
 *     --min-pattern-recall 0.90 --min-person-recall 0.60
 *
 * Exit codes
 *   0  all offline gates pass (and the live sidecar, when requested, is sane)
 *   1  fixture/config/threshold/mode failure
 *
 * No network is required. The optional --analyzer-url block is the only code
 * that talks to the sidecar; without it those checks print SKIP. When a
 * sidecar answers, the block is required (not advisory): it replays the
 * production request contract using the plugin's own analyze() client and
 * ad-hoc builder, including ad_hoc_recognizers, so a request shape that
 * real sessions send can never again pass the gate untested.
 */

import { readFile, stat } from 'node:fs/promises'
import { createHmac } from 'node:crypto'
import { createRequire } from 'node:module'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(HERE, '..', '..')
const CASES_PATH = path.join(HERE, 'cases.json')
const DEFAULT_DETECTOR = path.join(REPO_ROOT, 'seed', 'pii-plugin', 'detect.js')
const DEFAULT_PATTERN_ENGINE = path.join(REPO_ROOT, 'seed', 'pii-plugin', 'patterns.ts')

const TOKEN_RE = /^[A-Z][A-Z0-9_]{0,20}_[0-9A-F]{12}$/
const PLACEHOLDER_RE = /\b(?:EMPLOYEE_ID|CREDIT_CARD|IP_ADDRESS|ORGANIZATION|EMAIL|PHONE|SECRET|PERSON|SKU|ORDER|BIN|SITE|TENANT|EMP|ORG|OP|IBAN|SHIFT)_(?:[0-9a-fA-F]{12}|\d{3,})\b/g

const TYPE_ALIASES = new Map(
  Object.entries({
    EMAIL: 'EMAIL',
    EMAIL_ADDRESS: 'EMAIL',
    EMAILADDRESS: 'EMAIL',
    MAIL: 'EMAIL',
    PHONE: 'PHONE',
    PHONE_NUMBER: 'PHONE',
    PHONENUMBER: 'PHONE',
    TEL: 'PHONE',
    TELEPHONE: 'PHONE',
    CREDIT_CARD: 'CREDIT_CARD',
    CREDITCARD: 'CREDIT_CARD',
    CARD: 'CREDIT_CARD',
    CARD_NUMBER: 'CREDIT_CARD',
    IBAN: 'IBAN',
    IBAN_CODE: 'IBAN',
    IBANCODE: 'IBAN',
    IP: 'IP_ADDRESS',
    IP_ADDRESS: 'IP_ADDRESS',
    IPADDRESS: 'IP_ADDRESS',
    SECRET: 'SECRET',
    API_KEY: 'SECRET',
    APIKEY: 'SECRET',
    AWS_KEY: 'SECRET',
    AWS_ACCESS_KEY: 'SECRET',
    TOKEN: 'SECRET',
    CREDENTIAL: 'SECRET',
    EMPLOYEE_ID: 'EMPLOYEE_ID',
    EMPLOYEEID: 'EMPLOYEE_ID',
    EMPLOYEE: 'EMPLOYEE_ID',
    EMP: 'EMPLOYEE_ID',
    EMP_ID: 'EMPLOYEE_ID',
    OPERATOR: 'EMPLOYEE_ID',
    OPERATOR_ID: 'EMPLOYEE_ID',
    OP: 'EMPLOYEE_ID',
    STAFF: 'EMPLOYEE_ID',
    STAFF_ID: 'EMPLOYEE_ID',
    SKU: 'SKU',
    PRODUCT_SKU: 'SKU',
    PARTNER_SKU: 'SKU',
    SKU_ID: 'SKU',
    ORDER: 'ORDER',
    ORDER_ID: 'ORDER',
    ORDER_REF: 'ORDER',
    ORDER_REFERENCE: 'ORDER',
    PO: 'ORDER',
    BIN: 'BIN',
    BIN_ID: 'BIN',
    LOCATION: 'BIN',
    LOCATION_ID: 'BIN',
    SHELF: 'BIN',
    LOCKER: 'BIN',
    BAG: 'BIN',
    SITE: 'SITE',
    SITE_ID: 'SITE',
    TENANT: 'TENANT',
    TENANT_ID: 'TENANT',
    PERSON: 'PERSON',
    PER: 'PERSON',
    NAME: 'PERSON',
    PERSON_NAME: 'PERSON',
    EMPLOYEE_NAME: 'PERSON',
    ORGANIZATION: 'ORGANIZATION',
    ORG: 'ORGANIZATION',
    ORGANISATION: 'ORGANIZATION'
  })
)

const TOKEN_TYPES = {
  EMAIL: 'EMAIL',
  PHONE: 'PHONE',
  CREDIT_CARD: 'CREDIT_CARD',
  IBAN: 'IBAN',
  IP_ADDRESS: 'IP_ADDRESS',
  SECRET: 'SECRET',
  EMPLOYEE_ID: 'EMP',
  SKU: 'SKU',
  ORDER: 'ORDER',
  BIN: 'BIN',
  SITE: 'SITE',
  TENANT: 'TENANT',
  PERSON: 'PERSON',
  ORGANIZATION: 'ORG'
}

const SYNTHETIC_PERSONS = ['Jana Kowalska', 'Jürgen Müller', 'Anna Wolf', 'Hans Mueller']
const SYNTHETIC_ORGS = ['Acme Logistics GmbH', 'Nordic Freight AB']

/** NER types only: the pattern tier is scored by the embedded engine. */
const ANALYZER_NER_TYPES = new Set(['PERSON', 'ORGANIZATION', 'LOCATION'])
const ANALYZER_NER_ENTITIES = ['PERSON', 'LOCATION', 'ORGANIZATION']

/** Same entity list the production plugin sends to /analyze. */
const ANALYZER_ENTITIES = [
  'EMAIL_ADDRESS',
  'PHONE_NUMBER',
  'CREDIT_CARD',
  'IBAN_CODE',
  'IP_ADDRESS',
  'PERSON',
  'LOCATION',
  'ORGANIZATION',
  'EMP',
  'OP',
  'SKU',
  'ORDER',
  'BIN'
]

function fail(message) {
  console.error(`pii-eval: ${message}`)
  process.exit(1)
}

function option(name) {
  const index = process.argv.indexOf(name)
  if (index === -1) return undefined
  const value = process.argv[index + 1]
  if (value === undefined || value.startsWith('--')) fail(`${name} requires a value`)
  return value
}

function numericOption(name, fallback) {
  const raw = option(name)
  if (raw === undefined) return fallback
  const value = Number(raw)
  if (!Number.isFinite(value) || value < 0 || value > 1) fail(`${name} expects a number between 0 and 1`)
  return value
}

function canonicalType(raw) {
  if (raw === undefined || raw === null || raw === '') return null
  const key = String(raw).trim().toUpperCase().replace(/[-\s]+/g, '_')
  return TYPE_ALIASES.get(key) || key
}

function normalizeValue(type, raw) {
  let value = String(raw ?? '')
    .replace(/\u00a0/g, ' ')
    .trim()
    .replace(/^["'`([{<]+/, '')
    .replace(/["'`)\]}>,;:.!?]+$/, '')
  if (!value) return ''
  if (type === 'PHONE') return '+' + value.replace(/\D/g, '')
  if (type === 'EMAIL') return value.toLowerCase()
  if (type === 'PERSON' || type === 'ORGANIZATION' || type === 'SITE' || type === 'TENANT') {
    return value.toLowerCase().replace(/\s+/g, ' ')
  }
  if (type === 'CREDIT_CARD' || type === 'IBAN') return value.replace(/[\s-]/g, '').toUpperCase()
  if (type === 'IP_ADDRESS') return value.toLowerCase()
  if (type === 'SECRET') return value
  return value.toUpperCase().replace(/\s+/g, ' ')
}

function identityKey(type, normalizedValue) {
  return type + '\u0000' + normalizedValue
}

async function loadCases() {
  let parsed
  try {
    parsed = JSON.parse(await readFile(CASES_PATH, 'utf8'))
  } catch (error) {
    fail(`cannot read ${CASES_PATH}: ${error.message}`)
  }
  const cases = parsed.cases
  if (!Array.isArray(cases) || cases.length === 0) fail(`${CASES_PATH} has no cases array`)
  for (const item of cases) {
    if (!item || typeof item.id !== 'string' || typeof item.text !== 'string') {
      fail(`${CASES_PATH}: every case needs a string id and text`)
    }
    if (!Array.isArray(item.expected)) fail(`${CASES_PATH}: case ${item.id} needs an expected array`)
  }
  return { meta: parsed, cases }
}

function dedupeExpected(testCase) {
  const seen = new Map()
  for (const item of testCase.expected) {
    const type = canonicalType(item.type)
    if (!type) fail(`case ${testCase.id}: expected entry without a type`)
    const normalized = normalizeValue(type, item.value)
    if (!normalized) fail(`case ${testCase.id}: expected entry without a value`)
    const key = identityKey(type, normalized)
    if (!seen.has(key)) {
      seen.set(key, {
        caseId: testCase.id,
        type,
        value: item.value,
        normalized,
        key,
        tier: item.tier === 'ner' ? 'ner' : 'pattern'
      })
    }
  }
  return [...seen.values()]
}

// --- reference recognizers (offline) --------------------------------------

function placeholderRanges(text) {
  const ranges = []
  PLACEHOLDER_RE.lastIndex = 0
  let match
  while ((match = PLACEHOLDER_RE.exec(text)) !== null) {
    ranges.push([match.index, match.index + match[0].length])
  }
  return ranges
}

function overlaps(ranges, start, end) {
  return ranges.some(([left, right]) => start < right && end > left)
}

function ipToInt(ip) {
  const parts = ip.split('.')
  if (parts.length !== 4) return null
  let value = 0
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null
    const octet = Number(part)
    if (octet > 255) return null
    value = value * 256 + octet
  }
  return value
}

function ipInCidr(ip, cidr) {
  const [base, bitsRaw] = cidr.split('/')
  const bits = Number(bitsRaw)
  const address = ipToInt(ip)
  const network = ipToInt(base)
  if (address === null || network === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false
  if (bits === 0) return true
  const mask = (0xffffffff << (32 - bits)) >>> 0
  return (address & mask) === (network & mask)
}

function ipAllowed(ip, allowlist) {
  for (const entry of allowlist) {
    if (entry === ip) return true
    if (entry.includes('/') && ipInCidr(ip, entry)) return true
    if (!entry.includes('/') && !/^\d/.test(entry) && entry === ip) return true
  }
  return false
}

function luhnValid(digits) {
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

function ibanValid(raw) {
  const compact = raw.replace(/\s/g, '').toUpperCase()
  if (compact.length < 15 || compact.length > 34) return false
  const rearranged = compact.slice(4) + compact.slice(0, 4)
  let digits = ''
  for (const character of rearranged) {
    if (/[A-Z]/.test(character)) digits += String(character.charCodeAt(0) - 55)
    else if (/[0-9]/.test(character)) digits += character
    else return false
  }
  let remainder = 0
  for (const digit of digits) remainder = (remainder * 10 + Number(digit)) % 97
  return remainder === 1
}

function referenceDetect(text, opts = {}) {
  const spans = []
  const add = (type, value, start, end) => {
    if (start < 0 || end <= start) return
    if (overlaps(placeholderRanges(text), start, end)) return
    spans.push({ type, value, start, end })
  }

  const scan = (regex, type, mapValue = (value) => value) => {
    regex.lastIndex = 0
    let match
    while ((match = regex.exec(text)) !== null) {
      const value = mapValue(match[0])
      if (value) add(type, value, match.index, match.index + match[0].length)
    }
  }

  // IBANs first so their 4-digit groups cannot be mistaken for card numbers.
  const ibanRanges = []
  scan(/\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,2})?\b/g, 'IBAN', (value) => {
    if (!ibanValid(value)) return ''
    return value
  })
  for (const span of spans) {
    if (span.type === 'IBAN') ibanRanges.push([span.start, span.end])
  }

  const cardRegex = /(?<![A-Za-z0-9])(?:\d{4}[ -]){3}\d{4}(?![A-Za-z0-9])|(?<![A-Za-z0-9])\d{13,19}(?![A-Za-z0-9])/g
  let cardMatch
  while ((cardMatch = cardRegex.exec(text)) !== null) {
    const start = cardMatch.index
    const end = start + cardMatch[0].length
    if (overlaps(ibanRanges, start, end)) continue
    const digits = cardMatch[0].replace(/\D/g, '')
    if (digits.length >= 13 && digits.length <= 19 && luhnValid(digits)) {
      add('CREDIT_CARD', cardMatch[0], start, end)
    }
  }

  scan(/(?<![\w+])\+\d{1,3}(?:[\s.-]?\d{2,4}){2,4}(?!\d)/g, 'PHONE', (value) => {
    const digits = value.replace(/\D/g, '')
    return digits.length >= 7 && digits.length <= 15 ? value : ''
  })
  scan(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, 'EMAIL')

  const ipRegex = /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])/g
  let ipMatch
  while ((ipMatch = ipRegex.exec(text)) !== null) {
    const value = ipMatch[0]
    if (ipToInt(value) === null) continue
    if (ipAllowed(value, opts.ipAllowlist || [])) continue
    add('IP_ADDRESS', value, ipMatch.index, ipMatch.index + value.length)
  }

  scan(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, 'SECRET')
  scan(/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, 'SECRET')
  scan(/\bsk_(?:live|test)_[A-Za-z0-9]{10,}\b/g, 'SECRET')
  scan(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, 'SECRET')

  scan(/\bEMP[-_ ]?\d{3,6}\b/gi, 'EMPLOYEE_ID')
  scan(/\bop[-_ ]?\d{2,6}\b/gi, 'EMPLOYEE_ID')
  scan(/\b(?:[A-Z][A-Z0-9]{1,7}[-_])?SKU[-_ ]?\d{3,8}\b/gi, 'SKU')
  scan(/\bORDER[-_ ]?(?:\d{4}[-_])?\d{3,8}\b/gi, 'ORDER')
  scan(/\bL-\d{2,3}\b/g, 'BIN')
  scan(/\bBIN[-_ ]?[A-Z]?\d{1,4}\b/gi, 'BIN')
  scan(/\bSITE-[A-Z]{2,4}-\d{2,3}\b/g, 'SITE')
  scan(/\bTENANT-[A-Z0-9]{2,16}\b/g, 'TENANT')

  const lower = text.toLowerCase()
  for (const organization of SYNTHETIC_ORGS) {
    const start = lower.indexOf(organization.toLowerCase())
    if (start !== -1) add('ORGANIZATION', text.slice(start, start + organization.length), start, start + organization.length)
  }
  for (const person of SYNTHETIC_PERSONS) {
    const start = lower.indexOf(person.toLowerCase())
    if (start !== -1) add('PERSON', text.slice(start, start + person.length), start, start + person.length)
  }

  return dedupeSpans(spans)
}

function dedupeSpans(spans) {
  // Longer spans win on overlap: a recognizer may emit both the full phone
  // `+48 601 234 567` and a substring, or a 16-digit card group inside an
  // IBAN. Suppressing the overlap keeps precision about the real entity, not
  // about recognizer internals.
  const ordered = spans
    .filter((span) => span && typeof span.start === 'number' && typeof span.end === 'number')
    .sort((left, right) => (right.end - right.start) - (left.end - left.start) || left.start - right.start)
  const kept = []
  const seen = new Map()
  for (const span of ordered) {
    if (kept.some((other) => span.start < other.end && span.end > other.start)) continue
    const type = canonicalType(span.type)
    if (!type) continue
    const key = identityKey(type, normalizeValue(type, span.value))
    if (seen.has(key)) continue
    const next = { ...span, type }
    seen.set(key, next)
    kept.push(next)
  }
  return kept
}

// --- external detector adapter --------------------------------------------

async function loadDetector(detectorPath) {
  let details
  try {
    details = await stat(detectorPath)
  } catch (error) {
    if (error.code === 'ENOENT') return { status: 'missing', path: detectorPath }
    return { status: 'error', path: detectorPath, error: error.message }
  }
  if (!details.isFile()) return { status: 'missing', path: detectorPath }

  let loaded
  try {
    loaded = await import(pathToFileURL(detectorPath).href)
  } catch (importError) {
    try {
      const require = createRequire(import.meta.url)
      loaded = require(detectorPath)
    } catch (requireError) {
      return { status: 'error', path: detectorPath, error: `${importError.message}; ${requireError.message}` }
    }
  }

  // Lane B's in-repo engine exposes scan(text, compiledEngine) + fallbackEngine()
  // rather than a single detect(). Wrap it so the committed corpus scores the
  // real embedded recognizers instead of the eval's reference implementation.
  if (typeof loaded?.scan === 'function' && typeof loaded?.fallbackEngine === 'function') {
    let engine
    return {
      status: 'ok',
      path: detectorPath,
      kind: 'pattern-engine',
      detect: (text) => {
        if (!engine) engine = loaded.fallbackEngine()
        return loaded.scan(text, engine)
      }
    }
  }

  const candidates = [
    loaded?.analyze,
    loaded?.detect,
    loaded?.detectSpans,
    loaded?.default?.analyze,
    loaded?.default?.detect,
    typeof loaded?.default === 'function' ? loaded.default : undefined
  ]
  const fn = candidates.find((candidate) => typeof candidate === 'function')
  if (!fn) return { status: 'invalid', path: detectorPath, exports: Object.keys(loaded || {}) }
  return { status: 'ok', path: detectorPath, fn }
}

function extractItems(output) {
  if (!output) return []
  if (Array.isArray(output)) return output
  if (typeof output !== 'object') return []
  for (const key of ['spans', 'entities', 'detections', 'matches', 'results', 'findings']) {
    if (Array.isArray(output[key])) return output[key]
  }
  return []
}

function normalizeExternal(output, text) {
  const spans = []
  for (const item of extractItems(output)) {
    if (!item || typeof item !== 'object') continue
    const type = canonicalType(
      item.type ?? item.entity_type ?? item.entityType ?? item.kind ?? item.label ?? item.category
    )
    if (!type) continue
    let start = item.start ?? item.begin ?? item.offset ?? item.index
    let end = item.end ?? item.finish ?? item.stop
    if (Array.isArray(item.span)) [start, end] = item.span
    if (Array.isArray(item.range)) [start, end] = item.range
    let value = item.value ?? item.text ?? item.match ?? item.entity ?? item.original
    if (value === undefined && typeof start === 'number') {
      value = text.slice(start, typeof end === 'number' ? end : undefined)
    }
    if (value === undefined || value === null || value === '') continue
    if (typeof start !== 'number' || typeof end !== 'number') {
      const found = text.indexOf(String(value))
      if (found === -1) continue
      start = found
      end = found + String(value).length
    }
    spans.push({ type, value: String(value), start, end })
  }
  return dedupeSpans(spans)
}

async function makeDetector(detector) {
  if (detector.status !== 'ok') {
    return {
      label: 'REFERENCE (offline; external detector absent)',
      detect: (text, opts) => Promise.resolve(referenceDetect(text, opts))
    }
  }
  if (detector.kind === 'pattern-engine') {
    return {
      label: `${detector.path} (embedded pattern engine)`,
      detect: async (text) => normalizeExternal(detector.detect(text), text)
    }
  }
  return {
    label: detector.path,
    detect: async (text, opts) => normalizeExternal(await detector.fn(text, opts), text)
  }
}

// --- tokenisation / modes --------------------------------------------------

function tokenType(type) {
  return TOKEN_TYPES[type] || type
}

function tokenFor(type, value, opts) {
  const key = opts.key || 'pii-eval-synthetic-key'
  const scope = opts.scope || 'tenant=TENANT-ACME;site=SITE-WRO-01'
  const digest = createHmac('sha256', key)
    .update(`${scope}\u0000${tokenType(type)}\u0000${normalizeValue(type, value)}`)
    .digest('hex')
    .slice(0, 12)
    .toUpperCase()
  return `${tokenType(type)}_${digest}`
}

function replaceSpans(text, spans, opts) {
  const ordered = [...spans].sort((left, right) => right.start - left.start)
  let output = text
  for (const span of ordered) {
    output = output.slice(0, span.start) + tokenFor(span.type, span.value, opts) + output.slice(span.end)
  }
  return { text: output, tokens: ordered.slice().reverse().map((span) => tokenFor(span.type, span.value, opts)) }
}

async function guardPrompt(text, opts) {
  if (opts.mode === 'off') return { text, replaced: false, audits: [] }
  let spans
  if (opts.analyzer) {
    try {
      spans = normalizeExternal(await opts.analyzer(text), text)
    } catch (error) {
      if (opts.mode === 'shadow') {
        return {
          text,
          replaced: false,
          audits: [
            { seam: 'session.context', decision: 'audit-only', analyzer: 'unavailable', error: error.message },
            { seam: 'http.request', decision: 'audit-only', analyzer: 'unavailable', error: error.message }
          ]
        }
      }
      const failure = new Error('PII_ANALYZER_UNAVAILABLE')
      failure.cause = error
      throw failure
    }
  } else {
    spans = await opts.detect(text, opts)
  }
  if (opts.mode === 'shadow') {
    return {
      text,
      replaced: false,
      audits: [
        { seam: 'session.context', decision: 'would-tokenise', replacements: spans.length },
        { seam: 'http.request', decision: 'would-tokenise', replacements: spans.length }
      ]
    }
  }
  const result = replaceSpans(text, spans, opts)
  return {
    text: result.text,
    replaced: spans.length > 0,
    tokens: result.tokens,
    audits: [
      { seam: 'session.context', decision: 'tokenised', replacements: spans.length },
      { seam: 'http.request', decision: 'tokenised', replacements: spans.length }
    ]
  }
}

function secondChanceTokenize(text, opts) {
  if (opts.mode === 'off') return { ok: true, text, tokens: [], seam: 'disabled' }
  const spans = referenceDetect(text, opts)
  if (spans.length === 0) return { ok: true, text, tokens: [], seam: opts.seam || 'http.request' }
  const result = replaceSpans(text, spans, opts)
  return { ok: true, text: result.text, tokens: result.tokens, seam: opts.seam || 'http.request' }
}

// --- scoring ---------------------------------------------------------------

function divide(numerator, denominator) {
  return denominator === 0 ? 0 : numerator / denominator
}

function prf(tp, fp, fn) {
  const precision = divide(tp, tp + fp)
  const recall = divide(tp, tp + fn)
  return { tp, fp, fn, precision, recall }
}

async function score(detector, cases, meta) {
  const patternMisses = []
  const falsePositives = []
  const personMisses = []
  let patternTp = 0
  let patternFp = 0
  let patternFn = 0
  let nerFp = 0
  let personTp = 0
  let personTotal = 0
  const NER_TYPES = new Set(['PERSON', 'ORGANIZATION', 'LOCATION'])
  const typeStats = new Map()

  for (const testCase of cases) {
    const expected = dedupeExpected(testCase)
    const allowlist = meta.allowlists?.private_ips || []
    const rawDetections = await detector.detect(testCase.text, {
      caseId: testCase.id,
      category: testCase.category,
      ipAllowlist: allowlist
    })
    const detections = dedupeSpans(rawDetections).filter(
      (span) => !(span.type === 'IP_ADDRESS' && ipAllowed(span.value, allowlist))
    )
    const remaining = new Map(expected.map((item) => [item.key, item]))
    for (const detection of detections) {
      const stat = typeStats.get(detection.type) || { tp: 0, fp: 0, fn: 0 }
      const key = identityKey(detection.type, normalizeValue(detection.type, detection.value))
      if (remaining.has(key)) {
        const item = remaining.get(key)
        remaining.delete(key)
        stat.tp += 1
        if (item.tier === 'pattern') patternTp += 1
        if (item.type === 'PERSON') personTp += 1
      } else {
        // NER false positives are reported separately: the pattern-tier gate
        // must measure the pattern recognizers, not spaCy's common-word noise.
        if (NER_TYPES.has(detection.type)) {
          nerFp += 1
        } else {
          patternFp += 1
        }
        stat.fp += 1
        falsePositives.push({ caseId: testCase.id, type: detection.type, value: detection.value })
      }
      typeStats.set(detection.type, stat)
    }
    for (const item of remaining.values()) {
      const stat = typeStats.get(item.type) || { tp: 0, fp: 0, fn: 0 }
      stat.fn += 1
      typeStats.set(item.type, stat)
      if (item.tier === 'pattern') {
        patternFn += 1
        patternMisses.push({ caseId: testCase.id, type: item.type, value: item.value })
      }
      if (item.type === 'PERSON') personMisses.push({ caseId: testCase.id, value: item.value })
    }
    for (const item of expected) {
      if (item.type === 'PERSON') personTotal += 1
    }
  }

  return {
    pattern: prf(patternTp, patternFp, patternFn),
    person: { tp: personTp, total: personTotal, recall: divide(personTp, personTotal) },
    patternMisses,
    personMisses,
    falsePositives,
    nerFp,
    typeStats
  }
}

// --- daemon-dependent checks ----------------------------------------------

async function sidecarAnalyze(url, text, entities) {
  const response = await fetch(`${url.replace(/\/$/, '')}/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text, language: 'en', entities }),
    signal: AbortSignal.timeout(10000)
  })
  if (!response.ok) throw new Error(`analyzer HTTP ${response.status}`)
  return response.json()
}

async function liveSidecarChecks(url, meta, requireAnalyzer, pluginDir) {
  console.log('')
  console.log('SIDECAR (live, optional)')
  let health
  try {
    health = await fetch(`${url.replace(/\/$/, '')}/health`, { signal: AbortSignal.timeout(2000) })
  } catch (error) {
    const note = `no analyzer at ${url} (${error.message})`
    if (requireAnalyzer) fail(`${note}; --require-analyzer was set`)
    console.log(`  SKIP: ${note}; start the Lane A sidecar to run these checks`)
    return
  }
  if (!health.ok) {
    if (requireAnalyzer) fail(`analyzer health HTTP ${health.status}`)
    console.log(`  SKIP: analyzer health HTTP ${health.status}`)
    return
  }
  console.log(`  health ok at ${url}`)

  const patternCase = meta.cases.find((item) => item.id === 'pattern-contact-row')
  const nerCase = meta.cases.find((item) => item.id === 'ner-person-org')
  let patternSpans = []
  let nerSpans = []
  try {
    patternSpans = normalizeExternal(
      await sidecarAnalyze(url, patternCase.text, ['EMAIL_ADDRESS', 'PHONE_NUMBER', 'EMP', 'SKU', 'PERSON']),
      patternCase.text
    )
    nerSpans = normalizeExternal(
      await sidecarAnalyze(url, nerCase.text, ['PERSON', 'ORGANIZATION']),
      nerCase.text
    )
  } catch (error) {
    fail(`sidecar analyze failed: ${error.message}`)
  }
  const types = new Set([...patternSpans, ...nerSpans].map((span) => span.type))
  if (!types.has('EMAIL')) fail('sidecar did not return an EMAIL span for pattern-contact-row')
  if (!types.has('PERSON') && !types.has('ORGANIZATION')) {
    fail('sidecar did not return a PERSON/ORGANIZATION span; NER tier is not wired')
  }
  console.log(`  analyzer types observed: ${[...types].sort().join(', ')}`)

  // Contract replay (required): the request above exercises the server
  // registry path, but production traffic carries ad_hoc_recognizers built by
  // the plugin — a whole request surface the probe never touched, which once
  // hid a shape bug that 400'd every real session. Replay the production
  // contract byte-for-byte using the plugin's own client and ad-hoc builder,
  // and assert an entity only the ad-hoc path can produce: SITE and TENANT
  // exist solely in the embedded engine, so a SITE span proves the ad-hoc
  // recognizers compiled and ran inside the sidecar.
  try {
    // The plugin modules live next to the detector the offline tier scored
    // (in-container that is /opt/harness/pii-plugin, on the host it is
    // seed/pii-plugin) — never REPO_ROOT-joined, which is wrong when the
    // eval runs from a copied fixture dir.
    const pluginRoot =
      pluginDir || path.join(REPO_ROOT, 'seed', 'pii-plugin')
    const clientUrl = pathToFileURL(path.join(pluginRoot, 'analyze-client.ts')).href
    const patternsUrl = pathToFileURL(path.join(pluginRoot, 'patterns.ts')).href
    const pluginClient = await import(clientUrl)
    const pluginPatterns = await import(patternsUrl)
    if (typeof pluginClient.analyze !== 'function') fail('plugin analyze() not importable for contract replay')
    const synced = await pluginPatterns.loadPatternEngine({ url, timeoutMs: 3000 })
    const engine = synced?.engine ?? pluginPatterns.fallbackEngine()
    const replayed = await pluginClient.analyze(patternCase.text, {
      url,
      entities: ['EMAIL_ADDRESS', 'SITE', 'TENANT', 'EMP'],
      adHocRecognizers: pluginPatterns.adHocRecognizers(engine),
      timeoutMs: 10000,
    })
    const replayedTypes = new Set(
      normalizeExternal(replayed, patternCase.text).map((span) => span.type)
    )
    if (!replayedTypes.has('EMAIL')) fail('contract replay: no EMAIL span (registry path broken)')
    if (!replayedTypes.has('SITE') && !replayedTypes.has('TENANT')) {
      fail('contract replay: no SITE/TENANT span (ad-hoc path did not run)')
    }
    console.log(`  contract replay types observed: ${[...replayedTypes].sort().join(', ')}`)
  } catch (error) {
    fail(`contract replay failed: ${error.message}`)
  }

  // Stopping the daemon is an operator/docker action, not something an eval
  // script should do. The same failure is asserted deterministically offline.
  console.log('  SKIP: live fail-closed (analyser stop is destructive; covered offline)')
  console.log('  SKIP: live second-chance tokenisation (plugin-side seam; covered offline)')
}

function assert(condition, message) {
  if (!condition) fail(message)
}

async function offlineContractChecks(meta, pluginDir) {
  const key = 'pii-eval-synthetic-key'
  const keyAlt = 'pii-eval-synthetic-key-2'
  const leak = 'leak: ana.kowalska@example.com card 4111 1111 1111 1111'

  // off disables everything and never calls the analyzer.
  let analyzerCalls = 0
  const off = await guardPrompt(leak, {
    mode: 'off',
    analyzer: async () => {
      analyzerCalls += 1
      return []
    }
  })
  assert(off.text === leak && off.replaced === false && off.audits.length === 0, 'off mode changed the text or audited')
  assert(analyzerCalls === 0, 'off mode called the analyzer')

  // shadow audits both seams without replacing.
  const shadow = await guardPrompt(leak, { mode: 'shadow', detect: referenceDetect, ipAllowlist: meta.allowlists.private_ips })
  assert(shadow.text === leak && shadow.replaced === false, 'shadow mode replaced text')
  assert(shadow.audits.length === 2, 'shadow mode did not audit both seams')
  assert(
    shadow.audits.some((item) => item.seam === 'session.context') &&
      shadow.audits.some((item) => item.seam === 'http.request'),
    'shadow audit seams are wrong'
  )
  assert(shadow.audits.every((item) => item.replacements > 0), 'shadow audit did not see the synthetic leak')

  // enforce tokenises the same leak.
  const enforced = await guardPrompt(leak, { mode: 'enforce', detect: referenceDetect, ipAllowlist: meta.allowlists.private_ips, key })
  assert(enforced.replaced === true, 'enforce mode did not replace the synthetic leak')
  assert(!enforced.text.includes('ana.kowalska@example.com'), 'enforce mode leaked the raw email')
  assert(!enforced.text.includes('4111 1111 1111 1111'), 'enforce mode leaked the raw card')
  assert(enforced.tokens.length >= 2 && enforced.tokens.every((token) => TOKEN_RE.test(token)), 'enforce tokens have a bad shape')

  // Second chance: a leak that bypassed the primary seam is tokenised at the
  // body seam and the call still succeeds.
  const primary = { replaced: false, text: leak }
  const second = secondChanceTokenize(primary.text, {
    mode: 'enforce',
    key,
    ipAllowlist: meta.allowlists.private_ips
  })
  assert(second.ok === true, 'second chance did not let the call succeed')
  assert(!second.text.includes('ana.kowalska@example.com'), 'second chance leaked the raw email')
  assert(!second.text.includes('4111 1111 1111 1111'), 'second chance leaked the raw card')
  assert(second.tokens.every((token) => TOKEN_RE.test(token)), 'second-chance tokens have a bad shape')
  const deterministic = secondChanceTokenize(primary.text, {
    mode: 'enforce',
    key,
    ipAllowlist: meta.allowlists.private_ips
  })
  assert(deterministic.text === second.text, 'second chance is not deterministic for the same key/scope')
  const rotated = secondChanceTokenize(primary.text, {
    mode: 'enforce',
    key: keyAlt,
    ipAllowlist: meta.allowlists.private_ips
  })
  assert(rotated.text !== second.text, 'second chance tokens do not change with the key')

  // Fail-closed: an analyzer that cannot be reached must fail a new prompt in
  // enforce. The port is deliberately unbound; no external network is used.
  const stoppedAnalyzer = async () => {
    const response = await fetch('http://127.0.0.1:1/analyze', { signal: AbortSignal.timeout(300) })
    return response.json()
  }
  let enforceFailed = false
  try {
    await guardPrompt(leak, { mode: 'enforce', analyzer: stoppedAnalyzer })
  } catch (error) {
    enforceFailed = error.message === 'PII_ANALYZER_UNAVAILABLE' || /fetch failed|ECONNREFUSED/i.test(error.message)
  }
  assert(enforceFailed, 'enforce mode did not fail closed when the analyzer was stopped')

  // Shadow with the same stopped analyzer keeps the raw text and records the
  // outage instead of failing the user request.
  const shadowOutage = await guardPrompt(leak, { mode: 'shadow', analyzer: stoppedAnalyzer })
  assert(shadowOutage.text === leak && shadowOutage.replaced === false, 'shadow outage changed text')
  assert(shadowOutage.audits.length === 2, 'shadow outage did not audit both seams')

  // Sidecar-names parity (required, offline): production GET /recognizers
  // returns only recognizer names, and that list has no SECRET entry. Replay
  // the exact names-only sync in-process through the plugin's own exports so a
  // green fixture eval can never again miss a dropped SECRET or an NER ORG
  // span outranking a precise internal ID. No network, no analyzer.
  try {
    const pluginRoot = pluginDir || path.join(REPO_ROOT, 'seed', 'pii-plugin')
    const pluginPatterns = await import(
      pathToFileURL(path.join(pluginRoot, 'patterns.ts')).href
    )
    const pluginTokenize = await import(
      pathToFileURL(path.join(pluginRoot, 'tokenize.ts')).href
    )
    for (const name of [
      'definitionsFromNames',
      'withEmbeddedCustomPatterns',
      'compileEngine',
      'fallbackEngine',
      'scan',
      'tightenSidecarSpan'
    ]) {
      if (typeof pluginPatterns[name] !== 'function') {
        fail(`sidecar-names parity: plugin export ${name} missing`)
      }
    }
    if (typeof pluginTokenize.createTokenService !== 'function' || typeof pluginTokenize.applyRedactions !== 'function') {
      fail('sidecar-names parity: plugin tokenize exports missing')
    }

    // Exact 11 names the deployed sidecar returns. It carries no SECRET hint.
    const productionNames = [
      'HarnessBinRecognizer',
      'CreditCardRecognizer',
      'PhoneRecognizer',
      'HarnessSkuRecognizer',
      'IpRecognizer',
      'HarnessOperatorIdRecognizer',
      'EmailRecognizer',
      'HarnessOrderIdRecognizer',
      'IbanRecognizer',
      'HarnessEmployeeIdRecognizer',
      'SpacyRecognizer'
    ]
    const named = pluginPatterns.compileEngine(
      pluginPatterns.definitionsFromNames(productionNames),
      'sidecar-names'
    )
    assert(named.patterns.length > 0, 'sidecar-names parity: named-only engine is empty')
    assert(
      !named.patterns.some((pattern) => pattern.entity === 'SECRET'),
      'sidecar-names parity: fixture names unexpectedly sync SECRET'
    )
    assert(
      pluginPatterns.fallbackEngine().patterns.some((pattern) => pattern.entity === 'SECRET'),
      'sidecar-names parity: embedded engine lost SECRET'
    )
    const union = pluginPatterns.withEmbeddedCustomPatterns(named)
    assert(
      union.patterns.some((pattern) => pattern.entity === 'SECRET'),
      'sidecar-names parity: union engine lost SECRET after a names-only sync'
    )

    const tokenService = pluginTokenize.createTokenService({
      key: 'pii-eval-synthetic-key',
      scope: 'global'
    })
    const secretText = 'key AKIAFAKE1234567890AB'
    const secretSpans = pluginPatterns.scan(secretText, union)
    assert(
      secretSpans.some((span) => span.type === 'SECRET'),
      'sidecar-names parity: union engine did not detect the AWS key'
    )
    const secretOut = pluginTokenize.applyRedactions(secretText, secretSpans, tokenService)
    // Block policy abolished (2026-11-08): the SECRET mints a restorable token.
    assert(
      /SECRET_[0-9A-F]{12}/.test(secretOut.text),
      'sidecar-names parity: SECRET did not tokenize'
    )
    assert(
      !secretOut.text.includes('AKIAFAKE1234567890AB'),
      'sidecar-names parity: raw AWS key leaked'
    )

    // NER ORG (priority 55) overlaps a precise EMPLOYEE_ID/SKU span. The ID
    // must win and no ORG token may be minted.
    const idText = 'op_7781 SKU-7781'
    const opStart = idText.indexOf('op_7781')
    const skuStart = idText.indexOf('SKU-7781')
    const idOut = pluginTokenize.applyRedactions(
      idText,
      [
        { start: opStart, end: opStart + 7, type: 'ORG', score: 0.85 },
        { start: opStart, end: opStart + 7, type: 'EMPLOYEE_ID', score: 0.9 },
        { start: skuStart, end: skuStart + 8, type: 'ORG', score: 0.85 },
        { start: skuStart, end: skuStart + 8, type: 'SKU', score: 0.9 }
      ],
      tokenService
    )
    assert(
      idOut.decisions.every((decision) => decision.entity_type !== 'ORG'),
      'sidecar-names parity: ORG outranked a precise internal ID'
    )
    assert(
      idOut.decisions.some(
        (decision) => decision.entity_type === 'EMPLOYEE_ID' && /^EMP_[0-9A-F]{12}$/.test(decision.token)
      ),
      'sidecar-names parity: EMPLOYEE_ID did not win the overlap'
    )
    assert(
      idOut.decisions.some(
        (decision) => decision.entity_type === 'SKU' && /^SKU_[0-9A-F]{12}$/.test(decision.token)
      ),
      'sidecar-names parity: SKU did not win the overlap'
    )
    assert(!/\bORG_[0-9A-F]{12}\b/.test(idOut.text), 'sidecar-names parity: an ORG token was minted')

    const tightened = pluginPatterns.tightenSidecarSpan(
      'ECHO_ME=jana.kowalska@example.com',
      'EMAIL_ADDRESS',
      0,
      33
    )
    assert(
      tightened.start === 8 && tightened.end === 33,
      `sidecar-names parity: EMAIL span not tightened (${tightened.start}-${tightened.end})`
    )

    console.log('  sidecar-names parity: SECRET blocked, ID > ORG, EMAIL span tightened')
  } catch (error) {
    fail(`sidecar-names parity failed: ${error.message}`)
  }

  console.log('  off: no analyzer call, text unchanged')
  console.log('  shadow: both seams audited, text unchanged')
  console.log('  enforce: leak tokenised, second chance succeeded deterministically')
  console.log('  fail-closed: unreachable analyzer rejects a new prompt in enforce')
}

// --- main ------------------------------------------------------------------

const fixed = (value) => value.toFixed(3)
const percent = (value) => `${(value * 100).toFixed(1)}%`
const pad = (value, width) => String(value).padEnd(width)
const padStart = (value, width) => String(value).padStart(width)

async function main() {
  if (process.argv.includes('--help') || process.argv.includes('-h')) {
    console.log('Usage: node scratch/pii-eval/eval.mjs [--detector PATH] [--analyzer-url URL]')
    console.log('       [--min-pattern-precision N] [--min-pattern-recall N] [--min-person-recall N] [--require-analyzer]')
    return
  }

  const { meta, cases } = await loadCases()
  const thresholds = {
    patternPrecision: numericOption('--min-pattern-precision', meta.thresholds?.pattern_precision ?? 0.95),
    patternRecall: numericOption('--min-pattern-recall', meta.thresholds?.pattern_recall ?? 0.9),
    personRecall: numericOption('--min-person-recall', meta.thresholds?.person_recall ?? 0.6)
  }
  const detectorOption = option('--detector')
  const detectorPath = path.resolve(process.cwd(), detectorOption || DEFAULT_DETECTOR)
  const analyzerUrl = option('--analyzer-url')
  const requireAnalyzer = process.argv.includes('--require-analyzer')

  console.log('PII fixture eval — synthetic only')
  console.log(`fixtures: ${CASES_PATH}`)
  console.log(`cases: ${cases.length} (${cases.filter((item) => item.category === 'negative').length} negatives)`)

  let external = await loadDetector(detectorPath)
  if (!detectorOption && external.status === 'missing') {
    const patternEngine = await loadDetector(DEFAULT_PATTERN_ENGINE)
    if (patternEngine.status === 'ok') external = patternEngine
  }
  const detector = await makeDetector(external)
  let analyzerFailed = false
  const scoredDetector = analyzerUrl
    ? {
        label: `${detector.label} + analyzer NER ${analyzerUrl}`,
        detect: async (text, opts) => {
          let analyzerSpans = []
          try {
            analyzerSpans = normalizeExternal(
              await sidecarAnalyze(analyzerUrl, text, ANALYZER_NER_ENTITIES),
              text
            ).filter((span) => ANALYZER_NER_TYPES.has(span.type))
          } catch (error) {
            analyzerFailed = true
            if (requireAnalyzer) fail(`analyzer scoring failed: ${error.message}`)
          }
          return dedupeSpans([...(await detector.detect(text, opts)), ...analyzerSpans])
        }
      }
    : detector
  console.log(`detector: ${scoredDetector.label}`)
  if (external.status === 'missing') {
    console.log('note: the image detector is absent; the reference recognizer scores the corpus')
  } else if (external.status !== 'ok') {
    console.log(`note: detector is ${external.status}; the reference recognizer scores the corpus`)
  }

  const result = await score(scoredDetector, cases, meta)
  const { pattern, person } = result
  // PERSON/ORGANIZATION recall is a Presidio-NER gate. The embedded pattern
  // engine has no NER, so without an analyzer the tier is reported as
  // unmeasured instead of scoring a synthetic gazetteer against itself.
  const nerMeasured = Boolean(analyzerUrl) && !analyzerFailed
  const analyzerError = Boolean(analyzerUrl) && analyzerFailed

  console.log('')
  console.log('PATTERN TIER (email/phone/card/IBAN/IP/secret/internal IDs)')
  console.log(`  TP=${pattern.tp} FP=${pattern.fp} FN=${pattern.fn}`)
  console.log(`  precision=${fixed(pattern.precision)} recall=${fixed(pattern.recall)}`)

  console.log('')
  console.log('NER TIER (PERSON/ORGANIZATION)')
  if (nerMeasured) {
    console.log(`  PERSON TP=${person.tp} total=${person.total} recall=${percent(person.recall)}`)
    console.log(`  NER false positives=${result.nerFp} (reported separately; not in the pattern gate)`)
  } else if (analyzerError) {
    console.log('  FAIL: analyzer scoring failed mid-run; NER gate was not measured')
  } else {
    console.log('  SKIP: --analyzer-url is required to score real Presidio NER;')
    console.log('        the embedded pattern engine has no PERSON/ORGANIZATION recognizers')
  }

  const types = [...result.typeStats.entries()].sort((left, right) => left[0].localeCompare(right[0]))
  console.log('')
  console.log('BY TYPE')
  console.log(`  ${pad('type', 16)} ${padStart('TP', 3)} ${padStart('FP', 3)} ${padStart('FN', 3)}`)
  for (const [type, stat] of types) {
    console.log(`  ${pad(type, 16)} ${padStart(stat.tp, 3)} ${padStart(stat.fp, 3)} ${padStart(stat.fn, 3)}`)
  }

  if (result.falsePositives.length > 0) {
    console.log('')
    console.log('FALSE POSITIVES')
    for (const item of result.falsePositives.slice(0, 30)) {
      console.log(`  - ${item.caseId}: ${item.type} ${JSON.stringify(item.value)}`)
    }
  }
  if (result.patternMisses.length > 0) {
    console.log('')
    console.log('PATTERN MISSES')
    for (const item of result.patternMisses.slice(0, 30)) {
      console.log(`  - ${item.caseId}: ${item.type} ${JSON.stringify(item.value)}`)
    }
  }
  if (result.personMisses.length > 0 && nerMeasured) {
    console.log('')
    console.log('PERSON MISSES (real analyzer)')
    for (const item of result.personMisses.slice(0, 20)) console.log(`  - ${item.caseId}: ${JSON.stringify(item.value)}`)
  }

  console.log('')
  console.log('MODE CONTRACT (offline)')
  // Same plugin-root resolution the live contract replay uses: the detector's
  // own directory when it is the in-repo engine, else seed/pii-plugin.
  const offlinePluginDir =
    external?.status === 'ok' && external?.path
      ? path.dirname(external.path)
      : path.join(REPO_ROOT, 'seed', 'pii-plugin')
  await offlineContractChecks(meta, offlinePluginDir)

  const failures = []
  if (pattern.precision < thresholds.patternPrecision) {
    failures.push(`pattern precision ${fixed(pattern.precision)} < ${thresholds.patternPrecision}`)
  }
  if (pattern.recall < thresholds.patternRecall) {
    failures.push(`pattern recall ${fixed(pattern.recall)} < ${thresholds.patternRecall}`)
  }
  if (nerMeasured && person.recall < thresholds.personRecall) {
    failures.push(`PERSON recall ${fixed(person.recall)} < ${thresholds.personRecall} (real NER)`)
  }
  if (analyzerError) {
    failures.push('analyzer scoring failed; NER gate was not measured')
  }

  console.log('')
  if (failures.length > 0) {
    for (const failure of failures) console.log(`FAIL: ${failure}`)
  } else {
    console.log(
      `PASS: pattern precision ${fixed(pattern.precision)} >= ${thresholds.patternPrecision}, ` +
        `recall ${fixed(pattern.recall)} >= ${thresholds.patternRecall}` +
        (nerMeasured
          ? `, PERSON recall ${fixed(person.recall)} >= ${thresholds.personRecall}`
          : '; PERSON/ORG recall not measured offline (run with --analyzer-url)')
    )
  }

  if (analyzerUrl) {
    const pluginDir =
      external?.status === 'ok' && external?.path
        ? path.dirname(external.path)
        : path.join(REPO_ROOT, 'seed', 'pii-plugin')
    await liveSidecarChecks(analyzerUrl, meta, requireAnalyzer, pluginDir)
  } else {
    console.log('')
    console.log('SIDECAR (live, optional)')
    console.log('  SKIP: no --analyzer-url; sidecar health/analyze checks are daemon-dependent')
  }

  if (failures.length > 0) process.exit(1)
}

main().catch((error) => {
  console.error(`pii-eval: unexpected failure: ${error.stack || error.message}`)
  process.exit(1)
})
