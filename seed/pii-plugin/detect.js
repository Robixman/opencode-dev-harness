/**
 * detect.js — Phase 1 dependency-free PII span detector.
 *
 * Public interface:
 *   analyze(text, opts) -> [{ start, end, type, ruleId }]
 *
 * The return value deliberately contains no entity text. Callers slice the
 * original string with start/end and hand the value to the vault. This keeps
 * accidental logging of raw PII out of the detector and out of error paths.
 *
 * Phase 2 replaces this implementation with a Presidio sidecar call. The hook
 * contract (`analyze`) is intentionally tiny so index.js does not need to
 * change when the implementation moves from regex to HTTP spans.
 *
 * No network access. Never logs. ESM only (package.json "type": "module").
 */

import { createHash } from 'node:crypto';

export const POLICY_VERSION = 'pii-policy/1';

/** Thrown for detector configuration / input failures. Messages never contain entity text. */
export class DetectorError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = 'DetectorError';
    this.code = code;
  }
}

/**
 * Bare initials / very short uppercase tokens are not entities by themselves.
 * They are the classic false-positive source for PERSON recognisers ("JD",
 * "J.D.", "M K", "AB"). Exported so Phase 2 can pass candidate PERSON spans
 * through the same blocklist before accepting them.
 */
export function isBareInitials(value) {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (!trimmed) return false;
  const compact = trimmed.replace(/[\s.\-·]/g, '');
  return /^[A-Z]{1,3}$/.test(compact);
}

/** Luhn check digit; available as a checksum hook building block. */
export function luhn(value) {
  if (typeof value !== 'string') return false;
  const digits = value.replace(/\D/g, '');
  if (digits.length < 2) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/**
 * Explicit, policy-frozen identifier rules. Order is priority: earlier rules
 * win when two candidates start at the same position.
 *
 * EMP/SKU/BIN/ORDER intentionally do NOT accept underscore as a separator:
 * `EMP_001` is already a minted placeholder, and re-detecting it would mint a
 * token for a token. Raw fixture identifiers use hyphen/space (`EMP-0042`).
 */
const RULES = Object.freeze([
  {
    type: 'EMAIL',
    ruleId: 'email.v1',
    regex: /[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+/gi,
  },
  {
    type: 'EMP',
    ruleId: 'emp.v1',
    regex: /\bEMP[- ]?(\d{2,8})\b/gi,
  },
  {
    type: 'OP',
    ruleId: 'op.v1',
    regex: /\b(?:OP|OPERATOR)[-_ ]?(\d{1,8})\b/gi,
  },
  {
    type: 'SKU',
    ruleId: 'sku.v1',
    regex: /\bSKU[- ]?([A-Z0-9][A-Z0-9-]{1,19})\b/gi,
  },
  {
    type: 'ORDER',
    ruleId: 'order.v1',
    regex: /\b(?:ORDER|ORD)[- ]?([A-Z0-9][A-Z0-9-]{2,23})\b/gi,
  },
  {
    type: 'BIN',
    ruleId: 'bin.labelled.v1',
    regex: /\b(?:BIN|LOCKER|SHELF|SHLF)[- ]?([A-Z0-9][A-Z0-9-]{0,11})\b/gi,
  },
  {
    type: 'BIN',
    ruleId: 'bin.locker-code.v1',
    regex: /\bL[- ]?\d{2,4}\b/gi,
  },
]);

/**
 * Heuristic name preview, disabled by default. Phase 1 enforcement uses only
 * explicit identifiers; Phase 2 Presidio owns PL/DE names. Enabled only when
 * callers explicitly ask for it, so it cannot silently add false positives.
 */
const NAME_HEURISTIC_RE = /\b(?:[A-ZÄÖÜ][a-zäöüß]{1,}|[A-Z]\.)(?:[ \t]+(?:[A-ZÄÖÜ][a-zäöüß]{1,}|[A-Z]\.)){1,2}\b/g;

function cloneGlobal(regex) {
  return new RegExp(regex.source, regex.flags.includes('g') ? regex.flags : `${regex.flags}g`);
}

function checksumAccept(rule, raw, opts) {
  if (rule.checksum && typeof CHECKSUMS[rule.checksum] === 'function') {
    if (!CHECKSUMS[rule.checksum](raw)) return false;
  }
  if (typeof opts.checksum === 'function') {
    let verdict;
    try {
      // The value is passed to an in-process hook only. It is never logged here.
      verdict = opts.checksum({ type: rule.type, ruleId: rule.ruleId, value: raw });
    } catch {
      // Do not attach the cause: an arbitrary hook error may contain entity text.
      throw new DetectorError('DETECT_CHECKSUM_FAILED', 'checksum hook failed');
    }
    if (verdict === false) return false;
  }
  return true;
}

export const CHECKSUMS = Object.freeze({ luhn });

/**
 * Detect PII spans.
 *
 * @param {string} text
 * @param {object} [opts]
 * @param {(candidate:{type:string,ruleId:string,value:string}) => boolean} [opts.checksum]
 *   Return false to veto a candidate. Throwing is treated as a detection failure
 *   (fail closed) and rethrown as DETECT_CHECKSUM_FAILED without the entity text.
 * @param {boolean} [opts.detectNames=false] Enable the non-production name
 *   heuristic preview (used to exercise the initials blocklist in self-tests).
 * @param {boolean} [opts.blockInitials=true] Apply the bare-initials blocklist.
 * @returns {Array<{start:number,end:number,type:string,ruleId:string}>}
 */
export function analyze(text, opts = {}) {
  if (typeof text !== 'string') {
    throw new DetectorError('DETECT_INPUT', 'text must be a string');
  }
  if (opts === null || typeof opts !== 'object') {
    throw new DetectorError('DETECT_OPTIONS', 'options must be an object');
  }

  const rules = [...RULES];
  if (opts.detectNames === true) {
    rules.push({
      type: 'PERSON',
      ruleId: 'person.heuristic.v1',
      regex: NAME_HEURISTIC_RE,
      blockInitials: true,
    });
  }

  const candidates = [];
  for (let priority = 0; priority < rules.length; priority += 1) {
    const rule = rules[priority];
    const re = cloneGlobal(rule.regex);
    let match;
    while ((match = re.exec(text)) !== null) {
      if (match[0].length === 0) {
        re.lastIndex += 1;
        continue;
      }
      const raw = match[0];
      if (rule.blockInitials && opts.blockInitials !== false && isBareInitials(raw)) {
        continue;
      }
      if (!checksumAccept(rule, raw, opts)) continue;
      candidates.push({
        start: match.index,
        end: match.index + raw.length,
        type: rule.type,
        ruleId: rule.ruleId,
        priority,
      });
    }
  }

  candidates.sort((a, b) => a.start - b.start || a.priority - b.priority || b.end - a.end);

  const spans = [];
  let lastEnd = -1;
  for (const candidate of candidates) {
    if (candidate.start < lastEnd) continue;
    spans.push({
      start: candidate.start,
      end: candidate.end,
      type: candidate.type,
      ruleId: candidate.ruleId,
    });
    lastEnd = candidate.end;
  }
  return spans;
}

/**
 * Stable content-hash cache key. The cache in index.js is load-bearing (history
 * is reloaded every step), so the key must change when either the detection
 * policy or the vault key changes. It must never contain raw text.
 */
export function cacheKey(text, opts = {}) {
  if (typeof text !== 'string') {
    throw new DetectorError('DETECT_INPUT', 'text must be a string');
  }
  const policyVersion = opts.policyVersion || POLICY_VERSION;
  const keyId = opts.keyId ? String(opts.keyId) : '-';
  const tenant = opts.tenant ? String(opts.tenant) : '-';
  const purpose = opts.purpose ? String(opts.purpose) : '-';
  const digest = createHash('sha256')
    .update(policyVersion)
    .update('\u0000')
    .update(keyId)
    .update('\u0000')
    .update(tenant)
    .update('\u0000')
    .update(purpose)
    .update('\u0000')
    .update(text)
    .digest('hex');
  return `pii-cache:v1:${policyVersion}:${keyId}:${digest}`;
}

/** Alias used by some callers; same contract as analyze. */
export const detectSpans = analyze;

export default { analyze, cacheKey, detectSpans, isBareInitials, luhn, POLICY_VERSION };
