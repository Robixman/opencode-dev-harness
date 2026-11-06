/**
 * restore.js — token → value restoration with streamed-chunk holdback.
 *
 * The vault is the only source of raw values. Every failure path (unknown
 * token, expired scope, wrong tenant/purpose, vault exception) leaves the
 * token in place and never substitutes raw text. That is the Phase 1
 * fail-closed polarity for the restore direction: tokens are persistent and
 * cosmetic, raw output is only produced on an explicit successful resolve.
 *
 * Interface (Phase 3 swaps the vault object for an HTTP client; this module
 * does not change):
 *   restore(text, vault, { tenant, purpose, now }) -> string
 *   createRestorer(vault, opts) -> { push(chunk, ctx), flush(ctx), pending }
 *
 * ESM only (package.json "type": "module").
 */

import { TOKEN_TYPES } from './vault.js';

export class RestoreError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = 'RestoreError';
    this.code = code;
  }
}

// Longest type first so EMAIL beats EMP in the alternation.
const TOKEN_ALTERNATION = TOKEN_TYPES
  .slice()
  .sort((a, b) => b.length - a.length || a.localeCompare(b))
  .join('|');

/** Matches minted placeholders. Keep in sync with vault.js token format. */
export const TOKEN_RE = new RegExp(`\\b(?:${TOKEN_ALTERNATION})_\\d{3,}\\b`, 'g');
const TOKEN_SOURCE = TOKEN_RE.source;

const DEFAULT_MAX_HOLDBACK = 64;

function tokenishRun(run, maxHoldback) {
  if (run.length > maxHoldback) return false;
  // Tokens are uppercase; holding Titlecase prose would add latency for nothing.
  if (run !== run.toUpperCase()) return false;
  for (const type of TOKEN_TYPES) {
    if (type.startsWith(run)) return true;
    if (run.startsWith(type)) {
      const rest = run.slice(type.length);
      if (/^_?\d*$/.test(rest)) return true;
    }
  }
  return false;
}

/**
 * Return the prefix length that can be emitted now. A trailing run that could
 * become (or continue as) a token is held back until the next chunk or flush.
 */
export function safeCut(buffer, maxHoldback = DEFAULT_MAX_HOLDBACK) {
  if (typeof buffer !== 'string') throw new RestoreError('RESTORE_INPUT', 'buffer must be a string');
  const match = /([A-Za-z][A-Za-z0-9_]*)$/.exec(buffer);
  if (!match) return buffer.length;
  const run = match[0];
  if (!tokenishRun(run, maxHoldback)) return buffer.length;
  return buffer.length - run.length;
}

async function resolveToken(token, vault, ctx) {
  if (!vault || typeof vault.resolve !== 'function') return token;
  try {
    const result = await vault.resolve(token, ctx);
    // Accept both the Phase 1 object contract and a bare string from a future
    // HTTP client. Anything else is a failed resolve: preserve the token.
    if (typeof result === 'string') return result;
    if (result && result.ok === true && typeof result.value === 'string') return result.value;
  } catch {
    // Deliberately swallowed: restore must never turn a vault error into raw
    // output (or into a crash that drops the surrounding text).
  }
  return token;
}

/**
 * One-shot restore. Use createRestorer for streamed/SSE chunks so a token split
 * across chunk boundaries is reassembled first.
 */
export async function restore(text, vault, ctx = {}) {
  if (typeof text !== 'string') {
    throw new RestoreError('RESTORE_INPUT', 'text must be a string');
  }
  const re = new RegExp(TOKEN_SOURCE, 'g');
  let output = '';
  let last = 0;
  for (const match of text.matchAll(re)) {
    output += text.slice(last, match.index);
    output += await resolveToken(match[0], vault, ctx);
    last = match.index + match[0].length;
  }
  output += text.slice(last);
  return output;
}

/**
 * Stateful restorer for streamed model output.
 *
 * push(chunk) returns only text that is safe to persist/display now; a trailing
 * partial placeholder (`EMP`, `EMP_`, `EMP_0`) is buffered. flush() drains the
 * buffer and is safe to call once at end-of-stream.
 */
export function createRestorer(vault, options = {}) {
  const maxHoldback = Number.isFinite(options.maxHoldbackLength)
    ? Math.max(8, options.maxHoldbackLength)
    : DEFAULT_MAX_HOLDBACK;
  let buffer = '';
  let closed = false;

  async function push(chunk, ctx = {}) {
    if (closed) throw new RestoreError('RESTORE_CLOSED', 'restorer already flushed');
    if (typeof chunk !== 'string') {
      throw new RestoreError('RESTORE_INPUT', 'chunk must be a string');
    }
    buffer += chunk;
    const cut = safeCut(buffer, maxHoldback);
    if (cut <= 0) return '';
    const ready = buffer.slice(0, cut);
    buffer = buffer.slice(cut);
    return restore(ready, vault, ctx);
  }

  async function flush(ctx = {}) {
    closed = true;
    const pending = buffer;
    buffer = '';
    return restore(pending, vault, ctx);
  }

  function reset() {
    buffer = '';
    closed = false;
  }

  return {
    push,
    flush,
    reset,
    get pending() {
      return buffer;
    },
  };
}

export default { restore, createRestorer, safeCut, TOKEN_RE, RestoreError };
