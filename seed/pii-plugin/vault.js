/**
 * vault.js — Phase 1 file-backed PII token vault.
 *
 * Contract (kept intentionally small so Phase 3 can swap in an HTTP client):
 *   const vault = await createVault({ failClosed: true, mode: 'enforce',
 *                                     vault: { path, key, keyId } });
 *   const minted  = await vault.mint(value, { tenant, type, purpose, now });
 *   const resolved = await vault.resolve(token, { tenant, purpose, now });
 *   const report  = await vault.verifyIntegrity({ strict });
 *
 * Determinism:
 *   id = HMAC-SHA256(derivedKey, tenant || type || value)
 *   derivedKey = HMAC-SHA256(masterKey, "harness-pii-vault/key/v1" || keyId)
 * The same master key + keyId always derive the same HMAC, which is what lets
 * Phase 3 import this file and resolve pre-migration tokens. Tokens are the
 * human-facing sequence (`EMP_001`), assigned per (tenant, type).
 *
 * Security:
 *   - Atomic writes: same-directory temp file + fsync + rename + fsync(dir).
 *   - Cross-process locking: O_EXCL lock file (`.lock`), retry with timeout.
 *   - File mode forced to 0600; startup integrity check recomputes every HMAC.
 *   - No network. Never logs. Error messages never contain `value`.
 *
 * This is Phase 1 only. The vault file contains raw values, and the harness
 * agent runs as the same UID, so it is adversarially reversible with `cat`.
 * See README.md "Residual risk".
 *
 * ESM only (package.json "type": "module").
 */

import { createHmac, randomUUID } from 'node:crypto';
import { promises as fsp, readFileSync } from 'node:fs';
import path from 'node:path';

export const VAULT_VERSION = 1;
export const DEFAULT_PURPOSE = 'chat';
export const MAX_VALUE_LENGTH = 4096;

const DAY_MS = 24 * 60 * 60 * 1000;
export const TTL_MS = Object.freeze({
  chat: DAY_MS,
  incident: 30 * DAY_MS,
  support: 90 * DAY_MS,
});

/** Token prefixes allowed in Phase 1/2. OP and PERSON are used by detect.js. */
export const TOKEN_TYPES = Object.freeze([
  'EMP',
  'EMAIL',
  'SKU',
  'BIN',
  'ORDER',
  'SITE',
  'TENANT',
  'PHONE',
  'SHIFT',
  'OP',
  'PERSON',
]);

const TYPE_RE = /^[A-Z][A-Z0-9]{0,15}$/;
const KEY_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const TOKEN_RE = /^[A-Z][A-Z0-9]{0,15}_\d{3,}$/;
const PURPOSE_RE = /^[a-z][a-z0-9_-]{0,31}$/;

export class VaultError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = 'VaultError';
    this.code = code;
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function normalizeKeyMaterial(masterKey) {
  if (Buffer.isBuffer(masterKey)) {
    if (masterKey.length === 0) throw new VaultError('VAULT_KEY_INVALID', 'empty key');
    return masterKey;
  }
  if (typeof masterKey !== 'string' || masterKey.length === 0) {
    throw new VaultError('VAULT_KEY_INVALID', 'key must be a non-empty string or Buffer');
  }
  if (masterKey.startsWith('hex:')) {
    const buf = Buffer.from(masterKey.slice(4), 'hex');
    if (buf.length === 0) throw new VaultError('VAULT_KEY_INVALID', 'empty hex key');
    return buf;
  }
  if (masterKey.startsWith('base64:')) {
    const buf = Buffer.from(masterKey.slice(7), 'base64');
    if (buf.length === 0) throw new VaultError('VAULT_KEY_INVALID', 'empty base64 key');
    return buf;
  }
  if (/^[0-9a-fA-F]{64}$/.test(masterKey)) return Buffer.from(masterKey, 'hex');
  return Buffer.from(masterKey, 'utf8');
}

/** Stable key derivation. Phase 3 MUST keep this formula to resolve old tokens. */
export function deriveKey(masterKey, keyId = 'v1') {
  const id = String(keyId);
  if (!KEY_ID_RE.test(id)) throw new VaultError('VAULT_KEY_ID_INVALID', 'invalid key id');
  return createHmac('sha256', normalizeKeyMaterial(masterKey))
    .update(`harness-pii-vault/key/v1\u0000${id}`)
    .digest();
}

/** HMAC identity for a (tenant, type, value) triple. Length-prefixed, unambiguous. */
export function valueId(derivedKey, tenant, type, value) {
  const hmac = createHmac('sha256', derivedKey);
  for (const part of [tenant, type, value]) {
    const bytes = Buffer.from(String(part), 'utf8');
    hmac.update(Buffer.from(`${bytes.length}:`, 'utf8'));
    hmac.update(bytes);
  }
  return hmac.digest('hex');
}

function normalizeTenant(tenant) {
  if (typeof tenant !== 'string' || tenant.length === 0 || tenant.length > 128) {
    throw new VaultError('VAULT_TENANT_INVALID', 'tenant must be a non-empty string up to 128 chars');
  }
  if (/[\u0000-\u001f\u007f]/.test(tenant)) {
    throw new VaultError('VAULT_TENANT_INVALID', 'tenant contains control characters');
  }
  return tenant;
}

function normalizeType(type) {
  if (typeof type !== 'string') throw new VaultError('VAULT_TYPE_INVALID', 'type must be a string');
  const normalized = type.trim().toUpperCase();
  if (!TYPE_RE.test(normalized) || !TOKEN_TYPES.includes(normalized)) {
    throw new VaultError('VAULT_TYPE_INVALID', 'unsupported token type');
  }
  return normalized;
}

function normalizePurpose(purpose, required = true) {
  if (typeof purpose !== 'string' || !PURPOSE_RE.test(purpose)) {
    if (required) throw new VaultError('VAULT_PURPOSE_INVALID', 'invalid purpose');
    return null;
  }
  if (!Object.prototype.hasOwnProperty.call(TTL_MS, purpose)) {
    if (required) throw new VaultError('VAULT_PURPOSE_UNKNOWN', 'purpose not in TTL allowlist');
    return null;
  }
  return purpose;
}

function resolveTtl(purpose, ttlMs) {
  if (ttlMs === undefined) return TTL_MS[purpose];
  if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
    throw new VaultError('VAULT_TTL_INVALID', 'ttlMs must be a positive finite number');
  }
  return Math.floor(ttlMs);
}

function resolveNow(now) {
  if (now === undefined) return Date.now();
  if (!Number.isFinite(now) || now < 0) throw new VaultError('VAULT_NOW_INVALID', 'now must be a finite epoch ms');
  return Math.floor(now);
}

function padSequence(seq) {
  return String(seq).padStart(3, '0');
}

function emptyState(keyId, now) {
  return {
    version: VAULT_VERSION,
    keyId,
    createdAt: now,
    updatedAt: now,
    entries: {},
    tokens: {},
    counters: {},
  };
}

function counterKey(tenant, type) {
  return `${tenant}\u0000${type}`;
}

function tokenKey(tenant, token) {
  return `${tenant}\u0000${token}`;
}

async function readState(file) {
  let raw;
  try {
    raw = await fsp.readFile(file, 'utf8');
  } catch (error) {
    if (error && error.code === 'ENOENT') return null;
    throw new VaultError('VAULT_READ_FAILED', 'cannot read vault file');
  }
  try {
    return JSON.parse(raw);
  } catch {
    // Never include file content: it contains raw values.
    throw new VaultError('VAULT_CORRUPT', 'vault file is not valid JSON');
  }
}

async function ensureFileMode(file) {
  try {
    let stat = await fsp.stat(file);
    if ((stat.mode & 0o777) !== 0o600) {
      await fsp.chmod(file, 0o600);
      stat = await fsp.stat(file);
    }
    return (stat.mode & 0o077) === 0;
  } catch {
    return false;
  }
}

async function writeState(file, state) {
  const dir = path.dirname(file);
  const base = path.basename(file);
  const tmp = path.join(dir, `.${base}.tmp-${process.pid}-${randomUUID()}`);
  try {
    const handle = await fsp.open(tmp, 'wx', 0o600);
    try {
      await handle.writeFile(`${JSON.stringify(state)}\n`, 'utf8');
      await handle.sync();
    } finally {
      await handle.close();
    }
    await fsp.rename(tmp, file);
    await fsp.chmod(file, 0o600);
    // Persist the directory entry as well as the file contents.
    const dirHandle = await fsp.open(dir, 'r');
    try {
      await dirHandle.sync();
    } finally {
      await dirHandle.close();
    }
  } catch {
    await fsp.unlink(tmp).catch(() => {});
    throw new VaultError('VAULT_WRITE_FAILED', 'cannot write vault file atomically');
  }
}

function assertStateUsable(state, keyId) {
  if (!isPlainObject(state) || state.version !== VAULT_VERSION || state.keyId !== keyId) {
    throw new VaultError('VAULT_INTEGRITY_FAILED', 'vault state is not usable with this key id');
  }
  if (!isPlainObject(state.entries) || !isPlainObject(state.tokens) || !isPlainObject(state.counters)) {
    throw new VaultError('VAULT_INTEGRITY_FAILED', 'vault state structure is invalid');
  }
}

/**
 * Full structural + HMAC validation. Returns problem codes only — never values.
 * @param {object} state parsed vault JSON
 * @param {Buffer} derivedKey
 * @param {string} keyId
 */
export function validateState(state, derivedKey, keyId) {
  const problems = [];
  if (!isPlainObject(state)) return { problems: ['state_not_object'] };
  if (state.version !== VAULT_VERSION) problems.push('version_mismatch');
  if (state.keyId !== keyId) problems.push('key_id_mismatch');
  if (!isPlainObject(state.entries)) problems.push('entries_not_object');
  if (!isPlainObject(state.tokens)) problems.push('tokens_not_object');
  if (!isPlainObject(state.counters)) problems.push('counters_not_object');
  if (problems.length > 0) return { problems };

  const tokensSeen = new Set();
  const maxSeq = new Map();

  for (const [id, entry] of Object.entries(state.entries)) {
    if (!isPlainObject(entry)) {
      problems.push('entry_not_object');
      continue;
    }
    if (entry.id !== id) problems.push('entry_id_mismatch');
    if (typeof entry.tenant !== 'string') problems.push('entry_tenant_invalid');
    if (typeof entry.type !== 'string' || !TOKEN_TYPES.includes(entry.type)) {
      problems.push('entry_type_invalid');
    }
    if (typeof entry.value !== 'string') problems.push('entry_value_invalid');
    if (!Number.isInteger(entry.seq) || entry.seq < 1) problems.push('entry_seq_invalid');
    if (typeof entry.token !== 'string' || !TOKEN_RE.test(entry.token)) {
      problems.push('entry_token_invalid');
    }
    if (typeof entry.valueHmac !== 'string' || entry.valueHmac !== id) {
      problems.push('entry_value_hmac_invalid');
    }
    if (entry.id && entry.value !== undefined && entry.tenant && entry.type) {
      let expectedId;
      try {
        expectedId = valueId(derivedKey, entry.tenant, entry.type, entry.value);
      } catch {
        expectedId = null;
      }
      if (expectedId !== id) problems.push('entry_hmac_mismatch');
    }
    if (typeof entry.token === 'string' && Number.isInteger(entry.seq)
      && entry.type && entry.token !== `${entry.type}_${padSequence(entry.seq)}`) {
      problems.push('entry_token_seq_mismatch');
    }
    if (typeof entry.token === 'string' && typeof entry.tenant === 'string') {
      const tk = tokenKey(entry.tenant, entry.token);
      if (tokensSeen.has(tk)) problems.push('duplicate_token');
      tokensSeen.add(tk);
      if (state.tokens[tk] !== id) problems.push('token_index_mismatch');
      const ck = counterKey(entry.tenant, entry.type);
      const previous = maxSeq.get(ck) || 0;
      if (Number.isInteger(entry.seq) && entry.seq > previous) maxSeq.set(ck, entry.seq);
    }
    if (!isPlainObject(entry.scopes) || Object.keys(entry.scopes).length === 0) {
      problems.push('entry_scopes_invalid');
    } else {
      for (const [purpose, scope] of Object.entries(entry.scopes)) {
        if (!Object.prototype.hasOwnProperty.call(TTL_MS, purpose)) {
          problems.push('scope_purpose_unknown');
          continue;
        }
        if (!isPlainObject(scope) || !Number.isFinite(scope.expiresAt) || scope.expiresAt <= 0) {
          problems.push('scope_expiry_invalid');
        }
      }
    }
  }

  for (const [tk, id] of Object.entries(state.tokens)) {
    const entry = state.entries[id];
    if (!entry) {
      problems.push('token_dangling');
      continue;
    }
    if (tokenKey(entry.tenant, entry.token) !== tk) problems.push('token_index_key_mismatch');
  }

  for (const [ck, seq] of Object.entries(state.counters)) {
    if (!Number.isInteger(seq) || seq < 0) {
      problems.push('counter_invalid');
      continue;
    }
    const expected = maxSeq.get(ck) || 0;
    if (seq < expected) problems.push('counter_below_sequence');
  }
  for (const [ck, seq] of maxSeq.entries()) {
    if ((state.counters[ck] || 0) < seq) problems.push('counter_missing_sequence');
  }

  return { problems: [...new Set(problems)] };
}

function countEntries(state) {
  const tenants = new Set();
  const types = new Set();
  const purposes = new Set();
  let scopes = 0;
  for (const entry of Object.values(state.entries || {})) {
    if (!isPlainObject(entry)) continue;
    tenants.add(entry.tenant);
    types.add(entry.type);
    for (const purpose of Object.keys(entry.scopes || {})) {
      purposes.add(purpose);
      scopes += 1;
    }
  }
  return {
    entries: Object.keys(state.entries || {}).length,
    tokens: Object.keys(state.tokens || {}).length,
    tenants: tenants.size,
    types: [...types].sort(),
    purposes: [...purposes].sort(),
    scopes,
  };
}

function resolveKey(options, cfg) {
  let material = cfg.key ?? options.key;
  if (material === undefined) {
    const keyFile = cfg.keyFile || options.keyFile || process.env.HARNESS_PII_VAULT_KEY_FILE;
    if (keyFile) {
      try {
        material = readFileSync(keyFile, 'utf8').trim();
      } catch {
        throw new VaultError('VAULT_KEY_FILE_UNREADABLE', 'cannot read vault key file');
      }
    } else {
      material = process.env.HARNESS_PII_VAULT_KEY;
    }
  }
  if (material === undefined || material === null || material === '') {
    throw new VaultError('VAULT_KEY_MISSING', 'vault key not configured');
  }
  return material;
}

function makeLocker(file, options) {
  const timeoutMs = Number.isFinite(options.lockTimeoutMs) ? options.lockTimeoutMs : 10000;
  const staleMs = Number.isFinite(options.lockStaleMs) ? options.lockStaleMs : 30000;
  const retryMs = Number.isFinite(options.lockRetryMs) ? Math.max(1, options.lockRetryMs) : 10;
  let tail = Promise.resolve();

  async function locked(fn) {
    const lockPath = `${file}.lock`;
    const deadline = Date.now() + timeoutMs;
    const lockToken = randomUUID();
    let handle = null;
    while (handle === null) {
      try {
        handle = await fsp.open(lockPath, 'wx', 0o600);
      } catch (error) {
        if (!error || error.code !== 'EEXIST') {
          throw new VaultError('VAULT_LOCK_FAILED', 'cannot create vault lock');
        }
        try {
          const stat = await fsp.stat(lockPath);
          if (Date.now() - stat.mtimeMs > staleMs) {
            // Rename before unlinking so we never delete a lock another process
            // acquired after our stale check.
            const stalePath = `${lockPath}.stale-${randomUUID()}`;
            await fsp.rename(lockPath, stalePath).catch(() => {});
            await fsp.unlink(stalePath).catch(() => {});
            continue;
          }
        } catch {
          // Lock disappeared between open and stat: retry immediately.
        }
        if (Date.now() >= deadline) {
          throw new VaultError('VAULT_LOCK_TIMEOUT', 'timed out waiting for vault lock');
        }
        await new Promise((resolve) => setTimeout(resolve, retryMs + Math.floor(Math.random() * retryMs)));
      }
    }

    try {
      try {
        await handle.writeFile(JSON.stringify({ pid: process.pid, token: lockToken, createdAt: Date.now() }), 'utf8');
      } finally {
        await handle.close();
      }
      return await fn();
    } finally {
      // Only remove the lock we own; a stale takeover may have replaced it.
      try {
        const raw = await fsp.readFile(lockPath, 'utf8');
        const meta = JSON.parse(raw);
        if (meta && meta.token === lockToken) await fsp.unlink(lockPath);
      } catch {
        // Already gone or replaced: nothing to do.
      }
    }
  }

  return function withLock(fn) {
    const run = tail.then(() => locked(fn));
    tail = run.then(() => undefined, () => undefined);
    return run;
  };
}

/**
 * Create a Phase 1 vault.
 *
 * @param {object} [options]
 * @param {boolean} [options.failClosed=true] Throw at startup on integrity
 *   problems. Mint still refuses if an unhealthy vault was opened with false.
 * @param {'enforce'|'observe'} [options.mode='enforce'] Forward-compatible tag.
 * @param {object} [options.vault]
 * @param {string} [options.vault.path] JSON file path (env HARNESS_PII_VAULT_PATH).
 * @param {string} [options.vault.key] Master key material (env HARNESS_PII_VAULT_KEY
 *   or file HARNESS_PII_VAULT_KEY_FILE).
 * @param {string} [options.vault.keyId='v1']
 */
export async function createVault(options = {}) {
  if (!isPlainObject(options)) throw new VaultError('VAULT_OPTIONS_INVALID', 'options must be an object');
  const cfg = isPlainObject(options.vault) ? options.vault : {};
  const fileRaw = cfg.path || options.path || process.env.HARNESS_PII_VAULT_PATH;
  if (typeof fileRaw !== 'string' || fileRaw.length === 0) {
    throw new VaultError('VAULT_PATH_MISSING', 'vault path not configured');
  }
  const file = path.resolve(fileRaw);
  const keyId = String(cfg.keyId || options.keyId || process.env.HARNESS_PII_VAULT_KEY_ID || 'v1');
  if (!KEY_ID_RE.test(keyId)) throw new VaultError('VAULT_KEY_ID_INVALID', 'invalid key id');
  const failClosed = options.failClosed !== false;
  const mode = options.mode || 'enforce';
  if (mode !== 'enforce' && mode !== 'observe') {
    throw new VaultError('VAULT_MODE_INVALID', 'mode must be enforce or observe');
  }

  const masterKey = resolveKey(options, cfg);
  const derivedKey = deriveKey(masterKey, keyId);

  await fsp.mkdir(path.dirname(file), { recursive: true, mode: 0o700 });

  let state = await readState(file);
  let healthy = true;
  if (state === null) {
    state = emptyState(keyId, Date.now());
  } else {
    const modeOk = await ensureFileMode(file);
    const { problems } = validateState(state, derivedKey, keyId);
    if (!modeOk) problems.push('vault_permissions_too_open');
    if (problems.length > 0) {
      if (failClosed) {
        throw new VaultError('VAULT_INTEGRITY_FAILED', `vault integrity check failed: ${[...new Set(problems)].join(',')}`);
      }
      healthy = false;
    }
  }

  const withLock = makeLocker(file, options);

  async function mint(value, mintOptions = {}) {
    if (!healthy) throw new VaultError('VAULT_UNHEALTHY', 'vault is not healthy');
    if (typeof value !== 'string' || value.length === 0) {
      throw new VaultError('VAULT_VALUE_INVALID', 'value must be a non-empty string');
    }
    if (value.length > MAX_VALUE_LENGTH) {
      throw new VaultError('VAULT_VALUE_TOO_LONG', 'value exceeds maximum length');
    }
    const tenant = normalizeTenant(mintOptions.tenant ?? 'default');
    const type = normalizeType(mintOptions.type);
    const purpose = normalizePurpose(mintOptions.purpose ?? DEFAULT_PURPOSE);
    const ttlMs = resolveTtl(purpose, mintOptions.ttlMs);
    const now = resolveNow(mintOptions.now);
    const extend = mintOptions.extend === true;

    return withLock(async () => {
      let current = await readState(file);
      if (current === null) current = emptyState(keyId, now);
      assertStateUsable(current, keyId);

      const id = valueId(derivedKey, tenant, type, value);
      let entry = current.entries[id];
      let changed = current.entries[id] === undefined;

      if (!entry) {
        const ck = counterKey(tenant, type);
        let seq = Number.isInteger(current.counters[ck]) ? current.counters[ck] : 0;
        let token;
        do {
          seq += 1;
          if (seq > 999999) throw new VaultError('VAULT_SEQUENCE_EXHAUSTED', 'token sequence exhausted');
          token = `${type}_${padSequence(seq)}`;
        } while (current.tokens[tokenKey(tenant, token)] && current.tokens[tokenKey(tenant, token)] !== id);
        current.counters[ck] = seq;
        entry = {
          id,
          tenant,
          type,
          value,
          token,
          seq,
          valueHmac: id,
          createdAt: now,
          updatedAt: now,
          scopes: {},
        };
        current.entries[id] = entry;
        current.tokens[tokenKey(tenant, token)] = id;
      }

      if (!isPlainObject(entry) || !isPlainObject(entry.scopes)) {
        throw new VaultError('VAULT_INTEGRITY_FAILED', 'vault entry is malformed');
      }

      const existingScope = entry.scopes[purpose];
      const proposedExpiry = now + ttlMs;
      if (!existingScope) {
        entry.scopes[purpose] = { mintedAt: now, expiresAt: proposedExpiry };
        changed = true;
      } else if (extend && proposedExpiry > existingScope.expiresAt) {
        existingScope.expiresAt = proposedExpiry;
        changed = true;
      }
      const expiresAt = entry.scopes[purpose].expiresAt;

      if (changed) {
        entry.updatedAt = now;
        current.updatedAt = now;
        await writeState(file, current);
      }

      return {
        ok: true,
        id,
        token: entry.token,
        type: entry.type,
        tenant,
        purpose,
        expiresAt,
      };
    });
  }

  async function resolve(token, resolveOptions = {}) {
    try {
      if (typeof token !== 'string' || !TOKEN_RE.test(token)) {
        return { ok: false, reason: 'bad_token' };
      }
      const tenant = normalizeTenant(resolveOptions.tenant ?? 'default');
      const purpose = normalizePurpose(resolveOptions.purpose ?? DEFAULT_PURPOSE, false);
      if (purpose === null) return { ok: false, reason: 'purpose_mismatch' };
      const now = resolveNow(resolveOptions.now);

      const current = await readState(file);
      if (current === null) return { ok: false, reason: 'not_found' };
      if (!isPlainObject(current) || current.version !== VAULT_VERSION || current.keyId !== keyId) {
        return { ok: false, reason: 'vault_error', code: 'VAULT_KEY_MISMATCH' };
      }
      const id = current.tokens?.[tokenKey(tenant, token)];
      if (!id) return { ok: false, reason: 'not_found' };
      const entry = current.entries?.[id];
      if (!entry || entry.token !== token || entry.tenant !== tenant) {
        return { ok: false, reason: 'not_found' };
      }
      const scope = entry.scopes?.[purpose];
      if (!scope) return { ok: false, reason: 'purpose_mismatch' };
      if (now >= scope.expiresAt) return { ok: false, reason: 'expired' };
      return {
        ok: true,
        value: entry.value,
        type: entry.type,
        token,
        tenant,
        purpose,
        expiresAt: scope.expiresAt,
      };
    } catch (error) {
      // Resolve failures must preserve tokens; never throw raw values upward.
      return {
        ok: false,
        reason: 'vault_error',
        code: error && typeof error.code === 'string' ? error.code : 'VAULT_ERROR',
      };
    }
  }

  async function verifyIntegrity(verifyOptions = {}) {
    let current;
    try {
      current = await readState(file);
    } catch (error) {
      return {
        ok: false,
        empty: false,
        problems: [error && error.code ? error.code : 'VAULT_READ_FAILED'],
        counts: { entries: 0, tokens: 0, tenants: 0, types: [], purposes: [], scopes: 0 },
        keyId,
        path: file,
      };
    }
    if (current === null) {
      return {
        ok: true,
        empty: true,
        problems: [],
        counts: { entries: 0, tokens: 0, tenants: 0, types: [], purposes: [], scopes: 0 },
        keyId,
        path: file,
      };
    }
    const modeOk = await ensureFileMode(file);
    const { problems } = validateState(current, derivedKey, keyId);
    if (!modeOk) problems.push('vault_permissions_too_open');
    const unique = [...new Set(problems)];
    if (verifyOptions.strict === true && unique.length > 0) {
      throw new VaultError('VAULT_INTEGRITY_FAILED', `vault integrity check failed: ${unique.join(',')}`);
    }
    return {
      ok: unique.length === 0,
      empty: false,
      problems: unique,
      counts: countEntries(current),
      keyId,
      path: file,
    };
  }

  return {
    path: file,
    keyId,
    mode,
    failClosed,
    healthy,
    mint,
    resolve,
    verifyIntegrity,
  };
}

export default {
  createVault,
  deriveKey,
  valueId,
  validateState,
  VaultError,
  TTL_MS,
  TOKEN_TYPES,
  VAULT_VERSION,
  DEFAULT_PURPOSE,
};
