/**
 * self-test.js — Phase 1 acceptance checks.
 *
 * Run: node seed/pii-plugin/self-test.js
 * Exit code is non-zero if any check fails.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { promises as fsp } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  analyze,
  cacheKey,
  isBareInitials,
  luhn,
  POLICY_VERSION,
} from './detect.js';
import {
  createVault,
  deriveKey,
  TTL_MS,
  valueId,
  VAULT_VERSION,
} from './vault.js';
import { createRestorer, restore, safeCut } from './restore.js';

const KEY = 'self-test-master-key-0123456789abcdef';
const KEY_ID = 'test-v1';
let TMP_ROOT = '/tmp/opencode';
const tempDirs = [];
const results = [];

async function chooseTempRoot() {
  const candidates = [process.env.PII_SELFTEST_TMP, '/tmp/opencode', os.tmpdir()].filter(Boolean);
  for (const candidate of candidates) {
    try {
      await fsp.mkdir(candidate, { recursive: true });
      const probe = await fsp.mkdtemp(path.join(candidate, '.pii-probe-'));
      await fsp.rm(probe, { recursive: true, force: true });
      return candidate;
    } catch {
      // Try the next candidate; /tmp/opencode may be root-owned in some runners.
    }
  }
  throw new Error('no writable temporary directory');
}

function tempPath(name = 'vault') {
  return (async () => {
    const dir = await fsp.mkdtemp(path.join(TMP_ROOT, 'pii-selftest-'));
    tempDirs.push(dir);
    return path.join(dir, `${name}.json`);
  })();
}

async function rejectCode(promise, code) {
  await assert.rejects(promise, (error) => error && error.code === code);
}

async function test(name, fn) {
  try {
    await fn();
    results.push({ name, ok: true });
    console.log(`ok ${results.length} - ${name}`);
  } catch (error) {
    results.push({ name, ok: false, error });
    console.log(`not ok ${results.length} - ${name}`);
    console.log(`  code: ${error && error.code ? error.code : 'ASSERT'}`);
    console.log(`  message: ${error && error.message ? error.message : String(error)}`);
    if (error && error.stack) {
      console.log(error.stack.split('\n').slice(1, 4).map((line) => `  ${line.trim()}`).join('\n'));
    }
  }
}

function modeOf(stat) {
  return stat.mode & 0o777;
}

async function main() {
  TMP_ROOT = await chooseTempRoot();
  console.log(`# pii-plugin self-test (node ${process.version})`);
  console.log(`# policy ${POLICY_VERSION}, vault v${VAULT_VERSION}`);
  console.log(`# temp root ${TMP_ROOT}`);

  await test('detect: each frozen identifier pattern produces a typed span', async () => {
    const text = 'Mail ana.kowalska@example.com re EMP-0042 / op_17 / SKU-12345 / ORDER-AB-12345 / BIN-12 / L-07.';
    const spans = analyze(text);
    const found = spans.map((span) => ({
      type: span.type,
      value: text.slice(span.start, span.end),
      ruleId: span.ruleId,
    }));
    assert.deepEqual(found.map((item) => item.type), ['EMAIL', 'EMP', 'OP', 'SKU', 'ORDER', 'BIN', 'BIN']);
    assert.equal(found[0].value, 'ana.kowalska@example.com');
    assert.equal(found[0].ruleId, 'email.v1');
    assert.equal(found[1].value, 'EMP-0042');
    assert.equal(found[2].value, 'op_17');
    assert.equal(found[3].value, 'SKU-12345');
    assert.equal(found[4].value, 'ORDER-AB-12345');
    assert.equal(found[5].value, 'BIN-12');
    assert.equal(found[6].value, 'L-07');
    for (let i = 1; i < spans.length; i += 1) {
      assert.ok(spans[i].start >= spans[i - 1].end, 'spans must not overlap');
    }
  });

  await test('detect: checksum hook vetoes, luhn works, hook failure is fail-closed', async () => {
    const text = 'ORDER-AB-12345 and ORDER-2026-0001';
    assert.equal(analyze(text).filter((span) => span.type === 'ORDER').length, 2);
    assert.equal(analyze(text, { checksum: () => false }).filter((span) => span.type === 'ORDER').length, 0);

    let seen = null;
    analyze('SKU-ABC123', {
      checksum(candidate) {
        seen = candidate;
        return true;
      },
    });
    assert.equal(seen.type, 'SKU');
    assert.equal(seen.ruleId, 'sku.v1');
    assert.equal(seen.value, 'SKU-ABC123');

    assert.equal(luhn('79927398713'), true);
    assert.equal(luhn('79927398710'), false);
    await assert.rejects(
      async () => analyze('EMP-0042', { checksum() { throw new Error('seed EMP-0042'); } }),
      (error) => error && error.code === 'DETECT_CHECKSUM_FAILED' && !error.message.includes('0042'),
    );
    await assert.rejects(
      async () => analyze(null),
      (error) => error && error.code === 'DETECT_INPUT',
    );
  });

  await test('detect: bare initials are blocklisted (not redacted)', async () => {
    for (const value of ['JD', 'J.D.', 'M K', 'A']) {
      assert.equal(isBareInitials(value), true, `${value} should be bare initials`);
    }
    assert.equal(isBareInitials('Anna'), false);
    assert.equal(isBareInitials('John Smith'), false);
    assert.equal(analyze('JD', { detectNames: true }).length, 0);
    assert.equal(analyze('J. D.', { detectNames: true }).length, 0);
    assert.equal(analyze('JD AB', { detectNames: true }).length, 0);
    const person = analyze('Anna Kowalski', { detectNames: true });
    assert.equal(person.length, 1);
    assert.equal(person[0].type, 'PERSON');
    assert.equal(person[0].ruleId, 'person.heuristic.v1');
  });

  await test('detect: content cache key binds policy version and key id, never raw text', async () => {
    const base = cacheKey('secret EMP-0042', { keyId: 'k1', policyVersion: 'p1', tenant: 'acme', purpose: 'chat' });
    assert.equal(base, cacheKey('secret EMP-0042', { keyId: 'k1', policyVersion: 'p1', tenant: 'acme', purpose: 'chat' }));
    assert.notEqual(base, cacheKey('secret EMP-0042', { keyId: 'k2', policyVersion: 'p1', tenant: 'acme', purpose: 'chat' }));
    assert.notEqual(base, cacheKey('secret EMP-0042', { keyId: 'k1', policyVersion: 'p2', tenant: 'acme', purpose: 'chat' }));
    assert.equal(base.includes('EMP-0042'), false);
    assert.equal(base.includes('secret'), false);
    assert.notEqual(
      cacheKey('same', { keyId: 'k1', tenant: 'a' }),
      cacheKey('same', { keyId: 'k1', tenant: 'b' }),
    );
  });

  await test('vault: deterministic mint, scope isolation, stable key derivation', async () => {
    const file = await tempPath('deterministic');
    const now = 1_700_000_000_000;
    const vault = await createVault({ vault: { path: file, key: KEY, keyId: KEY_ID } });

    const first = await vault.mint('EMP-0042', { tenant: 'acme', type: 'EMP', purpose: 'chat', now });
    assert.equal(first.token, 'EMP_001');
    assert.equal(first.type, 'EMP');
    assert.equal(first.expiresAt, now + TTL_MS.chat);
    assert.equal(first.id.length, 64);

    const second = await vault.mint('EMP-0042', { tenant: 'acme', type: 'EMP', purpose: 'chat', now: now + 1000 });
    assert.equal(second.token, first.token);
    assert.equal(second.expiresAt, first.expiresAt, 'mint must not silently extend retention');

    const chat = await vault.resolve('EMP_001', { tenant: 'acme', purpose: 'chat', now: now + 1000 });
    assert.equal(chat.ok, true);
    assert.equal(chat.value, 'EMP-0042');
    assert.equal(chat.type, 'EMP');

    const wrongTenant = await vault.resolve('EMP_001', { tenant: 'beta', purpose: 'chat', now });
    assert.equal(wrongTenant.ok, false);
    assert.equal(wrongTenant.reason, 'not_found');

    const wrongPurpose = await vault.resolve('EMP_001', { tenant: 'acme', purpose: 'support', now });
    assert.equal(wrongPurpose.ok, false);
    assert.equal(wrongPurpose.reason, 'purpose_mismatch');

    const incident = await vault.mint('EMP-0042', { tenant: 'acme', type: 'EMP', purpose: 'incident', now });
    assert.equal(incident.token, 'EMP_001', 'same value/tenant/type keeps the token across purposes');
    const incidentResolve = await vault.resolve('EMP_001', { tenant: 'acme', purpose: 'incident', now: now + 1000 });
    assert.equal(incidentResolve.ok, true);
    assert.equal(incidentResolve.value, 'EMP-0042');

    const beta = await vault.mint('EMP-0042', { tenant: 'beta', type: 'EMP', purpose: 'chat', now });
    assert.equal(beta.token, 'EMP_001');
    const betaResolve = await vault.resolve('EMP_001', { tenant: 'beta', purpose: 'chat', now });
    assert.equal(betaResolve.value, 'EMP-0042');
    const acmeStill = await vault.resolve('EMP_001', { tenant: 'acme', purpose: 'chat', now });
    assert.equal(acmeStill.value, 'EMP-0042');

    assert.deepEqual(deriveKey(KEY, KEY_ID), deriveKey(KEY, KEY_ID));
    assert.notDeepEqual(deriveKey(KEY, KEY_ID), deriveKey(KEY, 'test-v2'));
    assert.equal(
      valueId(deriveKey(KEY, KEY_ID), 'acme', 'EMP', 'EMP-0042'),
      valueId(deriveKey(KEY, KEY_ID), 'acme', 'EMP', 'EMP-0042'),
    );

    const stat = await fsp.stat(file);
    assert.equal(modeOf(stat), 0o600, 'vault file must be 0600');
    const integrity = await vault.verifyIntegrity();
    assert.equal(integrity.ok, true);
    assert.equal(integrity.counts.entries, 2);
    assert.equal(integrity.counts.tokens, 2);
  });

  await test('vault: key-file provisioning works (entrypoint path)', async () => {
    const file = await tempPath('keyfile');
    const keyFile = path.join(path.dirname(file), 'vault.key');
    const hexKey = '0123456789abcdef'.repeat(4);
    await fsp.writeFile(keyFile, `${hexKey}\n`, { mode: 0o600 });

    const vault = await createVault({ vault: { path: file, keyFile, keyId: KEY_ID } });
    const now = 1_700_000_000_000;
    const minted = await vault.mint('EMP-9000', { tenant: 'acme', type: 'EMP', purpose: 'chat', now });
    assert.equal(minted.token, 'EMP_001');
    const resolved = await vault.resolve(minted.token, { tenant: 'acme', purpose: 'chat', now });
    assert.equal(resolved.ok, true);
    assert.equal(resolved.value, 'EMP-9000');

    // The entrypoint exports HARNESS_PII_VAULT_KEY_FILE instead of passing a key.
    const saved = process.env.HARNESS_PII_VAULT_KEY_FILE;
    process.env.HARNESS_PII_VAULT_KEY_FILE = keyFile;
    try {
      const envVault = await createVault({ vault: { path: path.join(path.dirname(file), 'env.json'), keyId: KEY_ID } });
      const envMinted = await envVault.mint('EMP-9001', { tenant: 'acme', type: 'EMP', purpose: 'chat', now });
      assert.equal(envMinted.token, 'EMP_001');
      assert.equal((await envVault.resolve(envMinted.token, { tenant: 'acme', purpose: 'chat', now })).value, 'EMP-9001');
    } finally {
      if (saved === undefined) delete process.env.HARNESS_PII_VAULT_KEY_FILE;
      else process.env.HARNESS_PII_VAULT_KEY_FILE = saved;
    }
  });

  await test('vault: chat/incident/support TTLs expire at the scoped boundary', async () => {
    const file = await tempPath('ttl');
    const now = 1_700_000_000_000;
    const vault = await createVault({ vault: { path: file, key: KEY, keyId: KEY_ID } });

    await vault.mint('EMP-1000', { tenant: 'acme', type: 'EMP', purpose: 'chat', now });
    await vault.mint('EMP-2000', { tenant: 'acme', type: 'EMP', purpose: 'incident', now });
    await vault.mint('EMP-3000', { tenant: 'acme', type: 'EMP', purpose: 'support', now });

    assert.equal((await vault.resolve('EMP_001', { tenant: 'acme', purpose: 'chat', now: now + TTL_MS.chat - 1 })).ok, true);
    assert.equal((await vault.resolve('EMP_001', { tenant: 'acme', purpose: 'chat', now: now + TTL_MS.chat })).reason, 'expired');
    assert.equal((await vault.resolve('EMP_002', { tenant: 'acme', purpose: 'incident', now: now + TTL_MS.incident - 1 })).ok, true);
    assert.equal((await vault.resolve('EMP_002', { tenant: 'acme', purpose: 'incident', now: now + TTL_MS.incident })).reason, 'expired');
    assert.equal((await vault.resolve('EMP_003', { tenant: 'acme', purpose: 'support', now: now + TTL_MS.support - 1 })).ok, true);
    assert.equal((await vault.resolve('EMP_003', { tenant: 'acme', purpose: 'support', now: now + TTL_MS.support })).reason, 'expired');

    const short = await vault.mint('EMP-4000', {
      tenant: 'acme', type: 'EMP', purpose: 'chat', now, ttlMs: 1000,
    });
    assert.equal((await vault.resolve(short.token, { tenant: 'acme', purpose: 'chat', now: now + 999 })).ok, true);
    assert.equal((await vault.resolve(short.token, { tenant: 'acme', purpose: 'chat', now: now + 1000 })).reason, 'expired');
  });

  await test('vault: parallel cross-process mints keep atomic, unique sequence tokens', async () => {
    const file = await tempPath('concurrent');
    const modulePath = fileURLToPath(new URL('./vault.js', import.meta.url));
    const workerCode = `
      const { pathToFileURL } = await import('node:url');
      const { createVault } = await import(pathToFileURL(process.env.PII_VAULT_MODULE).href);
      const vault = await createVault({
        lockTimeoutMs: 30000,
        vault: {
          path: process.env.PII_VAULT_PATH,
          key: process.env.PII_VAULT_KEY,
          keyId: process.env.PII_KEY_ID,
        },
      });
      const worker = Number(process.env.PII_WORKER);
      const count = Number(process.env.PII_COUNT);
      for (let i = 0; i < count; i += 1) {
        await vault.mint('worker-' + worker + '-' + i, {
          tenant: 'acme', type: 'SKU', purpose: 'chat',
        });
      }
    `;

    function runWorker(index, count) {
      return new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ['--input-type=module', '-e', workerCode], {
          env: {
            ...process.env,
            PII_VAULT_MODULE: modulePath,
            PII_VAULT_PATH: file,
            PII_VAULT_KEY: KEY,
            PII_KEY_ID: KEY_ID,
            PII_WORKER: String(index),
            PII_COUNT: String(count),
          },
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let stderr = '';
        child.stderr.on('data', (chunk) => { stderr += chunk; });
        child.on('error', reject);
        child.on('close', (code) => {
          if (code === 0) resolve();
          else reject(new Error(`worker ${index} exited ${code}: ${stderr.trim()}`));
        });
      });
    }

    const workers = 4;
    const perWorker = 15;
    await Promise.all(Array.from({ length: workers }, (_, index) => runWorker(index, perWorker)));

    const state = JSON.parse(await fsp.readFile(file, 'utf8'));
    const entries = Object.values(state.entries);
    assert.equal(entries.length, workers * perWorker);
    assert.equal(new Set(entries.map((entry) => entry.token)).size, workers * perWorker);
    assert.equal(state.counters['acme\u0000SKU'], workers * perWorker);
    assert.equal(entries.every((entry) => /^SKU_\d{3,}$/.test(entry.token)), true);

    const stat = await fsp.stat(file);
    assert.equal(modeOf(stat), 0o600);
    const files = await fsp.readdir(path.dirname(file));
    assert.equal(files.some((name) => name.includes('.tmp-')), false, 'no temp files left behind');
    assert.equal(files.some((name) => name.endsWith('.lock')), false, 'no lock left behind');

    const vault = await createVault({ vault: { path: file, key: KEY, keyId: KEY_ID } });
    const integrity = await vault.verifyIntegrity({ strict: true });
    assert.equal(integrity.ok, true);
    assert.equal(integrity.counts.entries, workers * perWorker);
    const sample = entries[0];
    const resolved = await vault.resolve(sample.token, { tenant: 'acme', purpose: 'chat' });
    assert.equal(resolved.ok, true);
    assert.equal(resolved.value, sample.value);
  });

  await test('vault: integrity check detects tampering and startup is fail-closed', async () => {
    const file = await tempPath('integrity');
    const vault = await createVault({ vault: { path: file, key: KEY, keyId: KEY_ID } });
    await vault.mint('EMP-0042', { tenant: 'acme', type: 'EMP', purpose: 'chat' });

    const state = JSON.parse(await fsp.readFile(file, 'utf8'));
    const entry = Object.values(state.entries)[0];
    entry.value = `${entry.value}-tampered`;
    await fsp.writeFile(file, JSON.stringify(state), { mode: 0o600 });

    const report = await vault.verifyIntegrity();
    assert.equal(report.ok, false);
    assert.ok(report.problems.includes('entry_hmac_mismatch'));
    await rejectCode(vault.verifyIntegrity({ strict: true }), 'VAULT_INTEGRITY_FAILED');
    await rejectCode(
      createVault({ vault: { path: file, key: KEY, keyId: KEY_ID } }),
      'VAULT_INTEGRITY_FAILED',
    );

    const savedPath = process.env.HARNESS_PII_VAULT_PATH;
    delete process.env.HARNESS_PII_VAULT_PATH;
    try {
      await rejectCode(
        createVault({ vault: { path: undefined, key: KEY, keyId: KEY_ID } }),
        'VAULT_PATH_MISSING',
      );
    } finally {
      if (savedPath !== undefined) process.env.HARNESS_PII_VAULT_PATH = savedPath;
    }

    const corrupt = path.join(path.dirname(file), 'corrupt.json');
    await fsp.writeFile(corrupt, '{not-json', { mode: 0o600 });
    await rejectCode(
      createVault({ vault: { path: corrupt, key: KEY, keyId: KEY_ID } }),
      'VAULT_CORRUPT',
    );
  });

  await test('vault: mint failures throw, resolve failures return (never throw)', async () => {
    const file = await tempPath('polarity');
    const vault = await createVault({ vault: { path: file, key: KEY, keyId: KEY_ID } });
    await rejectCode(vault.mint('x', { type: 'EMP', purpose: 'not-a-purpose' }), 'VAULT_PURPOSE_UNKNOWN');
    await rejectCode(vault.mint('', { type: 'EMP', purpose: 'chat' }), 'VAULT_VALUE_INVALID');
    await rejectCode(vault.mint('x', { type: 'NOPE', purpose: 'chat' }), 'VAULT_TYPE_INVALID');

    const unknown = await vault.resolve('EMP_999', { tenant: 'acme', purpose: 'chat' });
    assert.deepEqual(unknown, { ok: false, reason: 'not_found' });
    const malformed = await vault.resolve('not a token', { tenant: 'acme', purpose: 'chat' });
    assert.deepEqual(malformed, { ok: false, reason: 'bad_token' });

    const savedKey = process.env.HARNESS_PII_VAULT_KEY;
    const savedFile = process.env.HARNESS_PII_VAULT_KEY_FILE;
    delete process.env.HARNESS_PII_VAULT_KEY;
    delete process.env.HARNESS_PII_VAULT_KEY_FILE;
    try {
      await rejectCode(createVault({ vault: { path: file, keyId: KEY_ID } }), 'VAULT_KEY_MISSING');
    } finally {
      if (savedKey !== undefined) process.env.HARNESS_PII_VAULT_KEY = savedKey;
      if (savedFile !== undefined) process.env.HARNESS_PII_VAULT_KEY_FILE = savedFile;
    }
  });

  await test('restore: holdback reassembles placeholders split across streamed chunks', async () => {
    const file = await tempPath('holdback');
    const vault = await createVault({ vault: { path: file, key: KEY, keyId: KEY_ID } });
    const now = Date.now();
    const { token } = await vault.mint('EMP-0042', { tenant: 'acme', type: 'EMP', purpose: 'chat', now });

    const restorer = createRestorer(vault);
    let output = '';
    output += await restorer.push('Employee ', { tenant: 'acme', purpose: 'chat', now });
    assert.equal(output, 'Employee ');
    output += await restorer.push('EMP', { tenant: 'acme', purpose: 'chat', now });
    assert.equal(output, 'Employee ');
    assert.equal(restorer.pending, 'EMP');
    output += await restorer.push('_0', { tenant: 'acme', purpose: 'chat', now });
    assert.equal(output, 'Employee ');
    assert.equal(restorer.pending, 'EMP_0');
    output += await restorer.push('01 wrote', { tenant: 'acme', purpose: 'chat', now });
    assert.equal(output, `Employee EMP-0042 wrote`);
    assert.equal(await restorer.flush({ tenant: 'acme', purpose: 'chat', now }), '');
    assert.equal(output.includes(token), false);

    const second = createRestorer(vault);
    assert.equal(await second.push(`ref ${token}`, { tenant: 'acme', purpose: 'chat', now }), 'ref ');
    assert.equal(second.pending, token);
    assert.equal(await second.push(' next', { tenant: 'acme', purpose: 'chat', now }), 'EMP-0042 next');

    assert.equal(await restore(`one ${token}.`, vault, { tenant: 'acme', purpose: 'chat', now }), 'one EMP-0042.');
    assert.equal(safeCut('plain text'), 'plain text'.length);
    assert.equal(safeCut('x EMP_0'), 2);

    // index.js adapts the vault to a resolver function; that shape must work too.
    const adapter = createRestorer({ resolve: async (candidate) => (candidate === token ? 'EMP-0042' : undefined) });
    assert.equal(await adapter.push(token.slice(0, 3)), '');
    assert.equal(await adapter.push(`${token.slice(3)} `), 'EMP-0042 ');
  });

  await test('restore: every failure path preserves the token and never emits raw', async () => {
    const file = await tempPath('restore-failure');
    const vault = await createVault({ vault: { path: file, key: KEY, keyId: KEY_ID } });

    assert.equal(await restore('EMP_999', vault), 'EMP_999');
    const throwingVault = { resolve: async () => { throw new Error('boom'); } };
    assert.equal(await restore('EMAIL_001', throwingVault), 'EMAIL_001');
    const failedVault = { resolve: async () => ({ ok: false, reason: 'expired' }) };
    assert.equal(await restore('SKU_001', failedVault), 'SKU_001');
    const malformedVault = { resolve: async () => ({ ok: true, value: 12345 }) };
    assert.equal(await restore('BIN_001', malformedVault), 'BIN_001');

    const restorer = createRestorer(throwingVault);
    assert.equal(await restorer.push('x SKU_9'), 'x ');
    assert.equal(await restorer.push('99 '), 'SKU_999 ');
    assert.equal(await restorer.flush(), '');
  });

  await test('idempotency: every pattern redacts, restored raw re-redacts to identical tokens', async () => {
    const file = await tempPath('idempotency');
    const vault = await createVault({ vault: { path: file, key: KEY, keyId: KEY_ID } });
    const now = Date.now();
    const ctx = { tenant: 'acme', purpose: 'chat', now };
    const text = 'Mail ana.kowalska@example.com: employee EMP-0042, op_17, SKU-12345, ORDER-AB-12345, BIN-12 and L-07.';

    async function tokenize(input) {
      const spans = analyze(input);
      const rows = [];
      let output = '';
      let last = 0;
      for (const span of spans) {
        const value = input.slice(span.start, span.end);
        const minted = await vault.mint(value, { tenant: 'acme', type: span.type, purpose: 'chat', now });
        rows.push({ type: span.type, value, token: minted.token });
        output += input.slice(last, span.start);
        output += minted.token;
        last = span.end;
      }
      output += input.slice(last);
      return { output, rows };
    }

    const first = await tokenize(text);
    assert.equal(first.rows.length, 7);
    for (const row of first.rows) {
      assert.equal(first.output.includes(row.value), false, `${row.type} raw value must not remain`);
    }

    const restored = await restore(first.output, vault, ctx);
    assert.equal(restored, text);

    const second = await tokenize(restored);
    assert.deepEqual(second.rows, first.rows, 'restored raw must mint the identical tokens');
    assert.equal(second.output, first.output, 'second redaction pass must be stable');
  });

  const passed = results.filter((result) => result.ok).length;
  const failed = results.length - passed;
  console.log(`# ${passed}/${results.length} passed, ${failed} failed`);
  if (failed > 0) {
    console.log(`# temp directories kept for debugging: ${tempDirs.join(', ')}`);
    process.exitCode = 1;
  } else {
    await Promise.all(tempDirs.map((dir) => fsp.rm(dir, { recursive: true, force: true })));
    process.exitCode = 0;
  }
}

main().catch((error) => {
  console.error('not ok - harness failure');
  console.error(error && error.stack ? error.stack : String(error));
  process.exitCode = 1;
});
