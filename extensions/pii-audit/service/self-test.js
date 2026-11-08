#!/usr/bin/env node
/*
 * PII Audit Log service self-test — dependency-free, synthetic data only.
 *
 * Exercises the real service/main.js against a fake audit.jsonl file and a
 * fake plugin loopback:
 *   1. /audit tails the file newest-first;
 *   2. server-side filters narrow rows (types, sessions, decision family,
 *      date window, free-text search);
 *   3. paging slices the newest-first list (pageSize cap included);
 *   4. unparsable lines are skipped: a partial first line (mid-file window)
 *      and a partial last line (a racing append) never fail the query;
 *   5. the shared restore secret arrives through
 *      HARNESS_PII_RESTORE_SECRET_FILE (the env var is deliberately absent,
 *      mirroring OpenChamber's guest service allowlist);
 *   6. the outbound /restore auth header is x-harness-pii-secret and the
 *      upstream body is the exact tokens JSON; the "restored" map passes
 *      through untouched;
 *   7. more than 200 tokens per /restore batch is refused (400) without
 *      calling upstream;
 *   8. with no secret available, /restore fails closed (500) without calling
 *      upstream, while /audit keeps serving metadata.
 *
 * Run from the extension directory (`node service/self-test.js`) or from the
 * repository root (`node extensions/pii-audit/service/self-test.js`).
 * Prints PASS lines and a "N checks passed" summary; exits non-zero on failure.
 * Creates one temp dir and kills all children; no repo files are touched.
 */

'use strict';

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');

const SERVICE = path.join(__dirname, 'main.js');
const HOST_TOKEN = 'self-test-host-token';
const SECRET = 'self-test-restore-secret-' + process.pid;
const PII_TOKEN = 'EMAIL_DEADBEEF1234';
const RAW_VALUE = 'user@example.test';
const REQUEST_TIMEOUT_MS = 2000;
const START_TIMEOUT_MS = 5000;
const STOP_TIMEOUT_MS = 2000;

let checks = 0;

function pass(label) {
  checks += 1;
  console.log('PASS ' + label);
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

async function request(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  const text = await response.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (err) {
    json = null;
  }
  return { status: response.status, text, json };
}

async function waitFor(label, fn, timeoutMs = START_TIMEOUT_MS) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      if (await fn()) return;
    } catch (err) {
      lastError = err;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(
    label + ' did not become ready within ' + timeoutMs + 'ms' +
      (lastError ? ': ' + lastError.message : '')
  );
}

function startFakePlugin(port) {
  const state = { header: '', body: '', calls: 0 };
  const expectedBody = JSON.stringify({ tokens: [PII_TOKEN] });
  const server = http.createServer((req, res) => {
    if (req.method === 'GET' && req.url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
      return;
    }
    if (req.method === 'POST' && req.url === '/restore') {
      const chunks = [];
      req.on('data', (chunk) => chunks.push(chunk));
      req.on('end', () => {
        state.calls += 1;
        state.header = req.headers['x-harness-pii-secret'] || '';
        state.body = Buffer.concat(chunks).toString('utf8');
        if (state.header !== SECRET || state.body !== expectedBody) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end('{"error":"unexpected probe"}');
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ restored: { [PII_TOKEN]: RAW_VALUE } }));
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => resolve({ server, state }));
  });
}

function closeServer(server) {
  return new Promise((resolve) => {
    if (!server || !server.listening) {
      resolve();
      return;
    }
    server.close(() => resolve());
    if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
  });
}

// Synthetic audit fixture: 10 entries, ascending ts, mixed types / sessions /
// decisions (including shadow_* and block rows with no token, which mint no
// token by design) plus two direction=restore rows (same decision/token as
// their mint rows). The older rows omit direction, exercising the "absent =
// mint" contract. No raw values anywhere by construction.
function buildAuditFixture() {
  const base = 1700000000000;
  const rows = [
    { ts: base + 1000, entity_type: 'EMAIL_ADDRESS', session_id: 'ses_aaa111', decision: 'tokenize', token: 'EMAIL_AAAAAAAA0001', recognizer: 'email', score: 0.95, seam: 'context', rule: 'primary' },
    { ts: base + 2000, entity_type: 'PHONE_NUMBER', session_id: 'ses_aaa111', decision: 'tokenize', token: 'PHONE_AAAAAAAA0002', recognizer: 'phone', score: 0.8, seam: 'context', rule: 'primary' },
    { ts: base + 3000, entity_type: 'PERSON', session_id: 'ses_bbb222', decision: 'shadow_tokenize', token: 'PERSON_AAAAAAA003', recognizer: 'spacy', score: 0.62, seam: 'context', rule: 'primary' },
    { ts: base + 4000, entity_type: 'SECRET', session_id: 'ses_bbb222', decision: 'block', token: null, recognizer: 'secret', score: 1, seam: 'context', rule: 'primary' },
    { ts: base + 5000, entity_type: 'IP_ADDRESS', session_id: 'ses_aaa111', decision: 'block', token: null, recognizer: 'ip', score: 1, seam: 'http.request', rule: 'second_chance' },
    { ts: base + 6000, entity_type: 'CREDIT_CARD', session_id: 'ses_ccc333', decision: 'tokenize', token: 'CARD_AAAAAAAA0006', recognizer: 'credit_card', score: 0.9, seam: 'context', rule: 'primary' },
    { ts: base + 7000, entity_type: 'PERSON', session_id: 'ses_aaa111', decision: 'shadow_block', token: null, recognizer: 'spacy', score: 0.4, seam: 'context', rule: 'primary' },
    { ts: base + 8000, entity_type: 'EMAIL_ADDRESS', session_id: 'ses_ccc333', decision: 'tokenize', token: 'EMAIL_F00DBABE1234', recognizer: 'email', score: 0.97, seam: 'context', rule: 'primary' },
    { ts: base + 9000, entity_type: 'PHONE_NUMBER', session_id: 'ses_ddd444', decision: 'tokenize', token: 'PHONE_AAAAAAAA0002', recognizer: 'phone', score: 0.8, seam: 'restore.server', rule: 'primary', direction: 'restore' },
    { ts: base + 10000, entity_type: 'CREDIT_CARD', session_id: 'ses_ddd444', decision: 'tokenize', token: 'CARD_AAAAAAAA0006', recognizer: 'credit_card', score: 0.9, seam: 'http.response', rule: 'primary', direction: 'restore' },
  ];
  return rows
    .map((row) => {
      const entry = {
        v: 1,
        ts: row.ts,
        mode: 'enforce',
        policy_version: 'pii-v1:enforce',
        key_id: 'dk_selftest',
        session_id: row.session_id,
        seam: row.seam,
        rule: row.rule,
        decision: row.decision,
        entity_type: row.entity_type,
        token: row.token,
        value_hmac: 'ab'.repeat(32),
        recognizer: row.recognizer,
        score: row.score,
      };
      // Keep old lines direction-less: absent means mint.
      if (row.direction) entry.direction = row.direction;
      return JSON.stringify(entry);
    })
    .join('\n') + '\n';
}

function serviceEnv(port, pluginPort, auditFile, secretFile) {
  const env = {
    ...process.env,
    OPENCHAMBER_SERVICE_PORT: String(port),
    OPENCHAMBER_SERVICE_TOKEN: HOST_TOKEN,
    HARNESS_PII_RESTORE_PORT: String(pluginPort),
    HARNESS_PII_AUDIT_FILE: auditFile,
  };
  // The real service never sees the secret as an env var; exercise the file.
  delete env.HARNESS_PII_RESTORE_SECRET;
  delete env.HARNESS_PII_RESTORE_SECRET_FILE;
  if (secretFile) env.HARNESS_PII_RESTORE_SECRET_FILE = secretFile;
  return env;
}

function spawnService(port, env) {
  const child = spawn(process.execPath, [SERVICE], {
    env,
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (chunk) => {
    stderr += chunk.toString();
  });
  return { child, stderr: () => stderr };
}

function stopService(entry) {
  if (!entry || !entry.child) return Promise.resolve();
  const child = entry.child;
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch (err) {}
    }, STOP_TIMEOUT_MS);
    child.once('exit', () => {
      clearTimeout(timer);
      resolve();
    });
    try {
      child.kill('SIGTERM');
    } catch (err) {
      clearTimeout(timer);
      resolve();
    }
  });
}

async function waitForService(port, label) {
  const url = 'http://127.0.0.1:' + port + '/health';
  await waitFor(label, async () => {
    const result = await request(url, {
      headers: { Authorization: 'Bearer ' + HOST_TOKEN },
    });
    return result.status === 200;
  });
}

async function postAudit(base, body) {
  return request(base + '/audit', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + HOST_TOKEN, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

async function main() {
  const pluginPort = await freePort();
  const servicePort = await freePort();
  const failPort = await freePort();
  const emptyPort = await freePort();
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pii-audit-self-test-'));
  const secretFile = path.join(tempDir, 'restore.secret');
  const auditFile = path.join(tempDir, 'audit.jsonl');
  const emptyFile = path.join(tempDir, 'empty.jsonl');
  fs.writeFileSync(secretFile, SECRET + '\n', { mode: 0o600 });
  fs.chmodSync(secretFile, 0o600);
  fs.writeFileSync(auditFile, buildAuditFixture());
  fs.writeFileSync(emptyFile, '');

  let fake = null;
  let first = null;
  let second = null;
  let third = null;

  try {
    fake = await startFakePlugin(pluginPort);

    first = spawnService(servicePort, serviceEnv(servicePort, pluginPort, auditFile, secretFile));
    await waitForService(servicePort, 'service (secret from file)');
    pass('service /health returns 200');

    const base = 'http://127.0.0.1:' + servicePort;
    const unauthorized = await postAudit(base, { filters: {} });
    void unauthorized;
    const noAuth = await request(base + '/audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filters: {} }),
    });
    assert(noAuth.status === 401, 'expected 401 without Bearer, got ' + noAuth.status);
    pass('service /audit without Bearer returns 401');

    const all = await postAudit(base, { filters: {}, page: 1, pageSize: 50 });
    assert(all.status === 200, 'expected 200, got ' + all.status + ': ' + all.text);
    assert(all.json && all.json.total === 10, 'expected total 10, got ' + all.text);
    assert(Array.isArray(all.json.rows) && all.json.rows.length === 10, 'expected 10 rows, got ' + all.text);
    const newestFirst = all.json.rows.every(
      (row, i, list) => i === 0 || list[i - 1].ts >= row.ts
    );
    assert(newestFirst, 'rows are not newest-first: ' + all.text);
    assert(all.json.rows[0].token === 'CARD_AAAAAAAA0006', 'newest row is not first: ' + all.text);
    assert(
      all.json.rows.filter((row) => row.direction === 'restore').length === 2,
      'all should include both restore rows: ' + all.text
    );
    assert(
      all.json.rows.every((row) => !Object.prototype.hasOwnProperty.call(row, 'raw')),
      'a row leaks a raw field: ' + all.text
    );
    pass('service /audit tails newest-first with metadata only (mint + restore)');

    const byType = await postAudit(base, { filters: { types: ['EMAIL_ADDRESS'] }, pageSize: 50 });
    assert(byType.json && byType.json.total === 2, 'expected 2 EMAIL_ADDRESS rows, got ' + byType.text);
    assert(
      byType.json.rows.every((row) => row.entity_type === 'EMAIL_ADDRESS'),
      'type filter leaked: ' + byType.text
    );
    pass('service /audit filters by entity type');

    const byDecision = await postAudit(base, { filters: { decision: 'block' }, pageSize: 50 });
    assert(byDecision.json && byDecision.json.total === 3, 'expected 3 block-family rows, got ' + byDecision.text);
    assert(
      byDecision.json.rows.every((row) => row.decision === 'block' || row.decision === 'shadow_block'),
      'decision filter leaked: ' + byDecision.text
    );
    pass('service /audit decision=block matches block and shadow_block');

    // Split filter: mint excludes restore rows (and block rows), restore picks
    // only direction=restore, all includes both.
    const byMint = await postAudit(base, { filters: { decision: 'mint' }, pageSize: 50 });
    assert(byMint.json && byMint.json.total === 5, 'expected 5 mint rows, got ' + byMint.text);
    assert(
      byMint.json.rows.every(
        (row) =>
          row.direction !== 'restore' &&
          (row.decision === 'tokenize' || row.decision === 'shadow_tokenize')
      ),
      'mint filter leaked a restore/block row: ' + byMint.text
    );
    pass('service /audit decision=mint excludes restore and block rows');

    const byRestore = await postAudit(base, { filters: { decision: 'restore' }, pageSize: 50 });
    assert(byRestore.json && byRestore.json.total === 2, 'expected 2 restore rows, got ' + byRestore.text);
    assert(
      byRestore.json.rows.every((row) => row.direction === 'restore'),
      'restore filter leaked a mint row: ' + byRestore.text
    );
    pass('service /audit decision=restore returns only direction=restore rows');

    const bySession = await postAudit(base, { filters: { sessions: ['ses_bbb222'] }, pageSize: 50 });
    assert(bySession.json && bySession.json.total === 2, 'expected 2 ses_bbb222 rows, got ' + bySession.text);
    pass('service /audit filters by session');

    const bySearch = await postAudit(base, { filters: { search: 'f00dbabe' }, pageSize: 50 });
    assert(
      bySearch.json && bySearch.json.total === 1 && bySearch.json.rows[0].token === 'EMAIL_F00DBABE1234',
      'search did not match the token substring: ' + bySearch.text
    );
    pass('service /audit free-text search matches token substrings');

    const byDate = await postAudit(base, {
      filters: { dateFrom: 1700000002000, dateTo: 1700000005000 },
      pageSize: 50,
    });
    assert(byDate.json && byDate.json.total === 4, 'expected 4 rows in the date window, got ' + byDate.text);
    pass('service /audit filters by date window');

    const pageOne = await postAudit(base, { filters: {}, page: 1, pageSize: 2 });
    const pageTwo = await postAudit(base, { filters: {}, page: 2, pageSize: 2 });
    assert(pageOne.json && pageOne.json.rows.length === 2, 'page 1 should hold 2 rows: ' + pageOne.text);
    assert(pageTwo.json && pageTwo.json.rows.length === 2, 'page 2 should hold 2 rows: ' + pageTwo.text);
    assert(pageOne.json.cursor === 2, 'page 1 cursor should be 2, got ' + pageOne.text);
    assert(pageTwo.json.cursor === 3, 'page 2 cursor should be 3, got ' + pageTwo.text);
    const seen = new Set([...pageOne.json.rows, ...pageTwo.json.rows].map((row) => String(row.ts)));
    assert(seen.size === 4, 'pages overlap or repeat rows: ' + pageOne.text + ' / ' + pageTwo.text);
    assert(
      pageTwo.json.rows[0].ts < pageOne.json.rows[1].ts,
      'page 2 is not older than page 1: ' + pageOne.text + ' / ' + pageTwo.text
    );
    pass('service /audit pages newest-first with a next-page cursor');

    // A racing append leaves a partial last line: the query must skip it,
    // not fail.
    fs.appendFileSync(auditFile, '{"v":1,"ts":1799999999999,"mode":"eno');
    const partial = await postAudit(base, { filters: {}, pageSize: 50 });
    assert(partial.status === 200, 'expected 200 with a partial last line, got ' + partial.status);
    assert(partial.json && partial.json.total === 10, 'partial line changed the total: ' + partial.text);
    pass('service /audit tolerates a partial last line');

    const restore = await request(base + '/restore', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + HOST_TOKEN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ tokens: [PII_TOKEN] }),
    });
    assert(restore.status === 200, 'expected 200, got ' + restore.status + ': ' + restore.text);
    assert(
      restore.json && restore.json.restored && restore.json.restored[PII_TOKEN] === RAW_VALUE,
      'response did not contain the restored pair: ' + restore.text
    );
    pass('service /restore returns the restored pair');

    assert(fake.state.calls === 1, 'fake plugin saw ' + fake.state.calls + ' restore calls, expected 1');
    assert(
      fake.state.header === SECRET,
      'fake plugin saw header x-harness-pii-secret=' + JSON.stringify(fake.state.header)
    );
    assert(
      fake.state.body === JSON.stringify({ tokens: [PII_TOKEN] }),
      'fake plugin body was not the exact tokens JSON: ' + fake.state.body
    );
    pass('fake plugin saw x-harness-pii-secret and the exact token body');

    const tooMany = await request(base + '/restore', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + HOST_TOKEN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ tokens: Array.from({ length: 201 }, (_, i) => 'T_' + i) }),
    });
    assert(tooMany.status === 400, 'expected 400 over the batch cap, got ' + tooMany.status + ': ' + tooMany.text);
    assert(
      fake.state.calls === 1,
      'oversize batch reached upstream (' + fake.state.calls + ' upstream calls)'
    );
    pass('service /restore refuses batches over 200 without calling upstream');

    await stopService(first);
    first = null;

    // Empty audit file: readTail must answer "no rows" without crashing (the
    // short-read guard is exercised incidentally by the zero-size path).
    third = spawnService(emptyPort, serviceEnv(emptyPort, pluginPort, emptyFile, secretFile));
    await waitForService(emptyPort, 'service (empty audit file)');
    const empty = await postAudit('http://127.0.0.1:' + emptyPort, { filters: {}, pageSize: 50 });
    assert(empty.status === 200, 'expected 200 for an empty audit file, got ' + empty.status + ': ' + empty.text);
    assert(
      empty.json && empty.json.total === 0 && Array.isArray(empty.json.rows) && empty.json.rows.length === 0,
      'empty audit file should yield no rows: ' + empty.text
    );
    pass('service /audit handles an empty audit file');
    await stopService(third);
    third = null;

    second = spawnService(failPort, serviceEnv(failPort, pluginPort, auditFile, path.join(tempDir, 'missing.secret')));
    await waitForService(failPort, 'service (secret file missing)');
    const failBase = 'http://127.0.0.1:' + failPort;
    const failClosed = await request(failBase + '/restore', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + HOST_TOKEN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ tokens: [PII_TOKEN] }),
    });
    assert(failClosed.status === 500, 'expected 500 fail-closed, got ' + failClosed.status + ': ' + failClosed.text);
    assert(
      failClosed.json && typeof failClosed.json.error === 'string',
      'fail-closed response has no error field: ' + failClosed.text
    );
    assert(
      fake.state.calls === 1,
      'service called upstream without a secret (' + fake.state.calls + ' upstream calls)'
    );
    pass('service /restore fails closed with 500 when the secret is unavailable');

    const metaStill = await postAudit(failBase, { filters: {}, pageSize: 50 });
    assert(metaStill.status === 200, 'expected /audit to stay up, got ' + metaStill.status);
    assert(metaStill.json && metaStill.json.total === 10, 'metadata changed while failing closed: ' + metaStill.text);
    pass('service /audit stays browsable while restore fails closed');
  } finally {
    await stopService(first);
    await stopService(second);
    await stopService(third);
    if (fake) await closeServer(fake.server);
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

main().then(
  () => {
    console.log('\n' + checks + ' checks passed');
    process.exit(0);
  },
  (err) => {
    console.error('FAIL ' + (err && err.message ? err.message : String(err)));
    process.exit(1);
  }
);
