#!/usr/bin/env node
/*
 * PII Restore service self-test — dependency-free, synthetic data only.
 *
 * Exercises the real service/main.js against a fake plugin loopback:
 *   1. the shared secret arrives through HARNESS_PII_RESTORE_SECRET_FILE
 *      (the env var is deliberately absent, mirroring OpenChamber's guest
 *      service allowlist);
 *   2. the outbound auth header is x-harness-pii-secret and the upstream body
 *      is the exact tokens JSON;
 *   3. inbound Bearer auth is enforced and the restored pair passes through;
 *   4. with no secret available (missing file), the service fails closed (500)
 *      without calling upstream.
 *
 * Run from the extension directory (`node service/self-test.js`) or from the
 * repository root (`node extensions/pii-restore/service/self-test.js`).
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

function serviceEnv(port, pluginPort, secretFile) {
  const env = {
    ...process.env,
    OPENCHAMBER_SERVICE_PORT: String(port),
    OPENCHAMBER_SERVICE_TOKEN: HOST_TOKEN,
    HARNESS_PII_RESTORE_PORT: String(pluginPort),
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

async function main() {
  const pluginPort = await freePort();
  const servicePort = await freePort();
  const failPort = await freePort();
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pii-restore-self-test-'));
  const secretFile = path.join(tempDir, 'restore.secret');
  fs.writeFileSync(secretFile, SECRET + '\n', { mode: 0o600 });
  fs.chmodSync(secretFile, 0o600);

  let fake = null;
  let first = null;
  let second = null;

  try {
    fake = await startFakePlugin(pluginPort);

    first = spawnService(servicePort, serviceEnv(servicePort, pluginPort, secretFile));
    await waitForService(servicePort, 'service (secret from file)');
    pass('service /health returns 200');

    const base = 'http://127.0.0.1:' + servicePort;
    const unauthorized = await request(base + '/restore', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tokens: [PII_TOKEN] }),
    });
    assert(unauthorized.status === 401, 'expected 401 without Bearer, got ' + unauthorized.status);
    pass('service /restore without Bearer returns 401');

    const authorized = await request(base + '/restore', {
      method: 'POST',
      headers: {
        Authorization: 'Bearer ' + HOST_TOKEN,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ tokens: [PII_TOKEN] }),
    });
    assert(authorized.status === 200, 'expected 200, got ' + authorized.status + ': ' + authorized.text);
    assert(
      authorized.json &&
        authorized.json.restored &&
        authorized.json.restored[PII_TOKEN] === RAW_VALUE,
      'response did not contain the restored pair: ' + authorized.text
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

    await stopService(first);
    first = null;

    second = spawnService(failPort, serviceEnv(failPort, pluginPort, path.join(tempDir, 'missing.secret')));
    await waitForService(failPort, 'service (secret file missing)');
    const failClosed = await request('http://127.0.0.1:' + failPort + '/restore', {
      method: 'POST',
      headers: {
        Authorization: 'Bearer ' + HOST_TOKEN,
        'Content-Type': 'application/json',
      },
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
    pass('service fails closed with 500 when the secret is unavailable');
  } finally {
    await stopService(first);
    await stopService(second);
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
