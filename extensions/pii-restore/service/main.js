// PII Restore — extension service (host runtime, plain Node, no build step).
//
// Role: tiny loopback forwarder. The panel cannot reach the network, so it
// calls serviceRequest POST /restore; this process forwards the exact token
// list to the PII plugin loopback (http://127.0.0.1:7331/restore) and passes
// the answer straight back. Lookup-only: no list/enumerate endpoint exists
// here or upstream.
//
// Auth contract (per-install shared secret):
//   - Inbound (host -> this service): Authorization: Bearer <OPENCHAMBER_SERVICE_TOKEN>
//     (set by the OpenChamber host at spawn; checked on every request).
//   - Outbound (this service -> plugin): x-harness-pii-secret: <restore secret>
//     (the header the plugin's restore server accepts and documents).
//   - Secret source: OpenChamber spawns guest services with a strict env
//     allowlist (PATH, HOME, TMPDIR, locale and XDG dirs; nothing else), so the
//     per-install restore secret can never reach this process as an env var.
//     The PII plugin instead materialises it at
//     ~/.local/share/pii-plugin/restore.secret (mode 0600, same user) whenever
//     its restore server is enabled; this service reads that file on each
//     request. HARNESS_PII_RESTORE_SECRET / HARNESS_PII_RESTORE_SECRET_FILE
//     still win when set, for manual and test runs only.
//     The value is NEVER hardcoded, never logged, and never sent to the panel.
//     When it is absent the service fails closed (500) instead of calling
//     upstream unauthenticated.
//
// /session-events exists only because the manifest subscribes to turn-finished
// with content (the transcript grant that scopes restore to this session's
// model-bound context). Events are acknowledged and dropped: this extension
// keeps no transcript, no vault, and no raw values anywhere. Raw PII lives
// only in the panel's in-memory restored view until the user clears it.

'use strict';

const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const HOST_PORT = Number(process.env.OPENCHAMBER_SERVICE_PORT);
const HOST_TOKEN = process.env.OPENCHAMBER_SERVICE_TOKEN || '';
if (!HOST_PORT || !HOST_TOKEN) {
  console.error('[pii-restore] OPENCHAMBER_SERVICE_PORT and OPENCHAMBER_SERVICE_TOKEN are required');
  process.exit(1);
}

// Upstream plugin loopback. Host stays loopback; the port is overridable so
// the self-test can point at a fake plugin.
const UPSTREAM_HOST = '127.0.0.1';
const UPSTREAM_PORT = (() => {
  const parsed = Number(process.env.HARNESS_PII_RESTORE_PORT || 7331);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 7331;
})();
const UPSTREAM_PATH = '/restore';
const SECRET_HEADER = 'x-harness-pii-secret';
const UPSTREAM_TIMEOUT_MS = 15000;
const BODY_LIMIT = 256 * 1024;

// Default handoff location written by the PII plugin (see header comment).
const DEFAULT_SECRET_FILE = path.join(
  os.homedir(),
  '.local',
  'share',
  'pii-plugin',
  'restore.secret'
);

// Env overrides exist for manual/test runs; the file is the real wiring.
function resolveRestoreSecret() {
  const direct = (process.env.HARNESS_PII_RESTORE_SECRET || '').trim();
  if (direct) return direct;
  const file = process.env.HARNESS_PII_RESTORE_SECRET_FILE || DEFAULT_SECRET_FILE;
  try {
    return fs.readFileSync(file, 'utf8').trim();
  } catch (err) {
    return '';
  }
}

function sendJson(res, status, body) {
  const text = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(text);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > BODY_LIMIT) {
        reject(new Error('body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function forwardRestore(tokens) {
  return new Promise((resolve) => {
    const secret = resolveRestoreSecret();
    if (!secret) {
      resolve({ status: 500, body: { error: 'restore secret is not configured' } });
      return;
    }
    const payload = JSON.stringify({ tokens });
    const upstream = http.request(
      {
        host: UPSTREAM_HOST,
        port: UPSTREAM_PORT,
        path: UPSTREAM_PATH,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload),
          [SECRET_HEADER]: secret,
        },
        timeout: UPSTREAM_TIMEOUT_MS,
      },
      (upRes) => {
        readBody(upRes).then(
          (text) => resolve({ status: upRes.statusCode || 502, body: text }),
          () => resolve({ status: 502, body: { error: 'unreadable upstream answer' } })
        );
      }
    );
    upstream.on('timeout', () => {
      upstream.destroy();
      resolve({ status: 504, body: { error: 'restore sidecar timed out' } });
    });
    upstream.on('error', () => {
      resolve({ status: 502, body: { error: 'restore sidecar unreachable' } });
    });
    upstream.end(payload);
  });
}

const server = http.createServer((req, res) => {
  if (req.headers.authorization !== 'Bearer ' + HOST_TOKEN) {
    sendJson(res, 401, { error: 'unauthorized' });
    return;
  }
  let path = '/';
  try {
    path = new URL(req.url || '/', 'http://127.0.0.1').pathname;
  } catch (err) {
    sendJson(res, 400, { error: 'bad path' });
    return;
  }

  if (req.method === 'GET' && path === '/health') {
    sendJson(res, 200, { ok: true });
    return;
  }

  // Session-event subscription sink: acknowledge and drop. Never stored.
  if (req.method === 'POST' && path === '/session-events') {
    req.resume();
    req.on('end', () => sendJson(res, 200, { ok: true }));
    return;
  }

  if (req.method === 'POST' && path === '/restore') {
    readBody(req).then(
      (text) => {
        let parsed = null;
        try {
          parsed = JSON.parse(text);
        } catch (err) {
          sendJson(res, 400, { error: 'body must be JSON' });
          return;
        }
        const tokens = parsed && Array.isArray(parsed.tokens) ? parsed.tokens : null;
        if (!tokens || tokens.some((t) => typeof t !== 'string')) {
          sendJson(res, 400, { error: 'tokens must be an array of strings' });
          return;
        }
        forwardRestore(tokens).then((result) => {
          if (typeof result.body === 'string') {
            res.writeHead(result.status, { 'Content-Type': 'application/json' });
            res.end(result.body);
          } else {
            sendJson(res, result.status, result.body);
          }
        });
      },
      () => sendJson(res, 400, { error: 'unreadable body' })
    );
    return;
  }

  sendJson(res, 404, { error: 'not-found' });
});

// Bind loopback only. Only the host proxy ever dials this port.
server.listen(HOST_PORT, '127.0.0.1');
