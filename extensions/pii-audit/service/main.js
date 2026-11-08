// PII Audit Log — extension service (host runtime, plain Node, no build step).
//
// Role: read-only audit browser. The panel cannot read files directly, so it
// calls serviceRequest POST /audit with filters + paging; this process tails
// the PII plugin's append-only audit.jsonl (newest-first) and answers with
// metadata rows only. Raw values NEVER appear here: entries carry only token,
// value_hmac, entity type, decision and policy version (the plugin never
// writes raw values to the audit file in the first place).
//
// POST /restore is a thin loopback forwarder cloned from the pii-restore
// service: the exact token list is forwarded to the PII plugin loopback
// (http://127.0.0.1:7331/restore) and the answer is passed straight back.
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
//     When it is absent the /restore route fails closed (500) instead of
//     calling upstream unauthenticated. /audit keeps working: metadata stays
//     browsable while values stay masked.
//
// Tail budget: at most TAIL_BUDGET bytes are read from the END of audit.jsonl
// per /audit request (older entries outside the window are not scanned). Lines
// that do not parse as JSON are skipped — this tolerates both a partial first
// line (the window starts mid-line) and a partial last line (a concurrent
// append racing the read). Page size is capped at MAX_PAGE_SIZE.

'use strict';

const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const HOST_PORT = Number(process.env.OPENCHAMBER_SERVICE_PORT);
const HOST_TOKEN = process.env.OPENCHAMBER_SERVICE_TOKEN || '';
if (!HOST_PORT || !HOST_TOKEN) {
  console.error('[pii-audit] OPENCHAMBER_SERVICE_PORT and OPENCHAMBER_SERVICE_TOKEN are required');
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

// Tail-scan budget: the newest ~1 MiB of audit.jsonl per request.
const TAIL_BUDGET = 1024 * 1024;
// Hard cap on lines parsed per request, bounding CPU on dense files.
const MAX_SCAN_LINES = 20000;
// Page-size cap: one page (and one /restore batch) never exceeds this.
const MAX_PAGE_SIZE = 200;
const DEFAULT_PAGE_SIZE = 50;

// Audit file location. The PII plugin writes <state>/audit.jsonl (default
// ~/.local/share/pii-plugin/audit.jsonl); the env override is for manual and
// test runs only.
const DEFAULT_AUDIT_FILE = path.join(
  os.homedir(),
  '.local',
  'share',
  'pii-plugin',
  'audit.jsonl'
);

// Default handoff location written by the PII plugin (see header comment).
const DEFAULT_SECRET_FILE = path.join(
  os.homedir(),
  '.local',
  'share',
  'pii-plugin',
  'restore.secret'
);

function resolveAuditFile() {
  const direct = (process.env.HARNESS_PII_AUDIT_FILE || '').trim();
  return direct || DEFAULT_AUDIT_FILE;
}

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
    console.info('[pii-audit] restore forward: tokens=' + tokens.length);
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
          (text) => {
            console.info('[pii-audit] restore upstream status=' + upRes.statusCode + ' tokens=' + tokens.length);
            resolve({ status: upRes.statusCode || 502, body: text });
          },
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

// Read at most the last TAIL_BUDGET bytes of the audit file. Returns the
// text plus whether the window starts mid-file (in which case the first line
// is a partial line and must be dropped by the caller).
function readTail(file) {
  let stat;
  try {
    stat = fs.statSync(file);
  } catch (err) {
    return { text: '', truncated: false, size: 0 };
  }
  if (!stat.isFile() || stat.size === 0) return { text: '', truncated: false, size: stat.size };
  const start = Math.max(0, stat.size - TAIL_BUDGET);
  const length = stat.size - start;
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.alloc(length);
    const bytesRead = fs.readSync(fd, buf, 0, length, start);
    if (bytesRead !== length) {
      // Short read: the file changed under us (truncated/rotated) between
      // statSync and readSync. Buffer.alloc zero-fills the remainder, so
      // serving it would fabricate bytes; answer "no rows" instead.
      return { text: '', truncated: false, size: stat.size };
    }
    return { text: buf.toString('utf8'), truncated: start > 0, size: stat.size };
  } finally {
    try {
      fs.closeSync(fd);
    } catch (err) {}
  }
}

function asStringArray(value) {
  if (!Array.isArray(value)) return [];
  return value.filter((item) => typeof item === 'string' && item.length > 0);
}

// Decision/direction filter. The panel sends "all" | "mint" | "restore" |
// "block":
//   - restore = direction "restore" (a token turned back into its raw value at
//     an output boundary; it keeps the mint row's tokenize decision).
//   - block   = decision "block" or "shadow_block". Block rows mint no token, so
//     they only ever appear as mint-direction events.
//   - mint    = every other mint-direction event (direction absent or "mint")
//     with a tokenize-family decision, i.e. tokenize or shadow_tokenize.
//   - all     = no filter.
// Legacy exact values still work: "tokenize" matches the tokenize family and
// any other non-empty value matches the decision exactly.
function decisionMatches(entry, filter) {
  if (!filter || filter === 'all') return true;
  const isRestore = entry.direction === 'restore';
  if (filter === 'restore') return isRestore;
  if (filter === 'block') return entry.decision === 'block' || entry.decision === 'shadow_block';
  if (filter === 'mint') {
    return !isRestore && (entry.decision === 'tokenize' || entry.decision === 'shadow_tokenize');
  }
  if (filter === 'tokenize') {
    return entry.decision === 'tokenize' || entry.decision === 'shadow_tokenize';
  }
  return entry.decision === filter;
}

function applyFilters(entries, filters) {
  const types = new Set(asStringArray(filters.types));
  const sessions = new Set(asStringArray(filters.sessions));
  const decision = typeof filters.decision === 'string' ? filters.decision : 'all';
  const dateFrom = Number(filters.dateFrom);
  const dateTo = Number(filters.dateTo);
  const hasFrom = Number.isFinite(dateFrom);
  const hasTo = Number.isFinite(dateTo);
  const search = typeof filters.search === 'string' ? filters.search.trim().toLowerCase() : '';
  return entries.filter((entry) => {
    if (types.size > 0 && !types.has(entry.entity_type)) return false;
    if (sessions.size > 0 && !sessions.has(entry.session_id)) return false;
    if (!decisionMatches(entry, decision)) return false;
    if (hasFrom && !(typeof entry.ts === 'number' && entry.ts >= dateFrom)) return false;
    if (hasTo && !(typeof entry.ts === 'number' && entry.ts <= dateTo)) return false;
    if (search) {
      const haystack = [
        entry.token,
        entry.entity_type,
        entry.session_id,
        entry.decision,
        entry.direction,
        entry.rule,
        entry.seam,
        entry.recognizer,
        entry.value_hmac,
      ]
        .filter((part) => typeof part === 'string' && part.length > 0)
        .join('\n')
        .toLowerCase();
      if (haystack.indexOf(search) === -1) return false;
    }
    return true;
  });
}

function queryAudit(filters, page, pageSize) {
  const tail = readTail(resolveAuditFile());
  let lines = tail.text.split('\n');
  // A mid-file window starts with a partial line: drop it.
  if (tail.truncated && lines.length > 0) lines = lines.slice(1);
  if (lines.length > MAX_SCAN_LINES) lines = lines.slice(lines.length - MAX_SCAN_LINES);
  const entries = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line) continue;
    try {
      const parsed = JSON.parse(line);
      // A partial last line from a racing append fails here and is skipped.
      if (parsed && typeof parsed === 'object') entries.push(parsed);
    } catch (err) {
      // Skip unparsable lines (partial writes); never fail the query.
    }
  }
  const filtered = applyFilters(entries, filters || {});
  // Tail-first: newest timestamp first; file order breaks ties.
  const indexed = filtered.map((entry, index) => ({ entry, index }));
  indexed.sort((a, b) => {
    const ta = typeof a.entry.ts === 'number' ? a.entry.ts : -Infinity;
    const tb = typeof b.entry.ts === 'number' ? b.entry.ts : -Infinity;
    if (tb !== ta) return tb - ta;
    return b.index - a.index;
  });
  const rows = indexed.map((item) => item.entry);
  const total = rows.length;
  const safePageSize = Math.min(
    MAX_PAGE_SIZE,
    Math.max(1, Number.isFinite(Number(pageSize)) ? Number(pageSize) : DEFAULT_PAGE_SIZE)
  );
  const pages = Math.max(1, Math.ceil(total / safePageSize));
  const safePage = Math.min(pages, Math.max(1, Number.isFinite(Number(page)) ? Number(page) : 1));
  const start = (safePage - 1) * safePageSize;
  return {
    total,
    rows: rows.slice(start, start + safePageSize),
    // Next 1-based page, or null when this page is the last one.
    cursor: safePage < pages ? safePage + 1 : null,
    page: safePage,
    pageSize: safePageSize,
    pages,
  };
}

const server = http.createServer((req, res) => {
  if (req.headers.authorization !== 'Bearer ' + HOST_TOKEN) {
    sendJson(res, 401, { error: 'unauthorized' });
    return;
  }
  let pathname = '/';
  try {
    pathname = new URL(req.url || '/', 'http://127.0.0.1').pathname;
  } catch (err) {
    sendJson(res, 400, { error: 'bad path' });
    return;
  }

  if (req.method === 'GET' && pathname === '/health') {
    sendJson(res, 200, { ok: true });
    return;
  }

  if (req.method === 'POST' && pathname === '/audit') {
    readBody(req).then(
      (text) => {
        let parsed = null;
        try {
          parsed = JSON.parse(text);
        } catch (err) {
          sendJson(res, 400, { error: 'body must be JSON' });
          return;
        }
        const body = parsed && typeof parsed === 'object' ? parsed : {};
        const result = queryAudit(body.filters || {}, body.page, body.pageSize);
        console.info(
          '[pii-audit] audit query: total=' + result.total + ' page=' + result.page + '/' + result.pages
        );
        sendJson(res, 200, result);
      },
      () => sendJson(res, 400, { error: 'unreadable body' })
    );
    return;
  }

  if (req.method === 'POST' && pathname === '/restore') {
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
        if (tokens.length > MAX_PAGE_SIZE) {
          sendJson(res, 400, { error: 'at most ' + MAX_PAGE_SIZE + ' tokens per batch' });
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
