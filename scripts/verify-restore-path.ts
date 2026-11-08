#!/usr/bin/env node
/**
 * Live restore-path probe for the harness PII stack.
 *
 * Run inside a deployed container (or anywhere a PII plugin listens on
 * loopback): `node /path/to/verify-restore-path.ts`. Defaults target the image
 * (PII_PLUGIN_DIR=/opt/harness/pii-plugin,
 * PII_EXT_DIR=/opt/harness/extensions/pii-restore). OPENCODE_PID may name the
 * OpenCode server; otherwise /proc is scanned for an "opencode ... serve"
 * cmdline and its HARNESS_PII_* vars are imported (never printed).
 *
 * D1: plugin /health is up. D4: x-harness-pii-secret works, legacy
 * x-pii-restore-secret does not. D2: live restore matches a fresh VaultStore
 * for every tokenize token in the audit log. D3: the guest service finds the
 * secret via the plugin-written file, not env; D3b: full panel->service->
 * plugin chain restores >=1 value; D3c: empty HOME and no secret fails closed
 * (500). node:fetch only (no curl); never appends to vault/audit files; prints
 * counts and tokens only; exits non-zero on any failure.
 */
import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { createServer } from 'node:net'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const PII_PLUGIN_DIR = process.env.PII_PLUGIN_DIR || '/opt/harness/pii-plugin'
const PII_EXT_DIR = process.env.PII_EXT_DIR || '/opt/harness/extensions/pii-restore'
const SERVICE_ENTRY = join(PII_EXT_DIR, 'service', 'main.js')
const HOST_TOKEN = 'verify-restore-path-' + process.pid
const PROBE_TIMEOUT_MS = 4000
const START_TIMEOUT_MS = 6000
const STOP_TIMEOUT_MS = 2000
const results = []
let failed = false

function record(name, ok, detail) {
  if (ok === false) failed = true
  results.push({ name, ok })
  console.log(`${ok === true ? 'PASS' : ok === false ? 'FAIL' : 'SKIP'} ${name} — ${detail}`)
}

function loadEnvFromPid(pid) {
  try {
    for (const pair of readFileSync(`/proc/${pid}/environ`).toString('utf8').split('\0')) {
      const index = pair.indexOf('=')
      if (index <= 0) continue
      const key = pair.slice(0, index)
      if (key.startsWith('HARNESS_PII_') && process.env[key] === undefined) process.env[key] = pair.slice(index + 1)
    }
  } catch {}
}
function detectOpencodeEnv() {
  if (process.env.OPENCODE_PID) return loadEnvFromPid(process.env.OPENCODE_PID)
  let entries = []
  try {
    entries = readdirSync('/proc')
  } catch {
    return
  }
  for (const name of entries) {
    if (!/^\d+$/.test(name)) continue
    try {
      const cmdline = readFileSync(`/proc/${name}/cmdline`).toString('utf8').replace(/\0/g, ' ')
      if (cmdline.includes('opencode') && cmdline.includes('serve')) return loadEnvFromPid(name)
    } catch {}
  }
}

async function request(url, options) {
  const response = await fetch(url, { ...options, signal: AbortSignal.timeout(PROBE_TIMEOUT_MS) })
  const text = await response.text()
  let json = null
  try {
    json = JSON.parse(text)
  } catch {}
  return { status: response.status, text, json }
}
function restoreCall(port, headers, tokens) {
  return request(`http://127.0.0.1:${port}/restore`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify({ tokens }),
  })
}
function readAuditTokens(path) {
  if (!existsSync(path)) return []
  const seen = new Set()
  for (const line of readFileSync(path, 'utf8').split('\n')) {
    if (line.trim() === '') continue
    try {
      const entry = JSON.parse(line)
      // Restore rows reuse decision=tokenize for the same token. Reading them
      // as mint rows would double-count (and could add a repaired-label token),
      // so keep this probe on mint rows: absent direction means mint.
      if (entry && entry.direction !== 'restore' && entry.decision === 'tokenize' && typeof entry.token === 'string') {
        seen.add(entry.token)
      }
    } catch {}
  }
  return [...seen]
}
function resolveSecret(stateDir) {
  const direct = (process.env.HARNESS_PII_RESTORE_SECRET || '').trim()
  if (direct) return direct
  const file = process.env.HARNESS_PII_RESTORE_SECRET_FILE || join(stateDir, 'restore.secret')
  try {
    return readFileSync(file, 'utf8').trim()
  } catch {
    return ''
  }
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = createServer()
    server.unref()
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address()
      server.close(() => resolve(port))
    })
  })
}
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
function spawnService(port, env) {
  const child = spawn(process.execPath, [SERVICE_ENTRY], { env, stdio: ['ignore', 'ignore', 'pipe'] })
  let stderr = ''
  child.stderr.on('data', (chunk) => {
    stderr += chunk.toString()
  })
  return { child, stderr: () => stderr.trim() }
}
async function waitForService(entry, port) {
  const deadline = Date.now() + START_TIMEOUT_MS
  while (Date.now() < deadline) {
    if (entry.child.exitCode !== null || entry.child.signalCode !== null) {
      throw new Error('service exited: ' + (entry.stderr() || 'no stderr'))
    }
    try {
      const response = await fetch(`http://127.0.0.1:${port}/health`, {
        headers: { Authorization: 'Bearer ' + HOST_TOKEN },
        signal: AbortSignal.timeout(1000),
      })
      if (response.status === 200) return
    } catch {}
    await delay(120)
  }
  throw new Error('service /health did not answer within ' + START_TIMEOUT_MS + 'ms')
}
function stopService(entry) {
  const child = entry && entry.child
  if (!child || child.exitCode !== null || child.signalCode !== null) return Promise.resolve()
  return new Promise((resolve) => {
    const done = () => {
      clearTimeout(timer)
      resolve()
    }
    const timer = setTimeout(() => {
      try {
        child.kill('SIGKILL')
      } catch {}
    }, STOP_TIMEOUT_MS)
    child.once('exit', done)
    try {
      child.kill('SIGTERM')
    } catch {
      done()
    }
  })
}
function serviceEnv(port, restorePort, overrides) {
  const env = {
    ...process.env,
    OPENCHAMBER_SERVICE_PORT: String(port),
    OPENCHAMBER_SERVICE_TOKEN: HOST_TOKEN,
    HARNESS_PII_RESTORE_PORT: String(restorePort),
    ...overrides,
  }
  // OpenChamber never passes the secret to a guest service; exercise the file.
  delete env.HARNESS_PII_RESTORE_SECRET
  delete env.HARNESS_PII_RESTORE_SECRET_FILE
  // The production default derives the secret file from HOME. When the plugin
  // runs with a custom state dir and HOME stays real, point the service at the
  // plugin's actual file so the handoff is still exercised; the no-secret probe
  // overrides HOME and must keep the default lookup.
  if (process.env.HARNESS_PII_STATE_DIR && !(overrides && 'HOME' in overrides)) {
    env.HARNESS_PII_RESTORE_SECRET_FILE = join(stateDir, 'restore.secret')
  }
  return env
}

// Config: state dir, restore port, audit tokens, secret.
detectOpencodeEnv()
let config = null
try {
  const configModule = await import(pathToFileURL(join(PII_PLUGIN_DIR, 'config.ts')).href)
  if (typeof configModule.loadConfig === 'function') config = configModule.loadConfig(process.env)
} catch {}
const stateDir = (config && config.stateDir) || join(homedir(), '.local', 'share', 'pii-plugin')
const restorePort =
  (config && config.restorePort) || Number(process.env.HARNESS_PII_RESTORE_PORT || 7331) || 7331
const tokens = readAuditTokens(join(stateDir, 'audit.jsonl'))
const secret = resolveSecret(stateDir)
const probeToken = tokens[0] || 'EMAIL_000000000000'

// OpenCode loads config + plugins lazily, on the first location-scoped API
// request. A headless container has no UI traffic, so the plugin (and its
// restore server) never starts until one arrives. Send that request ourselves
// so a fresh stack can be probed without opening the UI first: find the
// managed `opencode serve` process, read its port and password from /proc, and
// GET /api/config with basic auth (username "opencode").
async function triggerLazyInit() {
  let pid = process.env.OPENCODE_PID || null
  if (!pid) {
    let entries = []
    try {
      entries = readdirSync('/proc')
    } catch {
      return false
    }
    for (const name of entries) {
      if (!/^\d+$/.test(name)) continue
      try {
        const cmdline = readFileSync(`/proc/${name}/cmdline`).toString('utf8')
        if (cmdline.includes('opencode') && cmdline.includes('serve')) {
          pid = name
          break
        }
      } catch {}
    }
  }
  if (!pid) return false
  let argv = []
  let env = ''
  try {
    argv = readFileSync(`/proc/${pid}/cmdline`).toString('utf8').split('\0').filter(Boolean)
    env = readFileSync(`/proc/${pid}/environ`).toString('utf8')
  } catch {
    return false
  }
  const portIndex = argv.indexOf('--port')
  const port = portIndex >= 0 ? argv[portIndex + 1] : null
  let password = ''
  for (const pair of env.split('\0')) {
    if (pair.startsWith('OPENCODE_PASSWORD=')) {
      password = pair.slice('OPENCODE_PASSWORD='.length)
      break
    }
    if (pair.startsWith('OPENCODE_SERVER_PASSWORD=')) {
      password = pair.slice('OPENCODE_SERVER_PASSWORD='.length)
    }
  }
  if (!/^\d+$/.test(String(port)) || !password) return false
  try {
    const auth = 'Basic ' + Buffer.from('opencode:' + password).toString('base64')
    const response = await fetch(`http://127.0.0.1:${port}/api/config`, {
      headers: { authorization: auth, accept: 'application/json' },
      signal: AbortSignal.timeout(20000),
    })
    return response.status === 200
  } catch {
    return false
  }
}

// D1: the plugin loopback is up.
let healthy = false
try {
  const response = await fetch(`http://127.0.0.1:${restorePort}/health`, {
    signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
  })
  healthy = response.status === 200
} catch {}
if (!healthy) {
  console.log('  restore loopback not up; triggering OpenCode lazy initialization (GET /api/config)')
  if (await triggerLazyInit()) {
    for (let attempt = 0; attempt < 30 && !healthy; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 1000))
      try {
        const response = await fetch(`http://127.0.0.1:${restorePort}/health`, {
          signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
        })
        healthy = response.status === 200
      } catch {}
    }
  }
}
if (!healthy) {
  record(
    'D1',
    false,
    `no 200 from 127.0.0.1:${restorePort}/health within ${PROBE_TIMEOUT_MS}ms (before and after a lazy-initialization trigger)`,
  )
  for (const name of ['D4', 'D4b', 'D2', 'D3', 'D3b', 'D3c']) {
    record(name, null, 'not run: restore endpoint unreachable')
  }
  console.log(`\n${results.length} checks, ${results.length} not passed`)
  process.exit(1)
}
record('D1', true, `127.0.0.1:${restorePort}/health returned 200`)

// D4: current header accepted, legacy header rejected.
if (!secret) {
  record('D4', false, 'no restore secret in env or ' + join(stateDir, 'restore.secret'))
  record('D4b', null, 'not run: no secret to probe with')
} else {
  const current = await restoreCall(restorePort, { 'x-harness-pii-secret': secret }, [probeToken])
  record('D4', current.status === 200, `x-harness-pii-secret -> HTTP ${current.status}`)
  const legacy = await restoreCall(restorePort, { 'x-pii-restore-secret': secret }, [probeToken])
  record('D4b', legacy.status === 401, `legacy x-pii-restore-secret -> HTTP ${legacy.status} (expected 401)`)
}

// D2: live restore == fresh VaultStore over the same state.
if (tokens.length === 0) {
  record('D2', null, 'not run: no decision=tokenize entries in ' + join(stateDir, 'audit.jsonl'))
} else if (!secret) {
  record('D2', false, 'no secret: cannot query the live endpoint')
} else if (!existsSync(join(stateDir, 'vault.jsonl')) || !existsSync(join(stateDir, 'vault.key'))) {
  record('D2', false, `vault files missing under ${stateDir}`)
} else {
  try {
    const live = await restoreCall(restorePort, { 'x-harness-pii-secret': secret }, tokens)
    const vaultModule = await import(pathToFileURL(join(PII_PLUGIN_DIR, 'vault.ts')).href)
    const vault = new vaultModule.VaultStore(stateDir)
    let localCount = 0
    for (const token of tokens) if (vault.lookup(token) !== undefined) localCount += 1
    const liveCount =
      live.json && live.json.restored && typeof live.json.restored === 'object' ? Object.keys(live.json.restored).length : -1
    record(
      'D2',
      live.status === 200 && liveCount === localCount,
      `tokens=${tokens.length} live_restored=${liveCount} vault_restored=${localCount}`,
    )
  } catch (error) {
    record('D2', false, 'probe failed: ' + (error && error.message ? error.message : String(error)))
  }
}

// D3 / D3b: the guest service resolves the secret from the file.
const servicePort = await freePort()
const serviceTokens = tokens.length > 0 ? tokens.slice(0, 50) : [probeToken]
let service = null
let failService = null
let emptyHome = null
try {
  service = spawnService(servicePort, serviceEnv(servicePort, restorePort))
  await waitForService(service, servicePort)
  const answer = await restoreCall(servicePort, { Authorization: 'Bearer ' + HOST_TOKEN }, serviceTokens)
  record('D3', answer.status !== 500, `service /restore -> HTTP ${answer.status} (secret found via file)`)
  const restoredCount =
    answer.json && answer.json.restored && typeof answer.json.restored === 'object'
      ? Object.keys(answer.json.restored).length
      : 0
  record(
    'D3b',
    answer.status === 200 && restoredCount >= 1,
    `panel->service->plugin -> HTTP ${answer.status}, restored=${restoredCount}`,
  )
} catch (error) {
  record('D3', false, 'service start/probe failed: ' + (error && error.message ? error.message : String(error)))
  record('D3b', null, 'not run: service was not reachable')
} finally {
  await stopService(service)
}

// D3c: no secret anywhere => fail closed (500).
try {
  emptyHome = mkdtempSync(join(tmpdir(), 'pii-restore-nosecret-'))
  const failPort = await freePort()
  failService = spawnService(failPort, serviceEnv(failPort, restorePort, { HOME: emptyHome }))
  await waitForService(failService, failPort)
  const answer = await restoreCall(failPort, { Authorization: 'Bearer ' + HOST_TOKEN }, serviceTokens)
  record('D3c', answer.status === 500, `no secret file -> HTTP ${answer.status} (expected 500)`)
} catch (error) {
  record('D3c', false, 'fail-closed probe failed: ' + (error && error.message ? error.message : String(error)))
} finally {
  await stopService(failService)
  if (emptyHome) rmSync(emptyHome, { recursive: true, force: true })
}

const passed = results.filter((entry) => entry.ok === true).length
console.log(`\n${passed}/${results.length} checks passed`)
process.exit(failed ? 1 : 0)
