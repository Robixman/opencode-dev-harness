/**
 * Environment and key-material loading for the harness PII plugin.
 *
 * Everything in this module is dependency-free apart from Node builtins, so it
 * can run both under the OpenCode host (Bun) and under `node` for the self-test.
 */

import { createHash, createHmac, randomBytes } from "node:crypto"
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  statSync,
  writeFileSync,
  writeSync,
} from "node:fs"
import { homedir } from "node:os"
import { dirname, join } from "node:path"

export const DEFAULT_ANALYZER_URL = "http://pii-analyzer:3000"
export const DEFAULT_TIMEOUT_MS = 8000
export const DEFAULT_RESTORE_PORT = 7331
export const DEFAULT_POLICY_VERSION = "pii-v1"
export const DEFAULT_SCOPE = "global"

/**
 * Entity names sent to Presidio's /analyze. Secrets and internal ID patterns are
 * handled by the in-plugin engine instead of Presidio.
 *
 * ORGANIZATION is deliberately absent (operator decision, 2026-11-08): the
 * analyzer's spaCy conf keeps ORGANIZATION in labels_to_ignore anyway ("has
 * many false positives") and its mints were the single largest false-positive
 * family. The tokenizer still handles the type if an operator re-adds it.
 */
export const DEFAULT_ENTITIES = Object.freeze([
  "EMAIL_ADDRESS",
  "PHONE_NUMBER",
  "CREDIT_CARD",
  "IBAN_CODE",
  "PERSON",
  "LOCATION",
  "IP_ADDRESS",
])

function envValue(env, name) {
  const value = env ? env[name] : undefined
  return typeof value === "string" ? value : undefined
}

function truthy(value) {
  if (value === undefined) return false
  return /^(1|true|yes|on)$/i.test(String(value).trim())
}

function positiveInt(value, fallback) {
  const parsed = Number.parseInt(String(value ?? ""), 10)
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback
}

function portNumber(value, fallback) {
  const parsed = Number.parseInt(String(value ?? ""), 10)
  return Number.isFinite(parsed) && parsed >= 0 && parsed <= 65535 ? parsed : fallback
}

export function parseMode(raw) {
  const value = String(raw ?? "").trim().toLowerCase()
  if (value === "off") return "off"
  if (value === "shadow") return "shadow"
  return "enforce"
}

export function parseEntities(raw) {
  if (raw === undefined || String(raw).trim() === "") return [...DEFAULT_ENTITIES]
  const entities = String(raw)
    .split(/[,\s]+/)
    .map((item) => item.trim().toUpperCase())
    .filter(Boolean)
  return entities.length > 0 ? [...new Set(entities)] : [...DEFAULT_ENTITIES]
}

/**
 * Resolve the complete plugin configuration once at load time. `mode` is part of
 * `policyVersion`, so caches and audit entries cannot silently mix modes.
 */
export function loadConfig(env = process.env) {
  const mode = parseMode(envValue(env, "HARNESS_PII_MODE"))
  const stateDir =
    envValue(env, "HARNESS_PII_STATE_DIR") ||
    join(homedir(), ".local", "share", "pii-plugin")
  const rawPolicy = envValue(env, "HARNESS_PII_POLICY_VERSION") || DEFAULT_POLICY_VERSION
  const analyzerUrl =
    envValue(env, "HARNESS_PII_ANALYZER_URL") || DEFAULT_ANALYZER_URL
  return Object.freeze({
    mode,
    analyzerUrl,
    timeoutMs: positiveInt(envValue(env, "HARNESS_PII_TIMEOUT_MS"), DEFAULT_TIMEOUT_MS),
    entities: parseEntities(envValue(env, "HARNESS_PII_ENTITIES")),
    /**
     * Complementary multilingual pass (operator decision, 2026-11-08): a
     * second /analyze call with the sidecar's fallback language ("xx" →
     * xx_ent_wiki_sm) runs ONLY when the primary pass found no NER-family hit
     * (PERSON/LOCATION/ORG). A primary hit is final even when it is an
     * over-wide span. Set HARNESS_PII_MULTILINGUAL=0 to disable the extra
     * call.
     */
    multilangLanguage: !/^(0|false|no|off)$/i.test(
      String(envValue(env, "HARNESS_PII_MULTILINGUAL") ?? "true").trim(),
    )
      ? "xx"
      : undefined,
    ipAllowlist: String(envValue(env, "HARNESS_PII_IP_ALLOWLIST") ?? "")
      .split(/[,\s]+/)
      .map((item) => item.trim())
      .filter(Boolean),
    stateDir,
    vaultPath: join(stateDir, "vault.jsonl"),
    auditPath: join(stateDir, "audit.jsonl"),
    scope: envValue(env, "HARNESS_PII_SCOPE") || DEFAULT_SCOPE,
    policyVersion: `${rawPolicy}:${mode}`,
    cacheSize: positiveInt(envValue(env, "HARNESS_PII_CACHE_SIZE"), 1500),
    analyzeMaxChars: positiveInt(envValue(env, "HARNESS_PII_ANALYZE_MAX_CHARS"), 50000),
    degradeSecondChance: truthy(envValue(env, "HARNESS_PII_DEGRADE_SECOND_CHANCE")),
    rotateVaultKey: truthy(envValue(env, "HARNESS_PII_VAULT_ROTATE")),
    restoreEnabled: !/^(0|false|no|off)$/i.test(
      String(envValue(env, "HARNESS_PII_RESTORE_ENABLED") ?? "true").trim(),
    ),
    /**
     * Restore vault-known tokens in model output and tool inputs. Without this
     * the UI shows tokens whenever the model copies one, and subagents/tools
     * receive the pseudonym instead of the real value.
     */
    restoreOutput: !/^(0|false|no|off)$/i.test(
      String(envValue(env, "HARNESS_PII_RESTORE_OUTPUT") ?? "true").trim(),
    ),
    /**
     * Force provider transport to HTTP while restore is on. Some provider
     * plugins (openai, xai, azure) default to a WebSocket transport, which
     * bypasses session.http.response; streamed assistant text would keep its
     * tokens. Set HARNESS_PII_HTTP_ONLY=0 to allow WebSocket again.
     */
    httpOnlyTransport: !/^(0|false|no|off)$/i.test(
      String(envValue(env, "HARNESS_PII_HTTP_ONLY") ?? "true").trim(),
    ),
    restoreHost: "127.0.0.1",
    restorePort: portNumber(envValue(env, "HARNESS_PII_RESTORE_PORT"), DEFAULT_RESTORE_PORT),
    vaultKeyFile: envValue(env, "HARNESS_PII_VAULT_KEY_FILE"),
    /**
     * Tools whose arguments must keep tokens instead of being restored to raw
     * values (network egress). Replace the list for MCP search/fetch tools.
     */
    egressTools: String(envValue(env, "HARNESS_PII_EGRESS_TOOLS") ?? "webfetch,websearch")
      .split(/[,\s]+/)
      .map((item) => item.trim())
      .filter(Boolean),
  })
}

export function ensureDir(dir, mode = 0o700) {
  if (!dir || dir === "." || dir === "..") return
  mkdirSync(dir, { recursive: true, mode })
  try {
    chmodSync(dir, mode)
  } catch {
    // Best effort: some bind mounts do not allow chmod.
  }
}

function secureWriteFile(path, data) {
  const fd = openSync(path, "wx", 0o600)
  try {
    writeSync(fd, data)
  } finally {
    closeSync(fd)
  }
  try {
    chmodSync(path, 0o600)
  } catch {
    // Best effort.
  }
}

/**
 * Effective token key material, hashed to 32 bytes.
 *
 * Preference: HARNESS_PII_TOKEN_KEY (the documented global harness key). When it
 * is absent, a per-install 32-byte key is persisted at <stateDir>/token.key with
 * mode 0600 so the plugin still boots and stays deterministic across restarts.
 */
export function loadTokenKey(config, env = process.env) {
  const configured = envValue(env, "HARNESS_PII_TOKEN_KEY")
  if (configured && configured.trim() !== "") {
    return createHash("sha256").update(configured.trim(), "utf8").digest()
  }
  ensureDir(config.stateDir)
  const file = join(config.stateDir, "token.key")
  if (existsSync(file)) {
    return createHash("sha256").update(readFileSync(file)).digest()
  }
  const material = randomBytes(32)
  try {
    secureWriteFile(file, material)
  } catch (error) {
    if (error && error.code === "EEXIST") {
      return createHash("sha256").update(readFileSync(file)).digest()
    }
    throw error
  }
  return createHash("sha256").update(material).digest()
}

/**
 * Shared secret for the loopback restore endpoint. Either explicitly configured
 * (HARNESS_PII_RESTORE_SECRET) or derived from the harness token key, so every
 * plugin process for this install computes the same value.
 */
export function deriveRestoreSecret(tokenKey, env = process.env) {
  const configured = envValue(env, "HARNESS_PII_RESTORE_SECRET")
  if (configured && configured.trim() !== "") return configured.trim()
  return createHmac("sha256", tokenKey)
    .update("harness-pii-restore:v1", "utf8")
    .digest("hex")
}

/**
 * Materialise the effective restore secret at <stateDir>/restore.secret (0600).
 *
 * OpenChamber guest services inherit only an allowlisted env subset, so the
 * pii-restore guest cannot rely on HARNESS_PII_RESTORE_SECRET being present.
 * Written atomically (temp file + rename) so a reader never sees a partial
 * secret. Returns the file path.
 */
export function writeRestoreSecretFile(stateDir, secret, options = {}) {
  const dir = stateDir || join(homedir(), ".local", "share", "pii-plugin")
  ensureDir(dir)
  const path = options.path || join(dir, "restore.secret")
  const temporary = `${path}.${process.pid}.${Date.now()}.${randomBytes(4).toString("hex")}.tmp`
  writeFileSync(temporary, `${String(secret ?? "")}\n`, { mode: 0o600 })
  try {
    chmodSync(temporary, 0o600)
  } catch {
    // Best effort.
  }
  renameSync(temporary, path)
  try {
    chmodSync(path, 0o600)
  } catch {
    // Best effort.
  }
  return path
}

function endsWithNewline(path) {
  try {
    if (statSync(path).size === 0) return true
    const fd = openSync(path, "r")
    try {
      const last = Buffer.alloc(1)
      readSync(fd, last, 0, 1, statSync(path).size - 1)
      return last[0] === 0x0a
    } finally {
      closeSync(fd)
    }
  } catch {
    return true
  }
}

/**
 * Append several complete lines with one open/write/fsync/close.
 *
 * Semantics match appendLineSync per line: a torn tail is sealed with a leading
 * newline instead of being concatenated with the first new record, every line
 * ends with exactly one newline, and the file stays mode 0600. Callers pass
 * already-serialised lines (JSON rows never contain a raw newline). Returns the
 * number of lines written.
 */
export function appendLinesSync(path, lines) {
  const rows = Array.isArray(lines) ? lines : []
  if (rows.length === 0) return 0
  ensureDir(dirname(path))
  // If a previous append was torn without its newline, seal it into its own
  // (loader-skipped) line instead of concatenating the next record onto it.
  const prefix = existsSync(path) && !endsWithNewline(path) ? "\n" : ""
  const fd = openSync(path, "a", 0o600)
  try {
    writeSync(fd, `${prefix}${rows.join("\n")}\n`)
    try {
      // fsync per append: a torn tail must be detectable, and a mapping must be
      // durable before the corresponding audit entry is written.
      fsyncSync(fd)
    } catch {
      // fsync is best effort on exotic filesystems; the write already happened.
    }
  } finally {
    closeSync(fd)
  }
  try {
    chmodSync(path, 0o600)
  } catch {
    // Best effort.
  }
  return rows.length
}

export function appendLineSync(path, line) {
  appendLinesSync(path, [line])
}
