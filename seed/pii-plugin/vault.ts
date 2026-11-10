/**
 * Append-only encrypted token vault.
 *
 * Layout under <stateDir>:
 *   vault.jsonl            one JSON record per line, mode 0600
 *   vault.key              current AES-256 data key, 32 raw bytes, mode 0600
 *   vault-keys/<key_id>.key archived data keys, mode 0600
 *
 * Record: { v: 1, ts, key_id, token, nonce, ciphertext }
 * ciphertext is AES-256-GCM over the raw value with the token as AAD; the GCM
 * auth tag is appended to the ciphertext bytes. Each append is one O_APPEND
 * write followed by fsync, so a torn tail is the only possible corruption and
 * the loader skips it.
 *
 * Rotation: replace vault.key (or call rotate()); the previous key is archived
 * under its key_id, so old entries remain decryptable.
 */

import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto"
import {
  chmodSync,
  existsSync,
  readFileSync,
  readdirSync,
  renameSync,
  statSync,
  writeFileSync,
} from "node:fs"
import { dirname, join, resolve } from "node:path"
import { appendLineSync, ensureDir } from "./config.ts"

const KEY_BYTES = 32
const NONCE_BYTES = 12
const TAG_BYTES = 16

function keyIdFor(key) {
  return `dk_${createHash("sha256").update(key).digest("hex").slice(0, 16)}`
}

function normaliseKeyMaterial(buffer) {
  if (Buffer.isBuffer(buffer) && buffer.length === KEY_BYTES) return buffer
  return createHash("sha256").update(buffer).digest()
}

function readKeyFile(path) {
  const buffer = readFileSync(path)
  if (buffer.length === 0) return null
  return normaliseKeyMaterial(buffer)
}

function writeKeyFile(path, key) {
  ensureDir(dirname(path))
  const temporary = `${path}.${process.pid}.${Date.now()}.tmp`
  writeFileSync(temporary, key, { mode: 0o600 })
  renameSync(temporary, path)
  try {
    chmodSync(path, 0o600)
  } catch {
    // Best effort.
  }
}

export class VaultStore {
  constructor(stateDir, options = {}) {
    this.stateDir = stateDir
    this.vaultPath = options.vaultPath || join(stateDir, "vault.jsonl")
    this.keysDir = join(stateDir, "vault-keys")
    this.currentKeyPath = options.keyFile || join(stateDir, "vault.key")
    ensureDir(stateDir)
    ensureDir(this.keysDir)
    this.keys = new Map()
    this.records = new Map()
    this.decrypted = new Map()
    this.currentId = null
    this.signature = null
    this.reloadListeners = new Set()
    this.loadKeys(Boolean(options.rotate))
    this.loadRecords()
    this.signature = this.fileSignature()
  }

  get keyId() {
    return this.currentId
  }

  archiveKey(keyId, key) {
    const path = join(this.keysDir, `${keyId}.key`)
    if (existsSync(path)) return
    try {
      writeFileSync(path, key, { flag: "wx", mode: 0o600 })
      try {
        chmodSync(path, 0o600)
      } catch {
        // Best effort.
      }
    } catch (error) {
      if (!error || error.code !== "EEXIST") throw error
    }
  }

  loadKeys(rotate) {
    if (existsSync(this.keysDir)) {
      for (const entry of readdirSync(this.keysDir)) {
        if (!entry.endsWith(".key")) continue
        const keyId = entry.slice(0, -4)
        try {
          const key = readKeyFile(join(this.keysDir, entry))
          if (key) this.keys.set(keyId, key)
        } catch {
          // A missing/corrupt archived key makes its entries unrestorable, but
          // must not stop the vault from opening.
        }
      }
    }

    let current = null
    if (existsSync(this.currentKeyPath)) {
      current = readKeyFile(this.currentKeyPath)
    }
    if (current) {
      const keyId = keyIdFor(current)
      this.keys.set(keyId, current)
      this.currentId = keyId
      this.archiveKey(keyId, current)
    }

    if (!current || rotate) {
      const next = randomBytes(KEY_BYTES)
      const keyId = keyIdFor(next)
      writeKeyFile(this.currentKeyPath, next)
      this.keys.set(keyId, next)
      this.currentId = keyId
      this.archiveKey(keyId, next)
    }
  }

  loadRecords() {
    if (!existsSync(this.vaultPath)) return
    let raw
    try {
      raw = readFileSync(this.vaultPath, "utf8")
    } catch {
      return
    }
    if (raw === "") return
    const lines = raw.split("\n")
    // Drop the trailing empty segment from a normal newline, or a non-empty
    // line that was written without its terminating newline (torn tail).
    lines.pop()
    for (const line of lines) {
      if (line.trim() === "") continue
      let record
      try {
        record = JSON.parse(line)
      } catch {
        continue
      }
      if (
        !record ||
        record.v !== 1 ||
        typeof record.token !== "string" ||
        typeof record.key_id !== "string" ||
        typeof record.nonce !== "string" ||
        typeof record.ciphertext !== "string"
      ) {
        continue
      }
      const list = this.records.get(record.token) ?? []
      list.push(record)
      this.records.set(record.token, list)
    }
  }

  fileSignature() {
    try {
      const info = statSync(this.vaultPath)
      return `${info.size}:${info.mtimeMs}`
    } catch {
      return null
    }
  }

  /**
   * Cheap file-based backstop for sibling plugin instances: a token minted and
   * appended by another instance is only in the file, not in this map. Called
   * only after an in-memory miss so the hit path stays allocation-free.
   *
   * The check runs before an in-memory hit in lookup()/has() as well: an
   * externally shrunk file (operator wipe, key reset) must not be masked by this
   * instance's memory — ghosts the file no longer holds must stop restoring.
   */
  refreshFromDiskIfChanged() {
    const signature = this.fileSignature()
    if (signature === this.signature) return false
    this.signature = signature
    this.records = new Map()
    this.loadRecords()
    this.pruneDecrypted()
    this.emitReload()
    return true
  }

  /**
   * Drop cached raw values whose token the records set no longer holds, so a
   * wiped/deleted vault file wins over this process's memory. Append-driven
   * refreshes keep the cached values of tokens still on disk.
   */
  pruneDecrypted() {
    for (const token of [...this.decrypted.keys()]) {
      if (!this.records.has(token)) this.decrypted.delete(token)
    }
  }

  /**
   * Subscribe to out-of-band vault changes (external append, wipe, rotation).
   * The restore reverse index uses this to re-seed, so a vault file that shrank
   * stops rewriting raw values in the Provider copy. Returns an unsubscribe fn.
   */
  onReload(listener) {
    if (typeof listener !== "function") return () => {}
    this.reloadListeners.add(listener)
    return () => {
      this.reloadListeners.delete(listener)
    }
  }

  emitReload() {
    for (const listener of [...this.reloadListeners]) {
      try {
        listener()
      } catch {
        // A broken subscriber must never break vault lookups.
      }
    }
  }

  decrypt(record) {
    const key = this.keys.get(record.key_id)
    if (!key) return undefined
    try {
      const payload = Buffer.from(record.ciphertext, "base64")
      if (payload.length <= TAG_BYTES) return undefined
      const ciphertext = payload.subarray(0, payload.length - TAG_BYTES)
      const tag = payload.subarray(payload.length - TAG_BYTES)
      const nonce = Buffer.from(record.nonce, "base64")
      const decipher = createDecipheriv("aes-256-gcm", key, nonce)
      decipher.setAAD(Buffer.from(record.token, "utf8"))
      decipher.setAuthTag(tag)
      return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8")
    } catch {
      return undefined
    }
  }

  encrypt(value, token) {
    const key = this.keys.get(this.currentId)
    if (!key) throw new Error("harness-pii: current vault key is unavailable")
    const nonce = randomBytes(NONCE_BYTES)
    const cipher = createCipheriv("aes-256-gcm", key, nonce)
    cipher.setAAD(Buffer.from(token, "utf8"))
    const ciphertext = Buffer.concat([cipher.update(String(value), "utf8"), cipher.final(), cipher.getAuthTag()])
    return { nonce: nonce.toString("base64"), ciphertext: ciphertext.toString("base64") }
  }

  lookup(token) {
    if (typeof token !== "string") return undefined
    // Check the file first: an external wipe must win over this process's
    // memory, or a deleted/shrunk vault keeps serving ghosts from cache.
    try {
      this.refreshFromDiskIfChanged()
    } catch {
      // A transformed/unreadable vault stays available from memory.
    }
    if (this.decrypted.has(token)) return this.decrypted.get(token)
    let list = this.records.get(token)
    if (!list || list.length === 0) {
      if (this.refreshFromDiskIfChanged()) list = this.records.get(token)
    }
    if (!list || list.length === 0) return undefined
    for (let index = list.length - 1; index >= 0; index -= 1) {
      const value = this.decrypt(list[index])
      if (value !== undefined) {
        this.decrypted.set(token, value)
        return value
      }
    }
    return undefined
  }

  has(token) {
    if (typeof token !== "string") return false
    try {
      this.refreshFromDiskIfChanged()
    } catch {
      // On a broken stat the in-memory view stays authoritative for this call.
    }
    return this.records.has(token)
  }

  /** Token keys currently loaded (used to seed the in-memory reverse index). */
  tokens() {
    // A sibling plugin instance may have appended since this instance loaded;
    // labels/holds must see those tokens too.
    this.refreshFromDiskIfChanged()
    return [...this.records.keys()]
  }

  append(token, value) {
    if (typeof token !== "string" || token === "") {
      throw new Error("harness-pii: refusing to vault an empty token")
    }
    const existing = this.records.get(token)
    if (existing && existing.length > 0) {
      const previous = this.lookup(token)
      if (previous === value) {
        return { deduped: true, token, key_id: existing[existing.length - 1].key_id }
      }
    }
    const encrypted = this.encrypt(value, token)
    const record = {
      v: 1,
      ts: Date.now(),
      key_id: this.currentId,
      token,
      nonce: encrypted.nonce,
      ciphertext: encrypted.ciphertext,
    }
    appendLineSync(this.vaultPath, JSON.stringify(record))
    const list = this.records.get(token) ?? []
    list.push(record)
    this.records.set(token, list)
    this.decrypted.set(token, String(value))
    return { deduped: false, token, key_id: record.key_id, ts: record.ts }
  }

  rotate() {
    if (this.currentId) {
      const current = this.keys.get(this.currentId)
      if (current) this.archiveKey(this.currentId, current)
    }
    const next = randomBytes(KEY_BYTES)
    writeKeyFile(this.currentKeyPath, next)
    const keyId = keyIdFor(next)
    this.keys.set(keyId, next)
    this.currentId = keyId
    this.archiveKey(keyId, next)
    return keyId
  }
}

/**
 * Module-level singleton keyed by the resolved vault/key paths. Every plugin
 * load that shares this module registry then observes the same in-memory map;
 * the file refresh above stays the correctness backstop across registries.
 * Only the vault is shared — cache/skip/audit stay per-instance so the restore
 * server still has exactly one owning instance.
 */
const vaultStores = new Map()

export function getVaultStore(stateDir, options = {}) {
  const vaultPath = options.vaultPath || join(stateDir, "vault.jsonl")
  const keyFile = options.keyFile || join(stateDir, "vault.key")
  const key = `${resolve(vaultPath)}|${resolve(keyFile)}`
  const existing = vaultStores.get(key)
  if (existing) return existing
  const store = new VaultStore(stateDir, { ...options, vaultPath, keyFile })
  vaultStores.set(key, store)
  return store
}

export const vaultInternals = Object.freeze({ keyIdFor, normaliseKeyMaterial })
