/**
 * In-process caches.
 *
 * Analysis/redaction cache: LRU keyed by sha256(text) + policy_version. The mode
 * is embedded in policy_version, so a shadow run can never reuse enforce
 * decisions (or vice versa).
 *
 * Session skip set: per-session set of part hashes already analysed. It bounds
 * steady-state NER work to new content, and also prevents re-auditing the same
 * part on every step of a long session.
 */

import { createHash } from "node:crypto"

export function hashText(text) {
  return createHash("sha256").update(String(text ?? ""), "utf8").digest("hex")
}

export function cacheKey(text, policyVersion) {
  return `${hashText(text)}|${policyVersion ?? "unknown"}`
}

export class LruCache {
  constructor(maxEntries = 1500) {
    this.max = Math.max(1, Number(maxEntries) || 1500)
    this.map = new Map()
  }

  get size() {
    return this.map.size
  }

  has(key) {
    return this.map.has(key)
  }

  get(key) {
    if (!this.map.has(key)) return undefined
    const value = this.map.get(key)
    this.map.delete(key)
    this.map.set(key, value)
    return value
  }

  set(key, value) {
    if (this.map.has(key)) this.map.delete(key)
    this.map.set(key, value)
    while (this.map.size > this.max) {
      const oldest = this.map.keys().next()
      if (oldest.done) break
      this.map.delete(oldest.value)
    }
    return value
  }

  clear() {
    this.map.clear()
  }
}

export class SessionSkip {
  constructor(options = {}) {
    this.maxSessions = Math.max(1, Number(options.maxSessions) || 200)
    this.maxPartsPerSession = Math.max(1, Number(options.maxPartsPerSession) || 5000)
    this.sessions = new Map()
  }

  has(sessionId, partHash) {
    const set = this.sessions.get(String(sessionId ?? ""))
    return set ? set.has(partHash) : false
  }

  add(sessionId, partHash) {
    const key = String(sessionId ?? "")
    let set = this.sessions.get(key)
    if (!set) {
      set = new Set()
      this.sessions.set(key, set)
      while (this.sessions.size > this.maxSessions) {
        const oldest = this.sessions.keys().next()
        if (oldest.done) break
        this.sessions.delete(oldest.value)
      }
    }
    set.add(partHash)
    while (set.size > this.maxPartsPerSession) {
      const oldest = set.values().next()
      if (oldest.done) break
      set.delete(oldest.value)
    }
  }

  clearSession(sessionId) {
    this.sessions.delete(String(sessionId ?? ""))
  }

  clear() {
    this.sessions.clear()
  }
}
