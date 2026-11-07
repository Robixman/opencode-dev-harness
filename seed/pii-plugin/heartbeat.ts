/**
 * Plugin liveness heartbeat.
 *
 * The entrypoint registers the plugin and the verify gate checks this file's
 * mtime to prove the OpenCode process actually *loaded* the hook — config
 * presence alone cannot prove that. A stale file means the hook ran and then
 * died (the entrypoint removes leftovers at boot); an absent file means the
 * hook never loaded in this boot.
 *
 * Writes are best-effort and synchronous (one small O_TRUNC write per beat);
 * a heartbeat failure must never break redaction. The timer is unref'd so it
 * cannot keep the host process alive.
 */

import { mkdirSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { homedir } from "node:os"

export function heartbeatPath(env = process.env) {
  const direct = env?.HARNESS_PII_HEARTBEAT
  if (typeof direct === "string" && direct.trim() !== "") return direct.trim()
  const stateHome =
    env?.XDG_STATE_HOME || join(homedir(), ".local", "state")
  return join(stateHome, "harness", "pii-plugin.heartbeat")
}

/**
 * Write one beat immediately, then every `intervalMs`. Returns a stop
 * function. Never throws.
 */
export function startHeartbeat(options = {}) {
  const path = options.path || heartbeatPath(options.env)
  const intervalMs = options.intervalMs || 60_000
  let stopped = false
  let timer = null

  const beat = () => {
    if (stopped) return
    try {
      try {
        mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
      } catch {
        // Directory may already exist or the mount may forbid chmod.
      }
      writeFileSync(path, `${Math.floor(Date.now() / 1000)}\n`, { mode: 0o600 })
    } catch {
      // Best effort: redaction must not depend on the heartbeat.
    }
  }

  beat()
  try {
    timer = setInterval(beat, intervalMs)
    if (timer && typeof timer.unref === "function") timer.unref()
  } catch {
    timer = null
  }

  return () => {
    stopped = true
    try {
      if (timer) clearInterval(timer)
    } catch {
      // Ignore teardown errors.
    }
    timer = null
  }
}
