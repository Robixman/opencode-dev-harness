/**
 * Diagnostics sink for harness-pii.
 *
 * The OpenCode host's stdio is piped nowhere, so console.error alone discards
 * every diagnostic. Write the same line to a file as well, using the vault-style
 * append helper (creates the directory, fsyncs, chmods 0600).
 *
 * Iron rule: never log message text, token values or raw values — only codes,
 * counts, timestamps and safe error summaries.
 */

import { homedir } from "node:os"
import { join } from "node:path"
import { appendLineSync } from "./config.ts"

/**
 * Diagnostics file path. HARNESS_PII_LOG wins; otherwise <state>/pii.log. The
 * state-dir default is duplicated here (instead of importing loadConfig) to keep
 * this module tiny and import-cycle-free.
 */
export function logPath(env = process.env) {
  const direct = env?.HARNESS_PII_LOG
  if (typeof direct === "string" && direct.trim() !== "") return direct.trim()
  const stateDir =
    env?.HARNESS_PII_STATE_DIR || join(homedir(), ".local", "share", "pii-plugin")
  return join(stateDir, "pii.log")
}

let resolvedPath

function currentPath() {
  if (resolvedPath === undefined) {
    try {
      resolvedPath = logPath()
    } catch {
      resolvedPath = null
    }
  }
  return resolvedPath
}

/**
 * Write one diagnostic line to stderr and the diagnostics file. Never throws:
 * logging must not break a request or plugin load.
 */
export function log(message) {
  try {
    console.error(`[harness-pii] ${message}`)
  } catch {
    // Stderr may be closed; the file sink still applies.
  }
  try {
    const path = currentPath()
    if (!path) return
    appendLineSync(path, `${new Date().toISOString()} ${String(message)}`)
  } catch {
    // Diagnostics are best effort.
  }
}
