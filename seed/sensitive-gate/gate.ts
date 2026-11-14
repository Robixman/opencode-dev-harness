/**
 * Sensitive gate pipeline (pure, Effect-free).
 *
 * `index.ts` is the OpenCode plugin shell; everything that decides what may be
 * read, and every byte of sanitisation, lives here so the offline self-test can
 * exercise it without the host, an analyzer sidecar or a network.
 *
 * Fail-closed contract: every refusal returns `{ ok: false, code, message }`
 * and never a partial page. The only sanctioned channel to /sensitive is this
 * pipeline; a caller that cannot complete a check refuses.
 */

import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
} from "node:fs"
import { basename, relative, resolve, sep } from "node:path"

import { redactText } from "../pii-plugin/redact.ts"

export const DEFAULT_ROOTS = Object.freeze(["/sensitive", "/workspace"])
export const DEFAULT_MAX_BYTES = 1024 * 1024
export const PAGE_MAX_LINES = 2000
export const PAGE_MAX_BYTES = 50 * 1024
export const LISTING_MAX_ENTRIES = 2000
export const SEARCH_MAX_LINES = 200
export const SEARCH_LINE_CHARS = 2000
export const SEARCH_TIMEOUT_MS = 10_000
export const SEARCH_MAX_BUFFER = 8 * 1024 * 1024
export const DEFAULT_RG_BIN = "/usr/bin/rg"

/** `sensitive_shell`: the only two command shapes the hardened profile allows. */
export const SHELL_ROOT = "/workspace"
export const SHELL_TIMEOUT_MS = 10_000
export const SHELL_MAX_OUTPUT = 1024 * 1024
export const SHELL_USAGE = '["ls","-la","/workspace"] or ["git","status","--porcelain"]'
export const LS_SHORT_FLAG_LETTERS = "aAlh1dRtrSiF"
export const LS_LONG_FLAGS = Object.freeze(["--color=never", "--full-time"])
export const GIT_STATUS_FLAGS = Object.freeze([
  "--porcelain",
  "--short",
  "--long",
  "-b",
  "-u",
  "-uno",
  "-unormal",
  "-uall",
])

/** `sqlgate` talks to the compose-network service; SQLGATE_URL must be set. */
export const SQLGATE_DEFAULT_URL = "http://sql-gate:3000"
export const SQLGATE_TIMEOUT_MS = 20_000
// Only these error classes are echoed back to the model; anything else from
// the service is substituted with "unknown" (see sqlGateServiceError).
const SQLGATE_ERROR_CLASSES = new Set(["syntax", "permission", "timeout", "connection", "policy"])
export const SQLGATE_MAX_SQL_CHARS = 100_000

/** Flags that turn ripgrep into an arbitrary-exec/read/symlink/decompress escape. */
export const BANNED_RG_FLAGS = Object.freeze([
  "--pre",
  "--pre-glob",
  "-f",
  "--file",
  "-L",
  "--follow",
  "--search-zip",
  "-z",
  "-uu",
  "-uuu",
])

/** Documented safe set. Anything else (including every `--type`, `-g`, `--glob`) is refused. */
export const ALLOWED_RG_FLAGS = Object.freeze([
  "-i",
  "-w",
  "-F",
  "-n",
  "-l",
  "-c",
  "-S",
  "--heading",
  "--no-heading",
  "--stats",
])

/** Allowed flags that consume one non-negative integer. */
export const ALLOWED_RG_INT_FLAGS = Object.freeze(["-C", "-m"])

function envValue(env, name) {
  const value = env ? env[name] : undefined
  return typeof value === "string" && value.trim() !== "" ? value.trim() : undefined
}

function positiveInt(value, fallback) {
  const parsed = Number.parseInt(String(value ?? ""), 10)
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback
}

/**
 * `HARNESS_PII_MODE=off` disables the gate: pii-plugin registers no redaction
 * seam in that mode, so a gate that still served redacted text with freshly
 * minted tokens would hand the model values no restore path knows.
 */
export function sensitiveGateEnabled(env = process.env) {
  return String(env?.HARNESS_PII_MODE ?? "").trim().toLowerCase() !== "off"
}

/**
 * Gate settings. Roots are resolved and normalised; `/` is dropped because a
 * single-character root would make every path "inside" the gate.
 */
export function gateConfig(env = process.env) {
  const rawRoots = (envValue(env, "HARNESS_SENSITIVE_ROOTS") ?? DEFAULT_ROOTS.join(","))
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean)
  const roots = []
  for (const raw of rawRoots) {
    const resolved = resolve(raw).replace(/\/+$/, "")
    if (resolved === "" || resolved === sep) continue
    if (!roots.includes(resolved)) roots.push(resolved)
  }
  return Object.freeze({
    roots,
    maxBytes: positiveInt(envValue(env, "HARNESS_SENSITIVE_MAX_BYTES"), DEFAULT_MAX_BYTES),
    maxEntries: LISTING_MAX_ENTRIES,
    pageLines: PAGE_MAX_LINES,
    pageBytes: PAGE_MAX_BYTES,
    searchMaxLines: positiveInt(envValue(env, "HARNESS_SENSITIVE_MAX_LINES"), SEARCH_MAX_LINES),
    searchLineChars: SEARCH_LINE_CHARS,
    searchTimeoutMs: positiveInt(
      envValue(env, "HARNESS_SENSITIVE_SEARCH_TIMEOUT_MS"),
      SEARCH_TIMEOUT_MS,
    ),
    rgBin: envValue(env, "HARNESS_SENSITIVE_RG_BIN") || DEFAULT_RG_BIN,
    // `sensitive_shell` shares the read roots; its cwd is pinned to the
    // workspace mount (not env-driven: the plan owns that boundary).
    shellTimeoutMs: positiveInt(
      envValue(env, "HARNESS_SENSITIVE_SHELL_TIMEOUT_MS"),
      SHELL_TIMEOUT_MS,
    ),
    shellRoot: SHELL_ROOT,
  })
}

export function pathUnderRoots(candidate, roots) {
  for (const root of roots ?? []) {
    if (candidate === root) return true
    if (candidate.startsWith(`${root}${sep}`)) return true
  }
  return false
}

/** Human-facing path with its root label; never used as an authorisation check. */
export function displayPath(realpath, roots) {
  for (const root of roots ?? []) {
    if (realpath === root) return basename(root)
    if (realpath.startsWith(`${root}${sep}`)) {
      return `${basename(root)}/${relative(root, realpath).split(sep).join("/")}`
    }
  }
  return basename(realpath)
}

function refuse(code, message) {
  return { ok: false, code, message: `sensitive gate: ${message}` }
}

/**
 * Step 1: lexical sanity before any filesystem call. A `..` segment is refused
 * outright even though realpath would collapse it — the plan's rule is
 * "lexically clean, then resolve", not "resolve and hope".
 */
export function lexicalPathError(inputPath) {
  if (typeof inputPath !== "string" || inputPath.trim() === "") return "empty path"
  const raw = inputPath.trim()
  if (raw.includes("\u0000")) return "path contains NUL"
  const segments = raw.split(/[\\/]+/)
  if (segments.includes("..")) return "path contains a '..' segment"
  return null
}

/**
 * Steps 1-3 of the read pipeline: lexical sanity, final-component symlink
 * refusal (lstat on the ORIGINAL path), realpath, root containment, stat.
 * Returns the realpath the caller must assert permission against and read.
 */
export function resolveSensitiveTarget(inputPath, roots) {
  const lexical = lexicalPathError(inputPath)
  if (lexical) return refuse("path_rejected", `refusing path (${lexical})`)
  if (!Array.isArray(roots) || roots.length === 0) {
    return refuse("no_roots", "no configured roots; refusing")
  }

  const requested = resolve(inputPath.trim())
  let info
  try {
    info = lstatSync(requested)
  } catch {
    return refuse("missing", `path not found: ${requested}`)
  }
  // R4: refuse a symlink even when it resolves inside an allowed root. Builtin
  // read/grep/glob are denied precisely because they cannot see this.
  if (info.isSymbolicLink()) return refuse("symlink", `refusing symlink: ${requested}`)

  let realpath
  try {
    realpath = realpathSync(requested)
  } catch (error) {
    return refuse("unresolvable", `cannot resolve real path: ${requested} (${String(error?.code ?? error)})`)
  }
  if (!pathUnderRoots(realpath, roots)) {
    return refuse("outside_roots", `refusing path outside ${roots.join(", ")}: ${realpath}`)
  }

  let stat
  try {
    stat = statSync(realpath)
  } catch {
    return refuse("missing", `path not found: ${realpath}`)
  }
  if (!stat.isDirectory() && !stat.isFile()) {
    return refuse("not_regular", `refusing non-file/non-directory target: ${realpath}`)
  }
  return {
    ok: true,
    requested,
    realpath,
    isDirectory: stat.isDirectory(),
    size: stat.size,
  }
}

function normalisePageNumber(value, fallback) {
  const parsed = Number(value)
  if (!Number.isFinite(parsed) || parsed < 1) return fallback
  return Math.floor(parsed)
}

/** Escape control characters in a directory entry so one name cannot forge a line. */
function displayEntry(name) {
  return String(name).replace(/[\u0000-\u001f\u007f]/g, (char) => {
    if (char === "\n") return "\\n"
    if (char === "\r") return "\\r"
    if (char === "\t") return "\\t"
    return `\\x${char.charCodeAt(0).toString(16).padStart(2, "0")}`
  })
}

function renderDirectory(target, options, deps) {
  let entriesRaw
  try {
    entriesRaw = readdirSync(target.realpath, { withFileTypes: true })
  } catch (error) {
    return refuse("unreadable", `cannot list directory: ${target.realpath} (${String(error?.code ?? error)})`)
  }
  const names = entriesRaw
    .map((entry) => displayEntry(entry.isDirectory() ? `${entry.name}/` : entry.name))
    .sort()
  const total = names.length
  const requestedOffset = normalisePageNumber(options?.offset, 1)
  const requestedLimit = normalisePageNumber(options?.limit, deps.maxEntries)
  const limit = Math.min(requestedLimit, deps.maxEntries)
  const start = Math.min(requestedOffset - 1, total)
  const page = names.slice(start, start + limit)

  const redacted = redactText(page.join("\n"), {
    engine: deps.engine,
    tokenService: deps.tokenService,
    ipAllowlist: deps.ipAllowlist,
  })
  const notes = []
  if (requestedLimit > deps.maxEntries) {
    notes.push(`(limit ${requestedLimit} clamped to ${deps.maxEntries} entries)`)
  }
  const remaining = total - (start + page.length)
  if (remaining > 0) {
    notes.push(
      `(truncated, ${remaining} more entr${remaining === 1 ? "y" : "ies"}; continue with offset=${start + page.length + 1})`,
    )
  }
  return {
    ok: true,
    title: displayPath(target.realpath, deps.roots),
    text: [redacted.text, ...notes].filter((part) => part !== "").join("\n"),
    decisions: redacted.decisions,
    bytes: 0,
    entries: page.length,
    totalEntries: total,
    clamped: notes.length > 0,
  }
}

/**
 * Steps 6-7: redact the FULL text first, then slice the page.
 *
 * Redact-before-slice is the point: slicing first would put the two halves of a
 * straddling value on different pages and each half would survive the pattern
 * engine on its own. Line numbers mirror builtin read.
 */
export function pageText(text, options, limits) {
  const source = String(text ?? "")
  if (source === "") return { text: "", lines: 0, clamped: false }
  const all = source.split("\n")
  const requestedOffset = normalisePageNumber(options?.offset, 1)
  const requestedLimit = normalisePageNumber(options?.limit, limits.pageLines)
  const limit = Math.min(requestedLimit, limits.pageLines)
  const start = requestedOffset - 1
  const notes = []
  if (requestedLimit > limits.pageLines) {
    notes.push(`(limit ${requestedLimit} clamped to ${limits.pageLines} lines)`)
  }
  if (start >= all.length) {
    return {
      ok: true,
      text: `(offset ${requestedOffset} is beyond the last line: ${all.length} line(s) total)`,
      lines: 0,
      clamped: true,
    }
  }

  const out = []
  let bytes = 0
  let index = start
  while (index < all.length && out.length < limit) {
    const line = all[index]
    const rendered = `${index + 1}: ${line}`
    const size = Buffer.byteLength(rendered, "utf8") + 1
    if (size > limits.pageBytes) {
      // Never emit a truncated line: a page that cannot hold the line says so.
      notes.push(
        `(line ${index + 1} is ${Buffer.byteLength(line, "utf8")} bytes, over the ${limits.pageBytes}-byte page cap; use sensitive_search)`,
      )
      index += 1
      break
    }
    if (bytes + size > limits.pageBytes && out.length > 0) break
    out.push(rendered)
    bytes += size
    index += 1
  }
  const remaining = all.length - index
  if (remaining > 0) {
    notes.push(`(page truncated: ${remaining} more line(s); continue with offset=${index + 1})`)
  }
  return {
    ok: true,
    text: [out.join("\n"), ...notes].filter((part) => part !== "").join("\n"),
    lines: out.length,
    clamped: notes.length > 0,
  }
}

function renderFile(target, options, deps) {
  if (target.size > deps.maxBytes) {
    return refuse(
      "too_large",
      `file is ${target.size} bytes, over the ${deps.maxBytes}-byte cap; use sensitive_search, then page with offset/limit`,
    )
  }
  // Open with O_NOFOLLOW: the realpath was resolved earlier, but the final
  // component could be swapped for a symlink between resolve and read.
  let fd
  try {
    fd = openSync(target.realpath, constants.O_RDONLY | constants.O_NOFOLLOW)
  } catch (error) {
    const code = String(error?.code ?? error)
    if (code === "ELOOP") return refuse("symlink", "refusing symlink")
    return refuse("unreadable", `cannot read file: ${target.realpath} (${code})`)
  }
  let buffer
  try {
    const stat = fstatSync(fd)
    if (!stat.isFile()) return refuse("not_regular", `refusing non-regular target: ${target.realpath}`)
    if (stat.size > deps.maxBytes) {
      return refuse(
        "too_large",
        `file is ${stat.size} bytes, over the ${deps.maxBytes}-byte cap; use sensitive_search, then page with offset/limit`,
      )
    }
    buffer = readFileSync(fd)
  } catch (error) {
    return refuse("unreadable", `cannot read file: ${target.realpath} (${String(error?.code ?? error)})`)
  } finally {
    closeSync(fd)
  }
  if (buffer.length > deps.maxBytes) {
    return refuse(
      "too_large",
      `file is ${buffer.length} bytes, over the ${deps.maxBytes}-byte cap; use sensitive_search, then page with offset/limit`,
    )
  }
  if (buffer.includes(0x00)) {
    return refuse("binary", "binary/undecodable file refused (NUL byte)")
  }
  let text
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(buffer)
  } catch {
    return refuse("binary", "binary/undecodable file refused (invalid UTF-8)")
  }

  const redacted = redactText(text, {
    engine: deps.engine,
    tokenService: deps.tokenService,
    ipAllowlist: deps.ipAllowlist,
  })
  const page = pageText(redacted.text, options, {
    pageLines: deps.pageLines,
    pageBytes: deps.pageBytes,
  })
  return {
    ok: true,
    title: displayPath(target.realpath, deps.roots),
    text: page.text,
    decisions: redacted.decisions,
    bytes: buffer.length,
    lines: page.lines,
    clamped: page.clamped === true,
  }
}

/** Steps 4-7 for a target already authorised by resolveSensitiveTarget(). */
export function renderSensitiveTarget(target, options, deps) {
  if (!target || target.ok !== true) return target ?? refuse("bad_target", "no target")
  if (target.isDirectory) return renderDirectory(target, options, deps)
  return renderFile(target, options, deps)
}

/**
 * Parse a search flag list against the allowlist.
 *
 * Returns explicit error text for a banned flag (the escape family) and for
 * anything outside the documented safe set, so the model gets one clear reason
 * instead of a ripgrep usage dump.
 */
export function buildSearchFlags(flags) {
  if (flags === undefined || flags === null) return { ok: true, flags: [] }
  if (!Array.isArray(flags)) return { ok: false, message: "sensitive gate: flags must be an array of strings" }
  const parsed = []
  for (let index = 0; index < flags.length; index += 1) {
    const flag = flags[index]
    if (typeof flag !== "string" || flag.trim() === "") {
      return { ok: false, message: "sensitive gate: flags must be non-empty strings" }
    }
    const token = flag.trim()
    if (BANNED_RG_FLAGS.includes(token)) {
      return {
        ok: false,
        message: `sensitive gate: flag ${token} is not allowed (arbitrary execution/read/symlink/decompress escape)`,
      }
    }
    if (ALLOWED_RG_FLAGS.includes(token)) {
      parsed.push(token)
      continue
    }
    if (ALLOWED_RG_INT_FLAGS.includes(token)) {
      const rawValue = flags[index + 1]
      if (typeof rawValue !== "string" || !/^\d{1,2}$/.test(rawValue.trim())) {
        return { ok: false, message: `sensitive gate: flag ${token} requires an integer argument (0-99)` }
      }
      parsed.push(token, rawValue.trim())
      index += 1
      continue
    }
    return {
      ok: false,
      message: `sensitive gate: flag ${token} is not in the allowed set (${ALLOWED_RG_FLAGS.join(" ")})`,
    }
  }
  return { ok: true, flags: parsed }
}

/** Reject patterns that could smuggle a second line or an option separator. */
export function patternError(pattern) {
  if (typeof pattern !== "string" || pattern === "") return "empty pattern"
  if (pattern.length > 4000) return "pattern longer than 4000 characters"
  if (/[\u0000\r\n]/.test(pattern)) return "pattern contains NUL or a line break"
  return null
}

function searchRefuse(message, extra = {}) {
  return { ok: false, code: extra.code ?? "search_failed", message: `sensitive gate: ${message}` }
}

/**
 * Run ripgrep over an already-resolved directory and sanitise every output
 * line. The argument array is fixed and `shell` is never enabled, so a pattern
 * or flag cannot reach a shell.
 */
export function runSensitiveSearch(target, input = {}, deps) {
  if (!target || target.ok !== true) return target ?? searchRefuse("no target")
  if (!target.isDirectory) return searchRefuse(`search target must be a directory: ${target.realpath}`, { code: "not_directory" })

  const patternIssue = patternError(input.pattern)
  if (patternIssue) return searchRefuse(`refusing pattern (${patternIssue})`, { code: "pattern_rejected" })

  const parsedFlags = buildSearchFlags(input.flags)
  if (!parsedFlags.ok) return { ok: false, code: "flag_rejected", message: parsedFlags.message }

  const spawn = typeof deps.spawn === "function" ? deps.spawn : spawnSync
  const args = ["--no-config", "--color=never", "--no-heading", ...parsedFlags.flags, "--", input.pattern, target.realpath]
  const env = { ...process.env }
  // An operator config could install a --pre preprocessor; ripgrep reads it even
  // when the flag list is clean.
  delete env.RIPGREP_CONFIG_PATH

  let result
  try {
    result = spawn(deps.rgBin, args, {
      cwd: target.realpath,
      env,
      shell: false,
      timeout: deps.searchTimeoutMs,
      killSignal: "SIGKILL",
      maxBuffer: deps.searchMaxBuffer ?? SEARCH_MAX_BUFFER,
      encoding: "utf8",
    })
  } catch (error) {
    return searchRefuse(`could not start ripgrep (${String(error?.code ?? error)})`, { code: "spawn_failed" })
  }

  if (result?.error) {
    if (result.error.code === "ETIMEDOUT") {
      return searchRefuse(`search timed out after ${deps.searchTimeoutMs}ms`, { code: "timeout" })
    }
    if (result.error.code === "ENOENT") {
      return searchRefuse(`ripgrep is not available (${deps.rgBin})`, { code: "rg_missing" })
    }
    if (result.error.code === "ENOBUFS") {
      return searchRefuse("search produced too much output; narrow the pattern with flags", { code: "too_much_output" })
    }
    return searchRefuse(`ripgrep failed (${String(result.error.code ?? result.error.message ?? result.error)})`, {
      code: "spawn_failed",
    })
  }
  const status = result?.status
  if (status === 2) {
    const detail = String(result?.stderr ?? "").split("\n")[0].slice(0, 300)
    return searchRefuse(`ripgrep reported an error${detail ? `: ${detail}` : ""}`, { code: "rg_error" })
  }

  const rawLines = String(result?.stdout ?? "")
    .split(/\r?\n/)
    .filter((line) => line !== "")
  const total = rawLines.length
  const maxLines = Math.max(1, deps.searchMaxLines)
  const selected = rawLines.slice(0, maxLines)
  const decisions = []
  const rendered = []
  for (const line of selected) {
    // Cap BEFORE redaction: a multi-hundred-KB line would blow the page budget
    // and no raw character of it may reach the model.
    const bounded =
      line.length > deps.searchLineChars
        ? `[line too long, ${line.length} chars]`
        : line
    const redacted = redactText(bounded, {
      engine: deps.engine,
      tokenService: deps.tokenService,
      ipAllowlist: deps.ipAllowlist,
    })
    for (const decision of redacted.decisions) decisions.push(decision)
    rendered.push(redacted.text)
  }
  const notes = []
  if (total > selected.length) {
    notes.push(`(truncated: showing ${selected.length} of ${total} matched line(s))`)
  }
  if (total === 0) notes.push("(no matches)")
  return {
    ok: true,
    title: `${displayPath(target.realpath, deps.roots)} (search)`,
    text: [rendered.join("\n"), ...notes].filter((part) => part !== "").join("\n"),
    decisions,
    matches: total,
    shown: selected.length,
    clamped: notes.length > 0,
  }
}

/**
 * Redact-then-slice for text that is NOT line-numbered (`sensitive_shell`,
 * `sqlgate`). Same rule as pageText: the caller redacts the full text first, so
 * a slice can never split a raw value across the cut. A line that alone exceeds
 * the byte budget is replaced by a marker, never emitted partially.
 */
export function sliceRenderedText(text, limits = {}) {
  const source = String(text ?? "")
  if (source === "") return { text: "", lines: 0, clamped: false }
  const all = source.split("\n")
  const maxLines = Math.max(1, limits.pageLines ?? PAGE_MAX_LINES)
  const maxBytes = Math.max(1, limits.pageBytes ?? PAGE_MAX_BYTES)
  const out = []
  let bytes = 0
  let index = 0
  let clamped = false
  while (index < all.length && out.length < maxLines) {
    const line = all[index]
    const size = Buffer.byteLength(line, "utf8") + (out.length > 0 ? 1 : 0)
    if (size > maxBytes && out.length === 0) {
      out.push(`[line too long, ${Buffer.byteLength(line, "utf8")} bytes; output truncated]`)
      index = all.length
      clamped = true
      break
    }
    if (bytes + size > maxBytes) break
    out.push(line)
    bytes += size
    index += 1
  }
  const remaining = all.length - index
  if (remaining > 0) {
    out.push(`(truncated: ${remaining} more line(s); output capped at ${maxLines} lines / ${maxBytes} bytes)`)
    clamped = true
  }
  return { text: out.join("\n"), lines: out.length, clamped }
}

function shellRefuse(code, message) {
  return { ok: false, code, message: `sensitive_shell: ${message}` }
}

function lsFlagError(token) {
  if (LS_LONG_FLAGS.includes(token)) return null
  if (token === "-L" || token === "--dereference") {
    return `${token} is not allowed (symlink follow)`
  }
  if (token.startsWith("--")) {
    return `flag ${token} is not in the allowed set (${LS_LONG_FLAGS.join(" ")}; short groups of ${LS_SHORT_FLAG_LETTERS})`
  }
  if (/^-[A-Za-z0-9]+$/.test(token)) {
    for (const letter of token.slice(1)) {
      if (!LS_SHORT_FLAG_LETTERS.includes(letter)) {
        return `flag -${letter} is not allowed (allowed letters: ${LS_SHORT_FLAG_LETTERS})`
      }
    }
    return null
  }
  return `flag ${token} is not allowed`
}

/**
 * Validate a `sensitive_shell` call into an executable plan. Pure: no spawn, no
 * permission. Path arguments go through the SAME lexical/symlink/realpath/
 * containment pipeline as `sensitive_read`; argv is a string array and never a
 * command line. A refusal here happens before any permission assert or spawn.
 */
export function buildSensitiveShell(input, settings = {}) {
  const args = input?.args
  if (!Array.isArray(args) || args.length === 0 || args.some((arg) => typeof arg !== "string")) {
    return shellRefuse("bad_args", `expected array, e.g. ${SHELL_USAGE}`)
  }
  if (args.some((arg) => arg.includes("\u0000"))) {
    return shellRefuse("bad_args", "argument contains NUL")
  }

  const workspaceRoot = settings.shellRoot || SHELL_ROOT
  const roots =
    Array.isArray(settings.roots) && settings.roots.length > 0 ? settings.roots : [workspaceRoot]
  const rawCwd = typeof input?.cwd === "string" ? input.cwd.trim() : ""
  const cwdTarget = resolveSensitiveTarget(rawCwd === "" ? workspaceRoot : rawCwd, [workspaceRoot])
  if (!cwdTarget.ok) {
    return shellRefuse(
      "cwd_rejected",
      `refusing cwd (${cwdTarget.code}); it must resolve under ${workspaceRoot}`,
    )
  }
  if (!cwdTarget.isDirectory) {
    return shellRefuse("cwd_rejected", `cwd must be a directory: ${cwdTarget.realpath}`)
  }

  const head = args[0]
  if (head === "git") {
    if (args[1] !== "status") {
      return shellRefuse("not_allowed", `only "git status" is allowed; expected ${SHELL_USAGE}`)
    }
    const flags = []
    for (const token of args.slice(2)) {
      if (!GIT_STATUS_FLAGS.includes(token)) {
        return shellRefuse(
          "flag_rejected",
          `git status argument ${token} is not allowed (${GIT_STATUS_FLAGS.join(" ")})`,
        )
      }
      flags.push(token)
    }
    return {
      ok: true,
      program: "git",
      // Model input can never inject git global options: they are fixed here.
      argv: ["-c", "safe.directory=*", "--no-optional-locks", "status", ...flags],
      display: ["git", "status", ...flags].join(" "),
      head: "git status",
      cwd: cwdTarget.realpath,
    }
  }
  if (head !== "ls") {
    return shellRefuse("not_allowed", `only ls and "git status" are allowed; expected ${SHELL_USAGE}`)
  }

  const flags = []
  const targets = []
  let afterSeparator = false
  for (const token of args.slice(1)) {
    if (!afterSeparator && token === "--") {
      afterSeparator = true
      continue
    }
    if (!afterSeparator && token.length > 1 && token.startsWith("-")) {
      const issue = lsFlagError(token)
      if (issue) return shellRefuse("flag_rejected", issue)
      flags.push(token)
      continue
    }
    targets.push(token)
  }

  const resolvedTargets = []
  for (const raw of targets) {
    const lexical = lexicalPathError(raw)
    if (lexical) return shellRefuse("path_rejected", `refusing ls target (${lexical})`)
    const resolved = resolveSensitiveTarget(resolve(cwdTarget.realpath, raw), roots)
    if (!resolved.ok) {
      return shellRefuse(
        resolved.code,
        `refusing ls target ${raw}: ${resolved.message.replace(/^sensitive gate: /, "")}`,
      )
    }
    resolvedTargets.push(resolved.realpath)
  }

  return {
    ok: true,
    program: "ls",
    argv: [...flags, ...(resolvedTargets.length > 0 ? ["--", ...resolvedTargets] : [])],
    display: ["ls", ...flags, ...resolvedTargets].join(" "),
    head: flags.length > 0 ? `ls ${flags[0]}` : "ls",
    cwd: cwdTarget.realpath,
  }
}

/** Minimal child environment: nothing the shell could read a policy out of. */
export function shellEnv(env = process.env) {
  const out = { LC_ALL: "C" }
  out.PATH = envValue(env, "PATH") ?? "/usr/local/bin:/usr/bin:/bin"
  const home = envValue(env, "HOME")
  if (home) out.HOME = home
  return out
}

/** 12-hex argv digest: the audit row never carries a model-authored command. */
export function digestArgv(argv) {
  const list = Array.isArray(argv) ? argv.map((item) => String(item)) : []
  return createHash("sha256").update(list.join("\u0000"), "utf8").digest("hex").slice(0, 12)
}

export function shellAuditRule(plan, exit) {
  return `sensitive_shell:${plan?.head ?? "?"}:${exit} argv_sha256=${digestArgv(plan?.argv)}`
}

/**
 * Spawn an already-validated plan: argument array, `shell: false`, minimal env,
 * SIGKILL on timeout. stdout/stderr are labelled, the full text is redacted
 * through the gate engine, then sliced. A non-zero exit is a normal result; a
 * spawn failure or timeout is a shaped error.
 */
export function executeSensitiveShell(plan, deps = {}) {
  if (!plan || plan.ok !== true) return plan ?? shellRefuse("bad_plan", "no plan")
  const spawn = typeof deps.spawn === "function" ? deps.spawn : spawnSync
  const timeoutMs = Math.max(1, deps.timeoutMs ?? SHELL_TIMEOUT_MS)

  let result
  try {
    result = spawn(plan.program, plan.argv, {
      cwd: plan.cwd,
      env: shellEnv(deps.env ?? process.env),
      shell: false,
      timeout: timeoutMs,
      killSignal: "SIGKILL",
      maxBuffer: SHELL_MAX_OUTPUT,
      encoding: "utf8",
      windowsHide: true,
    })
  } catch (error) {
    return shellRefuse(
      "spawn_failed",
      `could not start ${plan.program} (${String(error?.code ?? error)})`,
    )
  }

  if (result?.error) {
    const code = result.error.code
    if (code === "ETIMEDOUT") return shellRefuse("timeout", `command timed out after ${timeoutMs}ms`)
    if (code === "ENOENT") return shellRefuse("missing_binary", `${plan.program} is not available`)
    if (code === "ENOBUFS") {
      return shellRefuse("too_much_output", "command produced too much output; narrow the listing")
    }
    return shellRefuse(
      "spawn_failed",
      `${plan.program} failed (${String(code ?? result.error.message ?? result.error)})`,
    )
  }
  if (typeof result?.signal === "string") {
    return shellRefuse("killed", `${plan.program} was terminated (${result.signal})`)
  }

  const status = Number.isInteger(result?.status) ? result.status : Number(result?.status ?? 0)
  const stderr = String(result?.stderr ?? "").replace(/\n+$/, "")
  const stdout = String(result?.stdout ?? "").replace(/\n+$/, "")
  const body = [`stderr:\n${stderr}`, `stdout:\n${stdout}`].join("\n\n")
  const header = `sensitive_shell: ${plan.display} (cwd: ${plan.cwd}) exit ${status}`
  const redacted = redactText(`${header}\n\n${body}`, {
    engine: deps.engine,
    tokenService: deps.tokenService,
    ipAllowlist: deps.ipAllowlist,
  })
  const sliced = sliceRenderedText(redacted.text, {
    pageLines: deps.pageLines ?? PAGE_MAX_LINES,
    pageBytes: deps.pageBytes ?? PAGE_MAX_BYTES,
  })
  return {
    ok: true,
    exit: status,
    head: plan.head,
    display: plan.display,
    text: sliced.text,
    decisions: redacted.decisions,
    bytes: Buffer.byteLength(body, "utf8"),
    clamped: sliced.clamped === true,
  }
}

function sqlRefuse(code, message) {
  return { ok: false, phase: "refused", code, message: `sqlgate: ${message}` }
}

function sqlGateServiceError(code, klass) {
  return {
    ok: false,
    phase: "service",
    code,
    class: klass,
    text:
      `sqlgate error ${code} (${klass})\n` +
      "The SQL gate refused or failed the query; the SQL text, service message and rows are not echoed.",
  }
}

export function sqlGateConfig(env = process.env) {
  const aliases = []
  for (const raw of (envValue(env, "SQLGATE_ALIASES") ?? "").split(",")) {
    const alias = raw.trim()
    if (alias !== "" && !aliases.includes(alias)) aliases.push(alias)
  }
  return Object.freeze({
    // Unset is a refusal, not a silent loopback default: the hardened profile
    // only reaches the gate over the compose network (http://sql-gate:3000).
    url: envValue(env, "SQLGATE_URL"),
    aliases: Object.freeze(aliases),
    timeoutMs: positiveInt(envValue(env, "HARNESS_SQLGATE_TIMEOUT_MS"), SQLGATE_TIMEOUT_MS),
  })
}

/** Pure pre-flight: checks that must pass before permission assert and fetch. */
export function sqlGatePreflight(input, config) {
  if (!config?.url) {
    return sqlRefuse(
      "no_url",
      `SQLGATE_URL is not set; the SQL gate is unavailable (compose: ${SQLGATE_DEFAULT_URL})`,
    )
  }
  const aliases = Array.isArray(config.aliases) ? config.aliases : []
  if (aliases.length === 0) {
    return sqlRefuse("no_aliases", "no SQL aliases configured; set SQLGATE_ALIASES in .env.harden")
  }
  const alias = typeof input?.alias === "string" ? input.alias.trim() : ""
  if (alias === "") return sqlRefuse("alias_rejected", "alias is required")
  if (!aliases.includes(alias)) {
    return sqlRefuse(
      "alias_rejected",
      `alias ${JSON.stringify(alias)} is not allowed (allowed: ${aliases.join(", ")})`,
    )
  }
  const sql = typeof input?.sql === "string" ? input.sql : ""
  if (sql.trim() === "") return sqlRefuse("sql_rejected", "sql is required")
  if (sql.length > SQLGATE_MAX_SQL_CHARS) {
    return sqlRefuse("sql_rejected", `sql is longer than ${SQLGATE_MAX_SQL_CHARS} characters`)
  }
  return { ok: true, alias, sql }
}

/**
 * POST the validated query and map the service contract.
 *
 * Rows arrive ALREADY REDACTED by the service (same engine, same token key), so
 * they are passed through verbatim: re-running the gate here would re-tokenize
 * nothing but would burn tokens on placeholder-shaped text and blur which layer
 * produced a decision. The service caps rows; the slice is only a final hard
 * bound on the wire payload.
 */
export async function runSqlGateQuery(plan, deps = {}) {
  const fetchFn = typeof deps.fetch === "function" ? deps.fetch : globalThis.fetch
  if (typeof fetchFn !== "function") return sqlGateServiceError("no_fetch", "transport")
  const timeoutMs = Math.max(1, deps.timeoutMs ?? SQLGATE_TIMEOUT_MS)
  const url = `${String(deps.url ?? "").replace(/\/+$/, "")}/query`

  let response
  try {
    const signal =
      typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
        ? AbortSignal.timeout(timeoutMs)
        : undefined
    response = await fetchFn(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ alias: plan.alias, sql: plan.sql }),
      signal,
    })
  } catch (error) {
    const name = String(error?.name ?? "")
    if (name === "TimeoutError" || name === "AbortError") {
      return sqlGateServiceError("timeout", "client")
    }
    return sqlGateServiceError("transport", "network")
  }

  let payload
  try {
    payload = await response.json()
  } catch {
    const status = Number(response?.status)
    if (Number.isFinite(status) && status > 0 && response?.ok !== true) {
      return sqlGateServiceError("http_error", `http_${status}`)
    }
    return sqlGateServiceError("bad_response", "protocol")
  }
  if (!payload || typeof payload !== "object") {
    return sqlGateServiceError("bad_response", "protocol")
  }

  if (payload.ok !== true) {
    const error = payload.error && typeof payload.error === "object" ? payload.error : {}
    // The service is trusted for redaction but not for literal output: a
    // hostile/misbehaving service could hide row data inside code/class
    // strings. Only rigid shapes are echoed; everything else is substituted.
    const code = /^[A-Z0-9_]{1,48}$/.test(error.code) ? error.code : "sqlgate_error"
    const klass = SQLGATE_ERROR_CLASSES.has(error.class) ? error.class : "unknown"
    return sqlGateServiceError(code, klass)
  }

  const rows = Array.isArray(payload.rows) ? payload.rows : []
  const rowCount = Number.isFinite(Number(payload.rowCount)) ? Number(payload.rowCount) : rows.length
  const truncated = payload.truncated === true
  const text = JSON.stringify({ rowCount, truncated, rows }, null, 2)
  const sliced = sliceRenderedText(text, {
    pageLines: deps.pageLines ?? PAGE_MAX_LINES,
    pageBytes: deps.pageBytes ?? PAGE_MAX_BYTES,
  })
  return {
    ok: true,
    rowCount,
    truncated,
    text: sliced.text,
    bytes: Buffer.byteLength(text, "utf8"),
    clamped: sliced.clamped === true,
  }
}


/**
 * One audit row per invocation (so a zero-redaction read is still visible) plus
 * one row per redaction decision. Raw content never reaches the journal: the
 * synthetic row carries the tool, the realpath and the byte count in its rule
 * field, and decisions carry value_hmac only (AuditLog's fixed shape).
 *
 * `seam`/`rule` are overridable so `sqlgate` (seam `sqlgate:<alias>`) and
 * `sensitive_shell` (argv digest, never the command) keep their own rule shape.
 *
 * Audit is detective: a failing journal logs a warning and the sanitised result
 * is still returned (same posture as pii-plugin's seams).
 */
export function recordGateAudit(audit, params, warn = () => {}) {
  if (!audit || typeof audit.record !== "function") return 0
  const seam = params.seam ?? "sensitive_gate"
  const context = {
    sessionId: params.sessionId,
    seam,
    keyId: params.keyId,
  }
  let written = 0
  try {
    audit.record(
      { entity_type: "SENSITIVE_GATE", token: null, raw: "", decision: "keep" },
      {
        ...context,
        rule:
          params.rule ??
          `sensitive_gate:${params.tool}:${params.realpath} (title: ${params.path}) ${params.bytes}B`,
        decisionOverride: "keep",
      },
    )
    written += 1
    const decisions = params.decisions ?? []
    if (decisions.length > 0) {
      const batchContext = { ...context, rule: `${seam}:${params.tool}` }
      if (typeof audit.recordBatch === "function") {
        audit.recordBatch(decisions, batchContext)
      } else {
        for (const decision of decisions) audit.record(decision, batchContext)
      }
      written += decisions.length
    }
  } catch (error) {
    warn(`audit append failed (${String(error?.code ?? error?.message ?? error)})`)
    return 0
  }
  return written
}
