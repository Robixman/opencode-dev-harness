/**
 * Single-statement gate for the SQL gateway — one pass, no dependencies.
 *
 * This is a LEXER, not a parser and not an allowlist of statements. Two jobs:
 *
 *  1. Refuse a second statement. Every `;` outside a string, identifier, dollar
 *     quote or comment rejects, including a trailing one (the model just omits
 *     it). A naive "split on ;" scan is wrong in both directions: `SELECT 'a --';
 *     SELECT secret` hides its separator inside what looks like a comment, and a
 *     `;` inside a dollar-quoted function body is not a separator at all.
 *  2. Refuse a first keyword outside {SELECT, WITH, VALUES, EXPLAIN, TABLE,
 *     SHOW} — a cheap shape check, NOT the read-only guarantee. A data-modifying
 *     CTE passes it on purpose: `WITH x AS (DELETE ...) SELECT` is valid and only
 *     the read-only DB ROLE (gate_ro) can stop it. Server-side single-statement
 *     enforcement is the driver's empty-parameter (extended protocol) query.
 *
 * Every rejection carries a code and a short reason; the SQL itself is never
 * echoed (the reason must not become an oracle over the statement text).
 */

export const ALLOWED_FIRST_KEYWORDS = Object.freeze([
  "SELECT",
  "WITH",
  "VALUES",
  "EXPLAIN",
  "TABLE",
  "SHOW",
])

const ALLOWED = new Set(ALLOWED_FIRST_KEYWORDS)

export const MULTI_STATEMENT = "SQLGATE_MULTI_STATEMENT"
export const DISALLOWED_KEYWORD = "SQLGATE_DISALLOWED_KEYWORD"
export const SYNTAX = "SQLGATE_SYNTAX"

function fail(code, reason) {
  return { ok: false, code, reason }
}

/**
 * @param {string} sql
 * @returns {{ok: true} | {ok: false, code: string, reason: string}}
 */
export function checkStatement(sql) {
  if (typeof sql !== "string") return fail(SYNTAX, "statement must be a string")
  if (sql.trim() === "") return fail(SYNTAX, "empty statement")
  // A NUL byte truncates the string at the protocol layer for some clients, so
  // what the lexer saw and what the server runs could differ.
  if (sql.includes("\u0000")) return fail(SYNTAX, "statement contains a NUL byte")

  const length = sql.length
  // undefined = not seen yet; null = the first token is not an identifier.
  let first
  let index = 0

  while (index < length) {
    const char = sql[index]

    if (isSpace(char)) {
      index += 1
      continue
    }

    if (char === "-" && sql[index + 1] === "-") {
      const newline = sql.indexOf("\n", index + 2)
      index = newline === -1 ? length : newline + 1
      continue
    }

    if (char === "/" && sql[index + 1] === "*") {
      const skip = skipBlockComment(sql, index)
      if (skip.ok !== true) return fail(SYNTAX, skip.reason)
      index = skip.end
      continue
    }

    if (char === ";") {
      return fail(
        MULTI_STATEMENT,
        "one statement per request and no trailing ';': send the statement alone",
      )
    }

    // E'...' — the only PostgreSQL string form with backslash escapes.
    if ((char === "E" || char === "e") && sql[index + 1] === "'") {
      const string = readString(sql, index + 1, true)
      if (string.ok !== true) return fail(SYNTAX, string.reason)
      if (first === undefined) first = null
      index = string.end
      continue
    }

    if (char === "'") {
      const string = readString(sql, index, false)
      if (string.ok !== true) return fail(SYNTAX, string.reason)
      if (first === undefined) first = null
      index = string.end
      continue
    }

    if (char === '"') {
      const identifier = readQuotedIdentifier(sql, index)
      if (identifier.ok !== true) return fail(SYNTAX, identifier.reason)
      if (first === undefined) first = null
      index = identifier.end
      continue
    }

    if (char === "$") {
      const dollar = readDollarQuoted(sql, index)
      if (dollar.ok !== true) return fail(SYNTAX, dollar.reason)
      if (first === undefined) first = null
      index = dollar.end
      continue
    }

    if (isIdentifierStart(char)) {
      let end = index + 1
      while (end < length && isIdentifierPart(sql[end])) end += 1
      if (first === undefined) first = sql.slice(index, end).toUpperCase()
      index = end
      continue
    }

    if (first === undefined) first = null
    index += 1
  }

  if (first === undefined) return fail(SYNTAX, "no statement found")
  if (first === null || !ALLOWED.has(first)) {
    return fail(
      DISALLOWED_KEYWORD,
      `statement must start with one of ${ALLOWED_FIRST_KEYWORDS.join(", ")}`,
    )
  }
  return { ok: true }
}

function isSpace(char) {
  return char === " " || char === "\t" || char === "\n" || char === "\r" || char === "\f" || char === "\v"
}

function isIdentifierStart(char) {
  return (char >= "a" && char <= "z") || (char >= "A" && char <= "Z") || char === "_"
}

function isIdentifierPart(char) {
  return isIdentifierStart(char) || (char >= "0" && char <= "9") || char === "$"
}

/**
 * PostgreSQL nests block comments, so a depth counter is required: `/* a /* b *\/
 * c *\/` is one comment, and a flat scan would resume inside `c`, where a hidden
 * `;` would pass the check.
 */
function skipBlockComment(sql, start) {
  const length = sql.length
  let depth = 1
  let index = start + 2
  while (index < length) {
    if (sql[index] === "/" && sql[index + 1] === "*") {
      depth += 1
      index += 2
      continue
    }
    if (sql[index] === "*" && sql[index + 1] === "/") {
      depth -= 1
      index += 2
      if (depth === 0) return { ok: true, end: index }
      continue
    }
    index += 1
  }
  return { ok: false, reason: "unterminated block comment" }
}

/** `''` doubles a quote; E-strings also take backslash escapes. */
function readString(sql, start, backslash) {
  const length = sql.length
  let index = start + 1
  while (index < length) {
    const char = sql[index]
    if (backslash && char === "\\") {
      index += 2
      continue
    }
    if (char === "'") {
      if (sql[index + 1] === "'") {
        index += 2
        continue
      }
      return { ok: true, end: index + 1 }
    }
    index += 1
  }
  return { ok: false, reason: "unterminated string literal" }
}

function readQuotedIdentifier(sql, start) {
  const length = sql.length
  let index = start + 1
  while (index < length) {
    if (sql[index] === '"') {
      if (sql[index + 1] === '"') {
        index += 2
        continue
      }
      return { ok: true, end: index + 1 }
    }
    index += 1
  }
  return { ok: false, reason: "unterminated quoted identifier" }
}

/**
 * `$tag$ ... $tag$`; `$$` is the empty tag. The closing tag must be the SAME
 * tag: `$a$ ... $b$` is not one string, so it is refused rather than guessed at
 * (a guess is how a `;` reaches the server inside what the lexer thought was a
 * literal).
 */
function readDollarQuoted(sql, start) {
  const length = sql.length
  let index = start + 1
  while (index < length && /[A-Za-z0-9_]/.test(sql[index])) index += 1
  if (sql[index] !== "$") {
    return {
      ok: false,
      reason: "malformed dollar-quote tag (positional parameters are not supported)",
    }
  }
  const body = sql.slice(start + 1, index)
  if (body !== "" && !/^[A-Za-z_][A-Za-z0-9_]*$/.test(body)) {
    return { ok: false, reason: "malformed dollar-quote tag" }
  }
  const tag = sql.slice(start, index + 1)
  const close = sql.indexOf(tag, index + 1)
  if (close === -1) {
    return { ok: false, reason: "unterminated dollar-quoted string (tag does not close)" }
  }
  return { ok: true, end: close + tag.length }
}
