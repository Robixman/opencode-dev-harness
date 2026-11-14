/**
 * harness-sensitive-gate — OpenCode Effect plugin (hardened profile only).
 *
 * The managed policy in the hardened profile denies builtin read/grep/glob, so
 * /sensitive is reachable only through these two tools. Everything the model
 * sees leaves through pii-plugin's deterministic pattern engine: the same
 * token key and scope, so a value keeps ONE stable pseudonym across reads and
 * the model can correlate it with a provider-bound token.
 *
 * RESTORE SEMANTICS ARE DELIBERATE: the gate never appends to the vault, so a
 * gate token is NOT in the vault and is never restored by /restore,
 * http.response or tool.execute.before. Vaulting it would make the assistant
 * seam replace the token with the raw value in the persisted transcript — the
 * exact P1 leak the hardened profile exists to prevent. Gate tokens are
 * pseudonymous-only; provider-bound pii-plugin tokens ARE vaulted and restore,
 * which is what keeps the everyday transcript raw and restorable.
 *
 * Wiring is LAZY on purpose. pii-plugin constructs its vault at plugin boot; a
 * gate vault built at boot would race the first-boot key creation
 * (vault.ts:122-131 writes a fresh key when none exists) and could leave two
 * data keys. The gate therefore builds config/vault/tokenService/audit/engine
 * on the first tool call, memoised for the life of the module.
 */

import { Effect } from "effect"

import { AuditLog } from "../pii-plugin/audit.ts"
import { appendLineSync, loadConfig, loadTokenKey } from "../pii-plugin/config.ts"
import { fallbackEngine, loadPatternEngine } from "../pii-plugin/patterns.ts"
import { createTokenService } from "../pii-plugin/tokenize.ts"
import { getVaultStore } from "../pii-plugin/vault.ts"
import {
  gateConfig,
  recordGateAudit,
  renderSensitiveTarget,
  resolveSensitiveTarget,
  runSensitiveSearch,
  sensitiveGateEnabled,
} from "./gate.ts"

/** Diagnostics: same env-selected sink as pii-plugin, but its own prefix. */
let diagnosticsPath
function log(message) {
  const line = `[harness-sensitive-gate] ${message}`
  try {
    console.error(line)
  } catch {
    // stderr may be closed; the file sink still applies.
  }
  try {
    if (diagnosticsPath === undefined) diagnosticsPath = process.env.HARNESS_PII_LOG || null
    if (!diagnosticsPath) return
    appendLineSync(diagnosticsPath, `${new Date().toISOString()} ${message}`)
  } catch {
    // Diagnostics are best effort and must never break a tool call.
  }
}

let runtimePromise

function gateRuntime() {
  if (!runtimePromise) {
    runtimePromise = buildRuntime().catch((error) => {
      // A failed build must not poison every later call: let the next invocation
      // retry from scratch.
      runtimePromise = undefined
      throw error
    })
  }
  return runtimePromise
}

async function buildRuntime() {
  const config = loadConfig()
  const tokenKey = loadTokenKey(config)
  const vault = getVaultStore(config.stateDir, {
    vaultPath: config.vaultPath,
    keyFile: config.vaultKeyFile,
    rotate: config.rotateVaultKey,
  })
  // Same key + scope + vault membership as pii-plugin: identical HMAC tokens,
  // and an already-known token is never re-minted.
  const tokenService = createTokenService({
    key: tokenKey,
    scope: config.scope,
    isKnownToken: (token) => vault.has(token),
  })
  const audit = new AuditLog(config.auditPath, {
    mode: config.mode,
    policyVersion: config.policyVersion,
    tokenService,
  })
  let engineResult
  try {
    engineResult = await loadPatternEngine({
      url: config.analyzerUrl,
      timeoutMs: Math.min(config.timeoutMs, 3000),
    })
  } catch (error) {
    engineResult = {
      engine: fallbackEngine(),
      source: "embedded",
      error: String(error?.message ?? error),
    }
  }
  log(
    `ready (mode=${config.mode} patterns=${engineResult.source}` +
      (engineResult.error ? ` sync_error=${engineResult.error}` : "") +
      ")",
  )
  return { config, vault, tokenService, audit, engine: engineResult.engine }
}

function sensitiveDeps(runtime, settings) {
  return {
    ...settings,
    roots: settings.roots,
    engine: runtime.engine,
    tokenService: runtime.tokenService,
    // Same allowlist as the pii seams: loopback/private IPs stay raw rather than
    // burning a token on operator-facing infrastructure.
    ipAllowlist: runtime.config.ipAllowlist,
  }
}

function permissionInput(context, action, resource) {
  return {
    sessionID: context.sessionID,
    agent: context.agent,
    action,
    resources: [resource],
    source: { type: "tool", messageID: context.messageID, id: context.id },
  }
}

function auditWarning(message) {
  log(message)
}

function refusal(message) {
  // The host maps a foreign error to Tool.Error and rejects the call; the model
  // sees the reason and no content.
  return Effect.fail(new Error(message))
}

const READ_INPUT = {
  type: "object",
  properties: {
    path: {
      type: "string",
      description: "Absolute path to a file or directory under /sensitive (or /workspace).",
    },
    offset: {
      type: "integer",
      minimum: 1,
      description: "Line or directory entry to start from (1-based); defaults to 1.",
    },
    limit: {
      type: "integer",
      minimum: 1,
      description: "Maximum lines or entries per page; clamped to 2000 lines / 50 KiB.",
    },
  },
  required: ["path"],
  additionalProperties: false,
}

const SEARCH_INPUT = {
  type: "object",
  properties: {
    pattern: { type: "string", description: "Ripgrep pattern (literal when -F is passed)." },
    flags: {
      type: "array",
      items: { type: "string" },
      description:
        "Safe ripgrep flags only: -i -w -F -n -l -c -C <n> -m <n> -S --heading --no-heading --stats.",
    },
    path: { type: "string", description: "Directory under /sensitive (or /workspace); defaults to /sensitive." },
    max_matches: {
      type: "integer",
      minimum: 1,
      description: "Maximum matched lines to return (default and cap: HARNESS_SENSITIVE_MAX_LINES, 200).",
    },
  },
  required: ["pattern"],
  additionalProperties: false,
}

const READ_OUTPUT = {
  type: "object",
  properties: {
    title: { type: "string" },
    text: { type: "string" },
  },
  required: ["title", "text"],
  additionalProperties: true,
}

const SEARCH_OUTPUT = {
  type: "object",
  properties: {
    title: { type: "string" },
    text: { type: "string" },
  },
  required: ["title", "text"],
  additionalProperties: true,
}

function readExecute(ctx, input, context) {
  return Effect.gen(function* () {
    if (!sensitiveGateEnabled()) {
      return yield* refusal("PII redaction off; sensitive gate disabled")
    }
    const runtime = yield* Effect.promise(() => gateRuntime())
    const settings = gateConfig()
    const target = resolveSensitiveTarget(input.path, settings.roots)
    if (!target.ok) return yield* refusal(target.message)

    yield* ctx.permission.assert(permissionInput(context, "sensitive_read", target.realpath))

    const rendered = renderSensitiveTarget(
      target,
      { offset: input.offset, limit: input.limit },
      sensitiveDeps(runtime, settings),
    )
    if (!rendered.ok) return yield* refusal(rendered.message)

    recordGateAudit(
      runtime.audit,
      {
        tool: "sensitive_read",
        realpath: target.realpath,
        path: rendered.title,
        bytes: rendered.bytes,
        decisions: rendered.decisions,
        sessionId: context.sessionID === undefined ? undefined : String(context.sessionID),
        keyId: runtime.vault?.keyId,
      },
      auditWarning,
    )
    log(
      `read ${rendered.title} bytes=${rendered.bytes} redactions=${rendered.decisions.length}` +
        (rendered.clamped ? " clamped" : ""),
    )
    return {
      output: { title: rendered.title, text: rendered.text },
      content: rendered.text,
      metadata: {
        title: rendered.title,
        bytes: rendered.bytes,
        redactions: rendered.decisions.length,
        clamped: rendered.clamped === true,
      },
    }
  })
}

function searchExecute(ctx, input, context) {
  return Effect.gen(function* () {
    if (!sensitiveGateEnabled()) {
      return yield* refusal("PII redaction off; sensitive gate disabled")
    }
    const runtime = yield* Effect.promise(() => gateRuntime())
    const settings = gateConfig()
    // Default search root: literally /sensitive. With a custom
    // HARNESS_SENSITIVE_ROOTS that omits it this refuses, and the caller must
    // pass `path` explicitly (README env table).
    const target = resolveSensitiveTarget(input.path ?? "/sensitive", settings.roots)
    if (!target.ok) return yield* refusal(target.message)
    if (!target.isDirectory) {
      return yield* refusal(`sensitive gate: search target must be a directory: ${target.realpath}`)
    }

    yield* ctx.permission.assert(permissionInput(context, "sensitive_search", target.realpath))

    const deps = sensitiveDeps(runtime, settings)
    if (Number.isFinite(Number(input.max_matches)) && Number(input.max_matches) > 0) {
      deps.searchMaxLines = Math.min(Math.floor(Number(input.max_matches)), settings.searchMaxLines)
    }
    const found = runSensitiveSearch(target, { pattern: input.pattern, flags: input.flags }, deps)
    if (!found.ok) return yield* refusal(found.message)

    recordGateAudit(
      runtime.audit,
      {
        tool: "sensitive_search",
        realpath: target.realpath,
        path: found.title,
        bytes: Buffer.byteLength(found.text, "utf8"),
        decisions: found.decisions,
        sessionId: context.sessionID === undefined ? undefined : String(context.sessionID),
        keyId: runtime.vault?.keyId,
      },
      auditWarning,
    )
    log(`search ${found.title} matches=${found.matches} redactions=${found.decisions.length}`)
    return {
      output: { title: found.title, text: found.text },
      content: found.text,
      metadata: {
        title: found.title,
        matches: found.matches,
        redactions: found.decisions.length,
        clamped: found.clamped === true,
      },
    }
  })
}

export default {
  id: "harness-sensitive-gate",
  effect: (ctx) =>
    Effect.gen(function* () {
      yield* ctx.tool.transform((editor) => {
        editor.add({
          name: "sensitive_read",
          description:
            "Read a file or directory under /sensitive (or /workspace) through the PII gate. " +
            "Content is redacted before it leaves the tool: detected values become restorable tokens, never raw text. " +
            "Symlinks, '..' paths, non-allowed roots, binary files and files over 1 MiB are refused. " +
            "Output is paged at 2000 lines / 50 KiB; the page is cut after redaction so a value never splits. " +
            "PII redaction must be on (HARNESS_PII_MODE is not off).",
          input: READ_INPUT,
          output: READ_OUTPUT,
          options: { permission: "sensitive_read", codemode: false },
          execute: (input, context) => readExecute(ctx, input, context),
        })
        editor.add({
          name: "sensitive_search",
          description:
            "Search a directory under /sensitive with ripgrep through the PII gate. " +
            "Every matched line is redacted before it leaves the tool. " +
            "Only a fixed safe flag set is accepted (-i -w -F -n -l -c -C <n> -m <n> -S --heading --no-heading --stats); " +
            "--pre, -f/--file, -L/--follow, --search-zip and -uu are refused. " +
            "Returns at most 200 matched lines (line length capped at 2000 chars).",
          input: SEARCH_INPUT,
          output: SEARCH_OUTPUT,
          options: { permission: "sensitive_search", codemode: false },
          execute: (input, context) => searchExecute(ctx, input, context),
        })
      })
      log("tools sensitive_read and sensitive_search registered (runtime builds on first call)")
    }),
}
