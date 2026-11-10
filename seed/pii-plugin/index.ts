/**
 * harness-pii — OpenCode Effect plugin.
 *
 * Primary seam: session.context mutates only the provider-bound request copy.
 * The DB transcript (and therefore the OpenChamber UI) keeps raw text.
 *
 * Second-chance seam: session.http.request rewrites the final serialized body
 * with the same tokenizer/vault. It never aborts the model call.
 *
 * Restore seams (enforce mode): session.http.response turns vault-known tokens
 * back into raw values in the provider response *as it streams*, before the
 * host persists assistant text and tool-input deltas; tool.execute.before does
 * the same for tool arguments before the tool runs. Without them a model that
 * copies a token would persist the token (and the UI would show it), and a
 * subagent would receive a token instead of the real value. The transform is
 * incremental — it never buffers the whole provider stream — and every event
 * fails open to the original bytes.
 *
 * Seam ordering in practice: the primary seam does almost all tokenising; the
 * second chance normally sees already-tokenised text and is a no-op. A sporadic
 * second_chance tokenize can precede a primary cluster, so audit order is not a
 * reliable seam-order signal. Both mutations still land in the outgoing body,
 * and the known-token rule keeps either pass idempotent.
 */

import { Effect } from "effect"
import { AuditLog, recordRestore } from "./audit.ts"
import { LruCache, SessionSkip } from "./cache.ts"
import {
  deriveRestoreSecret,
  loadConfig,
  loadTokenKey,
  writeRestoreSecretFile,
} from "./config.ts"
import { startHeartbeat } from "./heartbeat.ts"
import { restoreHttpResponse } from "./http-restore.ts"
import { log } from "./log.ts"
import { adHocRecognizers, loadPatternEngine, nerSpanPlausible } from "./patterns.ts"
import { startRestoreServerWithRetry } from "./restore-server.ts"
import { runPrimarySeam, runSecondChance, safeError } from "./seams.ts"
import {
  RetokenizeIndex,
  restoreToolInput,
  restoreTokens,
  retokenizeToolInput,
  seedRetokenizeIndex,
} from "./restore-text.ts"
import { createTokenService } from "./tokenize.ts"
import { getVaultStore } from "./vault.ts"

function contextHook(event, runtime) {
  return Effect.promise(() => runPrimarySeam(event, runtime)).pipe(
    Effect.catchCause((cause) => {
      if (runtime.config.mode === "enforce") {
        log(`primary seam failed; aborting provider call (${safeError(cause)})`)
        return Effect.die(cause)
      }
      log(`primary seam skipped in ${runtime.config.mode} mode (${safeError(cause)})`)
      return Effect.void
    }),
  )
}

function httpHook(event, runtime) {
  return Effect.promise(() => runSecondChance(event, runtime)).pipe(
    Effect.catchCause((cause) => {
      log(`second-chance seam skipped (${safeError(cause)})`)
      return Effect.void
    }),
  )
}

function responseHook(event, runtime) {
  return Effect.sync(() => {
    try {
      restoreHttpResponse(event, runtime)
    } catch (error) {
      log(`response restore skipped (${safeError(error)})`)
    }
  })
}

/** Network-egress tools must never receive restored raw values. */
function isEgressTool(runtime, name) {
  const configured = runtime?.config?.egressTools
  return Array.isArray(configured) && configured.includes(String(name))
}

function toolHook(event, runtime) {
  return Effect.sync(() => {
    try {
      if (runtime.config.mode !== "enforce" || !event || event.input === undefined) return
      if (isEgressTool(runtime, event.tool)) {
        // The persisted transcript is raw (restored at http.response); put the
        // pseudonyms back so a model-authored URL/search cannot exfiltrate the
        // raw value to an arbitrary endpoint.
        const next = retokenizeToolInput(event.input, runtime.retokenize)
        if (next !== event.input) event.input = next
        return
      }
      const next = restoreToolInput(event.input, {
        restore: (text) => restoreTokens(text, runtime.vault),
        onRestore: (token, raw) => {
          runtime.retokenizeIndex.remember(token, raw)
          try {
            recordRestore(runtime.audit, runtime.tokenService, { token, raw }, {
              sessionId: event.sessionID === undefined ? undefined : String(event.sessionID),
              seam: "tool.execute.before",
              rule: "restore",
              keyId: runtime.vault?.keyId,
            })
          } catch {
            // A broken journal must not leave a tool input half-restored.
            log("tool input restore audit skipped")
          }
        },
      })
      if (next !== event.input) event.input = next
    } catch (error) {
      // execute.before may reject the tool call; restore must never do that.
      log(`tool input restore skipped (${safeError(error)})`)
    }
  })
}

export default {
  id: "harness-pii",
  effect: (ctx) =>
    Effect.gen(function* () {
      const config = loadConfig()
      if (config.mode === "off") {
        log("mode=off; no redaction hooks registered")
        return
      }

      const tokenKey = loadTokenKey(config)
      const vault = getVaultStore(config.stateDir, {
        vaultPath: config.vaultPath,
        keyFile: config.vaultKeyFile,
        rotate: config.rotateVaultKey,
      })
      const tokenService = createTokenService({
        key: tokenKey,
        scope: config.scope,
        // Cross-instance minted tokens must be recognised so re-redaction stays
        // idempotent; vault.has() refreshes from disk on an in-memory miss.
        isKnownToken: (token) => vault.has(token),
      })
      const audit = new AuditLog(config.auditPath, {
        mode: config.mode,
        policyVersion: config.policyVersion,
        tokenService,
      })
      const retokenizeIndex = new RetokenizeIndex()
      // A vault may hold NER spans minted before the plausibility gate existed;
      // do not seed a code fragment or model ID back into the index.
      const seeded = seedRetokenizeIndex(retokenizeIndex, vault, nerSpanPlausible)
      if (seeded > 0) log(`restore index seeded with ${seeded} entity value(s)`)
      // The vault file is the source of truth: when an operator (or a sibling
      // instance) deletes or shrinks it, the stale reverse index must not keep
      // rewriting values the file no longer holds. Reseed from the fresh view.
      let unsubscribeVaultReload = () => {}
      if (typeof vault.onReload === "function") {
        unsubscribeVaultReload = vault.onReload(() => {
          retokenizeIndex.clear()
          const fresh = seedRetokenizeIndex(retokenizeIndex, vault, nerSpanPlausible)
          log(`restore index reseeded with ${fresh} entity value(s) after vault change`)
        })
      }
      yield* Effect.addFinalizer(() =>
        Effect.sync(() => {
          try {
            unsubscribeVaultReload()
          } catch {
            // Release of a broken subscription is best-effort.
          }
        }),
      )
      const retokenize = (text) => retokenizeIndex.apply(text)
      const engineResult = yield* Effect.promise(() =>
        loadPatternEngine({
          url: config.analyzerUrl,
          timeoutMs: Math.min(config.timeoutMs, 3000),
        }),
      )
      const runtime = {
        config,
        tokenService,
        vault,
        audit,
        engine: engineResult.engine,
        engineSource: engineResult.source,
        adHoc: adHocRecognizers(engineResult.engine),
        cache: new LruCache(config.cacheSize),
        skip: new SessionSkip(),
        retokenizeIndex,
        retokenize,
        degradedLogged: false,
        fallbackLogged: false,
      }
      log(
        `mode=${config.mode} policy=${config.policyVersion} patterns=${engineResult.source}` +
          (engineResult.error ? ` sync_error=${engineResult.error}` : ""),
      )

      if (config.mode === "enforce" && config.restoreOutput && config.httpOnlyTransport) {
        // Provider WebSocket transport bypasses session.http.response (the
        // host only installs that middleware on the HTTP path), so streamed
        // assistant text would keep tokens. Force the documented HTTP transport;
        // tool.execute.before remains a backstop either way. The provider state
        // is rebuilt from scratch on every read, so log the first pass only.
        let transportForcedLogged = false
        yield* ctx.provider.transform((providers) => {
          try {
            let forced = 0
            for (const record of providers.list()) {
              providers.update(record.provider.id, (provider) => {
                if (provider.settings?.transport === "http") return
                provider.settings = { ...(provider.settings ?? {}), transport: "http" }
                forced += 1
              })
            }
            if (forced > 0 && !transportForcedLogged) {
              transportForcedLogged = true
              log(`provider transport forced to http (${forced})`)
            }
          } catch (error) {
            // A provider edit must never break provider reads.
            if (!transportForcedLogged) {
              transportForcedLogged = true
              log(`provider transport forcing skipped (${safeError(error)})`)
            }
          }
        })
      }

      if (config.restoreEnabled) {
        const restoreSecret = deriveRestoreSecret(tokenKey)
        try {
          // Guest services inherit only an allowlisted env subset, so the
          // effective secret is also materialised for the pii-restore guest.
          writeRestoreSecretFile(config.stateDir, restoreSecret)
        } catch (error) {
          log(`restore secret file unavailable (${safeError(error)})`)
        }
        // Start in the background: hooks must register immediately even while
        // another plugin instance still owns the fixed restore port.
        const restoreLoop = startRestoreServerWithRetry({
          vault,
          secret: restoreSecret,
          host: config.restoreHost,
          port: config.restorePort,
          mode: config.mode,
          audit,
          tokenService,
          onBound: (handle) => log(`restore server listening on ${handle.host}:${handle.port}`),
          onRetry: (error, attempt, cause) => {
            // The retry loop owns the cadence (silent while an owner serves
            // /health on the port); every call that arrives here is reportable.
            if (cause && cause.ownerGone) {
              log(
                `restore server owner exited; retaking the port after ${attempt} attempt(s)`,
              )
              return
            }
            log(`restore server retry ${attempt} (${safeError(error)})`)
          },
          onFatal: (error) => log(`restore server unavailable (${safeError(error)})`),
        })
        yield* Effect.addFinalizer(() => Effect.sync(() => restoreLoop.stop()))
      }

      yield* ctx.session.hook("context", (event) => contextHook(event, runtime))
      yield* ctx.session.hook("http.request", (event) => httpHook(event, runtime))

      if (config.mode === "enforce" && config.restoreOutput) {
        yield* ctx.session.hook("http.response", (event) => responseHook(event, runtime))
        yield* ctx.tool.hook("execute.before", (event) => toolHook(event, runtime))
      }

      // Liveness proof for the verify gate: config presence cannot show the
      // hook loaded, but a fresh heartbeat can. Best-effort by design.
      const stopHeartbeat = startHeartbeat()
      yield* Effect.addFinalizer(() => Effect.sync(stopHeartbeat))
      log("heartbeat started")
    }),
}
