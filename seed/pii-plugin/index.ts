/**
 * harness-pii — OpenCode Effect plugin.
 *
 * Primary seam: session.context mutates only the provider-bound request copy.
 * The DB transcript (and therefore the OpenChamber UI) keeps raw text.
 *
 * Second-chance seam: session.http.request rewrites the final serialized body
 * with the same tokenizer/vault. It never aborts the model call.
 *
 * Explicitly NOT used for redaction: pre-persist prompt hooks and tool-result
 * post hooks; those mutate the stored transcript before persistence. The
 * response hook is not used because it buffers the provider stream.
 */

import { Effect } from "effect"
import { AuditLog } from "./audit.ts"
import { LruCache, SessionSkip } from "./cache.ts"
import { loadConfig, loadTokenKey, deriveRestoreSecret } from "./config.ts"
import { startHeartbeat } from "./heartbeat.ts"
import { adHocRecognizers, loadPatternEngine } from "./patterns.ts"
import { startRestoreServer } from "./restore-server.ts"
import { runPrimarySeam, runSecondChance, safeError } from "./seams.ts"
import { createTokenService } from "./tokenize.ts"
import { VaultStore } from "./vault.ts"

function log(message) {
  try {
    // Never include message text, token values or raw values in logs.
    console.error(`[harness-pii] ${message}`)
  } catch {
    // Logging must never break a request.
  }
}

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
      const tokenService = createTokenService({ key: tokenKey, scope: config.scope })
      const vault = new VaultStore(config.stateDir, {
        vaultPath: config.vaultPath,
        keyFile: config.vaultKeyFile,
        rotate: config.rotateVaultKey,
      })
      const audit = new AuditLog(config.auditPath, {
        mode: config.mode,
        policyVersion: config.policyVersion,
        tokenService,
      })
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
        degradedLogged: false,
      }
      log(
        `mode=${config.mode} policy=${config.policyVersion} patterns=${engineResult.source}` +
          (engineResult.error ? ` sync_error=${engineResult.error}` : ""),
      )

      if (config.restoreEnabled) {
        const restore = yield* Effect.promise(async () => {
          try {
            return await startRestoreServer({
              vault,
              secret: deriveRestoreSecret(tokenKey),
              host: config.restoreHost,
              port: config.restorePort,
              mode: config.mode,
            })
          } catch (error) {
            log(`restore server unavailable (${safeError(error)})`)
            return null
          }
        })
        if (restore) {
          yield* Effect.addFinalizer(() => Effect.promise(() => restore.close()))
          log(`restore server listening on ${restore.host}:${restore.port}`)
        }
      }

      yield* ctx.session.hook("context", (event) => contextHook(event, runtime))
      yield* ctx.session.hook("http.request", (event) => httpHook(event, runtime))

      // Liveness proof for the verify gate: config presence cannot show the
      // hook loaded, but a fresh heartbeat can. Best-effort by design.
      const stopHeartbeat = startHeartbeat()
      yield* Effect.addFinalizer(() => Effect.sync(stopHeartbeat))
      log("heartbeat started")
    }),
}
