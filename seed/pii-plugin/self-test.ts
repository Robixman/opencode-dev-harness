/**
 * Offline synthetic self-test. No sidecar, no network beyond a loopback restore
 * server started on an ephemeral port. Run with:
 *
 *   node self-test.ts
 *   bun run self-test.ts
 */

import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { mkdtempSync, readFileSync, statSync, appendFileSync } from "node:fs"
import http from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { analyze, fetchRecognizers } from "./analyze-client.ts"
import { AuditLog } from "./audit.ts"
import { rewriteBody } from "./body-rewrite.ts"
import { LruCache, SessionSkip, cacheKey, hashText } from "./cache.ts"
import { adHocRecognizers, fallbackEngine, loadPatternEngine, scan } from "./patterns.ts"
import { redactText } from "./redact.ts"
import { startRestoreServer } from "./restore-server.ts"
import { runPrimarySeam } from "./seams.ts"
import {
  applyRedactions,
  createTokenService,
  extractTokens,
  isAllowlistedIp,
  isPlaceholder,
  normaliseValue,
} from "./tokenize.ts"
import { VaultStore } from "./vault.ts"

let checks = 0
function check(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => {
      checks += 1
      console.log(`PASS ${name}`)
    })
    .catch((error) => {
      console.error(`FAIL ${name}`)
      throw error
    })
}

const key = createHash("sha256").update("self-test-token-key-do-not-use", "utf8").digest()
const tokenService = createTokenService({ key, scope: "global" })
const engine = fallbackEngine()

const SYNTHETIC =
  "Contact Jana Kowalska at jana.kowalska@acme-logistics.example or +48 601 234 567. " +
  "Private 10.1.2.3 and 127.0.0.1, public 8.8.8.8 and 2001:db8::1. " +
  "Docs https://internal.example/docs?email=x@y.z stay. " +
  "Key AKIAFAKE1234567890AB must never leak."
const PERSON = "Jana Kowalska"
const personStart = SYNTHETIC.indexOf(PERSON)
const sidecarHits = [
  { entity_type: "PERSON", start: personStart, end: personStart + PERSON.length, score: 0.92, rule: "spacy" },
]

function redactSynthetic(text = SYNTHETIC) {
  const start = text === SYNTHETIC ? personStart : text.indexOf(PERSON)
  return redactText(text, {
    engine,
    tokenService,
    sidecarHits:
      start >= 0
        ? [{ entity_type: "PERSON", start, end: start + PERSON.length, score: 0.92, rule: "spacy" }]
        : [],
  })
}

async function main() {
  const tempRoot = mkdtempSync(join(tmpdir(), "harness-pii-selftest-"))

  await check("token format is TYPE_ + 12 hex and deterministic", () => {
    const first = tokenService.tokenFor("EMAIL_ADDRESS", "Jana.Kowalska@ACME-Logistics.example")
    const second = tokenService.tokenFor("EMAIL", "jana.kowalska@acme-logistics.example")
    assert.match(first, /^EMAIL_[0-9A-F]{12}$/)
    assert.equal(first, second)
    assert.notEqual(tokenService.tokenFor("EMAIL", "other@example.com"), first)
    assert.match(tokenService.tokenFor("PHONE_NUMBER", "+48 601 234 567"), /^PHONE_[0-9A-F]{12}$/)
    assert.equal(tokenService.tokenFor("PHONE_NUMBER", "+48 601 234 567"), tokenService.tokenFor("PHONE", "+48 601234567"))
    assert.equal(normaliseValue("PERSON", "  Jana   Kowalska "), "jana kowalska")
  })

  await check("already-tokenised placeholders pass through", () => {
    for (const value of [
      "EMAIL_001",
      "EMP_042",
      "EMAIL_ABCDEF123456",
      "[IP_BLOCKED]",
      "[SECRET_BLOCKED]",
      "[URL_BLOCKED]",
    ]) {
      assert.equal(isPlaceholder(value), true)
      assert.equal(tokenService.tokenFor("EMAIL", value), value)
    }
    assert.equal(isPlaceholder("not a token"), false)
  })

  await check("IP allowlist keeps loopback/private and blocks public", () => {
    for (const value of [
      "127.0.0.1",
      "::1",
      "10.1.2.3",
      "172.16.0.1",
      "172.31.255.254",
      "192.168.1.1",
      "169.254.1.1",
      "fc00::1",
      "fd12:3456::1",
      "host.docker.internal",
    ]) {
      assert.equal(isAllowlistedIp(value), true, `${value} should be allowlisted`)
    }
    for (const value of ["8.8.8.8", "172.32.0.1", "2001:db8::1", "1.1.1.1"]) {
      assert.equal(isAllowlistedIp(value), false, `${value} should be public`)
    }
  })

  await check("synthetic redaction removes email/phone/person/public IP/secret and keeps private IPs + URLs", () => {
    const result = redactSynthetic()
    assert.match(result.text, /PERSON_[0-9A-F]{12}/)
    assert.match(result.text, /EMAIL_[0-9A-F]{12}/)
    assert.match(result.text, /PHONE_[0-9A-F]{12}/)
    assert.match(result.text, /\[IP_BLOCKED\]/)
    assert.match(result.text, /\[SECRET_BLOCKED\]/)
    for (const raw of [
      PERSON,
      "jana.kowalska@acme-logistics.example",
      "+48 601 234 567",
      "8.8.8.8",
      "2001:db8::1",
      "AKIAFAKE1234567890AB",
    ]) {
      assert.equal(result.text.includes(raw), false, `raw value leaked: ${raw}`)
    }
    assert.equal(result.text.includes("10.1.2.3"), true)
    assert.equal(result.text.includes("127.0.0.1"), true)
    assert.equal(result.text.includes("https://internal.example/docs?email=x@y.z"), true)
    assert.equal(result.decisions.some((decision) => decision.decision === "keep"), true)
    assert.equal(result.decisions.filter((decision) => decision.decision === "block").length, 3)
  })

  await check("idempotent re-redaction is stable", () => {
    const once = redactSynthetic().text
    const twice = redactText(once, { engine, tokenService, sidecarHits: [] })
    assert.equal(twice.text, once)
    assert.equal(
      twice.decisions.filter((decision) => decision.decision === "tokenize" || decision.decision === "block").length,
      0,
    )
  })

  await check("body rewrite walks JSON values, preserves key order and flags second chance", () => {
    const body = JSON.stringify({
      model: "test-model",
      messages: [
        {
          role: "user",
          content: [{ type: "text", text: "mail jana@acme.example, ip 8.8.8.8, key AKIAFAKE1234567890AB" }],
        },
      ],
      temperature: 0.2,
      nested: { keep: "https://example.com/a?b=c", user: "jana@acme.example" },
    })
    const result = rewriteBody(body, { engine, tokenService })
    assert.equal(result.parsed, true)
    assert.deepEqual(Object.keys(JSON.parse(result.body)), [
      "model",
      "messages",
      "temperature",
      "nested",
    ])
    assert.equal(result.body.includes("jana@acme.example"), false)
    assert.equal(result.body.includes("8.8.8.8"), false)
    assert.equal(result.body.includes("AKIAFAKE1234567890AB"), false)
    assert.equal(result.body.includes("https://example.com/a?b=c"), true)
    assert.equal(result.decisions.length >= 3, true)
    assert.equal(result.decisions.every((decision) => decision.rule === "second_chance"), true)
    const again = rewriteBody(result.body, { engine, tokenService })
    assert.equal(again.body, result.body)
  })

  await check("unparsable body falls back to direct string replacement and never throws", () => {
    const raw = "email=jana@acme.example ip=8.8.8.8 key=AKIAFAKE1234567890AB"
    const result = rewriteBody(raw, { engine, tokenService })
    assert.equal(result.parsed, false)
    assert.match(result.body, /EMAIL_[0-9A-F]{12}/)
    assert.equal(result.body.includes("jana@acme.example"), false)
    assert.equal(result.body.includes("[IP_BLOCKED]"), true)
    assert.equal(result.body.includes("[SECRET_BLOCKED]"), true)
    const unchanged = rewriteBody("{ definitely not json", { engine, tokenService })
    assert.equal(typeof unchanged.body, "string")
  })

  await check("overlapping matches resolve without partial replacement", () => {
    const text = "card 4111 1111 1111 1111 phone +1 555 123 4567"
    const result = redactText(text, { engine, tokenService })
    assert.match(result.text, /CREDIT_CARD_[0-9A-F]{12}/)
    assert.match(result.text, /PHONE_[0-9A-F]{12}/)
    assert.equal(result.text.includes("4111 1111 1111 1111"), false)
  })

  await check("pattern engine compiles fallback and exposes ad-hoc custom recognizers", () => {
    assert.equal(engine.patterns.length > 10, true)
    const spans = scan("emp=EMP-0042 sku=SKU-12345", engine)
    assert.equal(spans.some((span) => span.type === "EMPLOYEE_ID"), true)
    assert.equal(spans.some((span) => span.type === "SKU"), true)
    const adHoc = adHocRecognizers(engine)
    assert.equal(adHoc.some((item) => item.supported_entity === "EMPLOYEE_ID"), true)
    assert.equal(adHoc.every((item) => Array.isArray(item.patterns) && item.patterns.length > 0), true)
    // The sidecar builds these with PatternRecognizer(**dict) and answers HTTP
    // 400 on any unexpected key (this once broke every real session while the
    // eval probe, which sends no ad-hoc entries, stayed green).
    const allowed = new Set([
      "name", "supported_entity", "supported_language", "patterns", "deny_list",
      "context", "deny_list_score", "global_regex_flags", "version", "country_code",
    ])
    for (const item of adHoc) {
      for (const key of Object.keys(item)) {
        assert.equal(allowed.has(key), true, `ad-hoc key rejected by from_dict: ${key}`)
      }
      for (const pattern of item.patterns) {
        assert.deepEqual(Object.keys(pattern).sort(), ["name", "regex", "score"])
        assert.ok(pattern.score >= 0 && pattern.score <= 1, "pattern score in [0,1]")
        // The (?i) prefix is Python-re syntax for the sidecar (its flags field
        // is folded in); strip it before asking Node to compile the rest.
        new RegExp(String(pattern.regex).replace(/^\(\?i\)/, ""))
      }
    }
  })

  await check("vault appends encrypted records, skips torn tails, restores across rotation", () => {
    const dir = join(tempRoot, "vault")
    const vault = new VaultStore(dir)
    assert.match(vault.keyId, /^dk_[0-9a-f]{16}$/)
    const first = vault.append("EMAIL_ABCDEF123456", "person@example.com")
    assert.equal(first.deduped, false)
    assert.equal(vault.lookup("EMAIL_ABCDEF123456"), "person@example.com")
    assert.equal(vault.lookup("EMAIL_000000000000"), undefined)
    assert.equal(statSync(join(dir, "vault.key")).mode & 0o777, 0o600)
    assert.equal(statSync(join(dir, "vault.jsonl")).mode & 0o777, 0o600)
    const record = JSON.parse(readFileSync(join(dir, "vault.jsonl"), "utf8").trim())
    assert.deepEqual(Object.keys(record).sort(), ["ciphertext", "key_id", "nonce", "token", "ts", "v"])
    assert.equal(record.v, 1)
    assert.equal(Object.values(record).includes("person@example.com"), false)

    appendFileSync(join(dir, "vault.jsonl"), '{"v":1,"ts":1,"key_id":"torn","token":"TORN')
    const reloaded = new VaultStore(dir)
    assert.equal(reloaded.lookup("EMAIL_ABCDEF123456"), "person@example.com")

    const oldKeyId = reloaded.keyId
    const newKeyId = reloaded.rotate()
    assert.notEqual(oldKeyId, newKeyId)
    reloaded.append("PHONE_ABCDEF123456", "+1 555 123 4567")
    const afterRotation = new VaultStore(dir)
    assert.equal(afterRotation.keyId, newKeyId)
    assert.equal(afterRotation.lookup("EMAIL_ABCDEF123456"), "person@example.com")
    assert.equal(afterRotation.lookup("PHONE_ABCDEF123456"), "+1 555 123 4567")
    assert.equal(statSync(join(dir, "vault-keys", `${oldKeyId}.key`)).mode & 0o777, 0o600)
  })

  await check("audit records keyed value_hmac, includes mode in policy_version, never raw", () => {
    const dir = join(tempRoot, "audit")
    const audit = new AuditLog(join(dir, "audit.jsonl"), {
      mode: "shadow",
      policyVersion: "pii-v1:shadow",
      tokenService,
    })
    const entry = audit.record(
      {
        entity_type: "EMAIL",
        token: "EMAIL_ABCDEF123456",
        decision: "tokenize",
        rule: "email",
        score: 0.9,
        raw: "person@example.com",
      },
      { sessionId: "s1", seam: "context", rule: "primary", keyId: "dk_test" },
    )
    const line = readFileSync(join(dir, "audit.jsonl"), "utf8")
    assert.equal(line.includes("person@example.com"), false)
    assert.equal(entry.policy_version, "pii-v1:shadow")
    assert.match(entry.value_hmac, /^[0-9a-f]{64}$/)
    assert.equal(entry.key_id, "dk_test")
    assert.equal(JSON.parse(line.trim()).mode, "shadow")
    assert.equal(statSync(join(dir, "audit.jsonl")).mode & 0o777, 0o600)
  })

  await check("cache is LRU and skip set is per session", () => {
    const cache = new LruCache(2)
    cache.set("a", 1)
    cache.set("b", 2)
    assert.equal(cache.get("a"), 1)
    cache.set("c", 3)
    assert.equal(cache.has("b"), false)
    assert.equal(cache.has("a"), true)
    assert.equal(cacheKey("same text", "pii-v1:enforce"), cacheKey("same text", "pii-v1:enforce"))
    assert.notEqual(cacheKey("same text", "pii-v1:enforce"), cacheKey("same text", "pii-v1:shadow"))
    const skip = new SessionSkip()
    skip.add("s1", "h1")
    assert.equal(skip.has("s1", "h1"), true)
    assert.equal(skip.has("s2", "h1"), false)
    assert.equal(hashText("x").length, 64)
  })

  await check("restore server is loopback, secret-protected and exact-token only", async () => {
    const dir = join(tempRoot, "restore")
    const vault = new VaultStore(dir)
    vault.append("EMAIL_ABCDEF123456", "person@example.com")
    vault.append("PHONE_ABCDEF123456", "+1 555 123 4567")
    const handle = await startRestoreServer({
      vault,
      secret: "test-restore-secret",
      host: "127.0.0.1",
      port: 0,
      mode: "enforce",
    })
    try {
      assert.equal(handle.host, "127.0.0.1")
      const endpoint = `http://127.0.0.1:${handle.port}/restore`
      const unauthorized = await fetch(endpoint, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ tokens: ["EMAIL_ABCDEF123456"] }),
      })
      assert.equal(unauthorized.status, 401)
      const found = await fetch(endpoint, {
        method: "POST",
        headers: {
          "x-harness-pii-secret": "test-restore-secret",
          "content-type": "application/json",
        },
        body: JSON.stringify({ tokens: ["EMAIL_ABCDEF123456", "NOPE_000000000000"] }),
      })
      assert.equal(found.status, 200)
      const payload = await found.json()
      assert.deepEqual(payload.restored, { EMAIL_ABCDEF123456: "person@example.com" })
      assert.equal(Object.keys(payload.restored).includes("NOPE_000000000000"), false)
      const text = await fetch(endpoint, {
        method: "POST",
        headers: {
          authorization: "Bearer test-restore-secret",
          "content-type": "application/json",
        },
        body: JSON.stringify({ text: "mail EMAIL_ABCDEF123456 or PHONE_ABCDEF123456" }),
      })
      const restoredText = await text.json()
      assert.equal(restoredText.text, "mail person@example.com or +1 555 123 4567")
      const health = await fetch(`http://127.0.0.1:${handle.port}/health`)
      assert.equal(health.status, 200)
    } finally {
      await handle.close()
    }
  })

  await check("mid-seam failure cannot create cache-served invisible tokens", async () => {
    const seamRoot = join(tempRoot, "seam")
    const vault = new VaultStore(join(seamRoot, "state"))
    const auditPath = join(seamRoot, "audit.jsonl")
    const audit = new AuditLog(auditPath, {
      mode: "enforce",
      policyVersion: "pii-v1:enforce",
      tokenService,
    })
    const config = {
      mode: "enforce",
      policyVersion: "pii-v1:enforce",
      analyzeMaxChars: 50000,
      analyzerUrl: "http://stub.invalid",
      timeoutMs: 50,
      entities: ["EMAIL_ADDRESS"],
      degradeSecondChance: false,
      ipAllowlist: [],
    }
    const runtime = {
      config,
      tokenService,
      vault,
      audit,
      engine,
      adHoc: adHocRecognizers(engine),
      cache: new LruCache(20),
      skip: new SessionSkip(),
      degradedLogged: false,
      analyzeFn: null,
    }
    const event = {
      sessionID: "seam-session",
      system: [],
      messages: [
        {
          role: "user",
          content: [
            { type: "text", text: "first one@example.com" },
            { type: "text", text: "second two@example.com" },
          ],
        },
      ],
    }
    let analyzeCalls = 0
    runtime.analyzeFn = async (text) => {
      analyzeCalls += 1
      if (text.includes("two@example.com")) {
        const error = new Error("sidecar flap")
        error.code = "ETIMEDOUT"
        throw error
      }
      return []
    }

    await assert.rejects(() => runPrimarySeam(event, runtime))
    assert.equal(analyzeCalls, 2)
    // All-or-nothing mutation: the request copy is still raw after the abort.
    assert.equal(event.messages[0].content[0].text, "first one@example.com")
    assert.equal(event.messages[0].content[1].text, "second two@example.com")

    // Unit 1 already analysed: its mapping/audit must be durable even though the
    // request aborted. This is the exact regression: no skipped-but-unrecorded part.
    const tokenOne = tokenService.tokenFor("EMAIL", "one@example.com")
    assert.equal(vault.lookup(tokenOne), "one@example.com")
    const auditAfterFirst = readFileSync(auditPath, "utf8")
    assert.equal(auditAfterFirst.includes(`"token":"${tokenOne}"`), true)

    // Retry with a healthy analyzer. Unit 1 is served from cache, unit 2 is new.
    let retryAnalyzeCalls = 0
    runtime.analyzeFn = async () => {
      retryAnalyzeCalls += 1
      return []
    }
    await runPrimarySeam(event, runtime)
    assert.equal(retryAnalyzeCalls, 1)
    const providerText = event.messages[0].content.map((part) => part.text).join(" ")
    assert.equal(providerText.includes("one@example.com"), false)
    assert.equal(providerText.includes("two@example.com"), false)
    const providerTokens = [...new Set(providerText.match(/\b[A-Z][A-Z0-9_]*_[0-9A-F]{12}\b/g) ?? [])]
    assert.equal(providerTokens.length, 2)
    const auditText = readFileSync(auditPath, "utf8")
    const rawByToken = new Map()
    for (const token of providerTokens) {
      const raw = vault.lookup(token)
      assert.notEqual(raw, undefined, `provider token has no vault mapping: ${token}`)
      assert.equal(auditText.includes(`"token":"${token}"`), true, `provider token has no audit row: ${token}`)
      rawByToken.set(token, raw)
    }
    assert.equal([...rawByToken.values()].sort().join(","), "one@example.com,two@example.com")
  })

  await check("vault failure mid-recording leaves no cache entry and retries cleanly", async () => {
    const seamRoot = join(tempRoot, "vault-failure")
    const realVault = new VaultStore(join(seamRoot, "state"))
    const auditPath = join(seamRoot, "audit.jsonl")
    const audit = new AuditLog(auditPath, {
      mode: "enforce",
      policyVersion: "pii-v1:enforce",
      tokenService,
    })
    const config = {
      mode: "enforce",
      policyVersion: "pii-v1:enforce",
      analyzeMaxChars: 50000,
      analyzerUrl: "http://stub.invalid",
      timeoutMs: 50,
      entities: ["EMAIL_ADDRESS"],
      degradeSecondChance: false,
      ipAllowlist: [],
    }
    const text = "emails one@example.com and two@example.com"
    const runtime = {
      config,
      tokenService,
      vault: realVault,
      audit,
      engine,
      adHoc: adHocRecognizers(engine),
      cache: new LruCache(20),
      skip: new SessionSkip(),
      degradedLogged: false,
      analyzeFn: async () => [],
    }
    const event = {
      sessionID: "vault-failure-session",
      system: [],
      messages: [{ role: "user", content: [{ type: "text", text }] }],
    }

    let appendCalls = 0
    runtime.vault = {
      get keyId() {
        return realVault.keyId
      },
      append(token, value) {
        appendCalls += 1
        if (appendCalls === 2) {
          const error = new Error("disk full")
          error.code = "ENOSPC"
          throw error
        }
        return realVault.append(token, value)
      },
      lookup(token) {
        return realVault.lookup(token)
      },
      has(token) {
        return realVault.has(token)
      },
    }

    await assert.rejects(() => runPrimarySeam(event, runtime))
    assert.equal(appendCalls, 2)
    // All-or-nothing mutation: the request copy is still raw.
    assert.equal(event.messages[0].content[0].text, text)
    // The core ordering invariant: a failed recording must not leave a cache
    // entry that could later be served without vault/audit.
    assert.equal(runtime.cache.get(cacheKey(text, config.policyVersion)), undefined)

    // Retry with the real vault. The partial attempt recorded token 1 only;
    // the retry recomputes, dedupes token 1 and records token 2.
    runtime.vault = realVault
    let retryCalls = 0
    runtime.analyzeFn = async () => {
      retryCalls += 1
      return []
    }
    await runPrimarySeam(event, runtime)
    assert.equal(retryCalls, 1)
    const providerText = event.messages[0].content[0].text
    const providerTokens = [...new Set(providerText.match(/\b[A-Z][A-Z0-9_]*_[0-9A-F]{12}\b/g) ?? [])]
    assert.equal(providerTokens.length, 2)
    const auditText = readFileSync(auditPath, "utf8")
    const rawByToken = new Map()
    for (const token of providerTokens) {
      const raw = realVault.lookup(token)
      assert.notEqual(raw, undefined, `provider token has no vault mapping: ${token}`)
      assert.equal(auditText.includes(`"token":"${token}"`), true, `provider token has no audit row: ${token}`)
      rawByToken.set(token, raw)
    }
    assert.equal([...rawByToken.values()].sort().join(","), "one@example.com,two@example.com")
  })

  await check("heartbeat writes a fresh beat file and stops cleanly", async () => {
    const dir = mkdtempSync(join(tmpdir(), "pii-heartbeat-"))
    const path = join(dir, "harness", "pii-plugin.heartbeat")
    const { startHeartbeat, heartbeatPath } = await import("./heartbeat.ts")
    assert.equal(
      heartbeatPath({ HARNESS_PII_HEARTBEAT: path }),
      path,
      "explicit HARNESS_PII_HEARTBEAT wins",
    )
    const stop = startHeartbeat({ path, intervalMs: 50 })
    const first = statSync(path).mtimeMs
    assert.ok(Date.now() - first < 10_000, "initial beat is fresh")
    await new Promise((resolve) => setTimeout(resolve, 120))
    const second = statSync(path).mtimeMs
    assert.ok(second >= first, "interval beat refreshes the file")
    stop()
  })

  await check("analyzer client sends the required request and reads names-only /recognizers", async () => {
    let seen = null
    const server = http.createServer((request, response) => {
      let body = ""
      request.on("data", (chunk) => {
        body += chunk
      })
      request.on("end", () => {
        response.setHeader("content-type", "application/json")
        if (request.url === "/analyze") {
          seen = JSON.parse(body)
          const start = seen.text.indexOf("Jana")
          response.end(
            JSON.stringify([
              { entity_type: "PERSON", start, end: start + 4, score: 0.9 },
            ]),
          )
          return
        }
        if (request.url === "/recognizers") {
          response.end(JSON.stringify(["EmailRecognizer", "PhoneRecognizer", "PersonRecognizer"]))
          return
        }
        response.statusCode = 404
        response.end("{}")
      })
    })
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve))
    const port = server.address().port
    const url = `http://127.0.0.1:${port}`
    try {
      const hits = await analyze("hi Jana", {
        url,
        entities: ["PERSON"],
        adHocRecognizers: [{ name: "x", supported_entity: "X", patterns: [] }],
        timeoutMs: 1000,
      })
      assert.equal(hits.length, 1)
      assert.equal(hits[0].entity_type, "PERSON")
      assert.equal(seen.language, "en")
      assert.deepEqual(seen.entities, ["PERSON"])
      assert.equal(Array.isArray(seen.ad_hoc_recognizers), true)
      const names = await fetchRecognizers({ url, timeoutMs: 1000 })
      assert.deepEqual(names, ["EmailRecognizer", "PhoneRecognizer", "PersonRecognizer"])
      const synced = await loadPatternEngine({ url, timeoutMs: 1000 })
      assert.equal(synced.source, "sidecar-names")
      assert.equal(synced.engine.patterns.some((pattern) => pattern.entity === "EMAIL"), true)
      assert.equal(synced.engine.patterns.some((pattern) => pattern.entity === "PHONE"), true)
    } finally {
      if (typeof server.closeAllConnections === "function") server.closeAllConnections()
      await new Promise((resolve) => server.close(resolve))
    }
  })

  await check("extractTokens finds primary and sequence tokens only", () => {
    assert.deepEqual(
      extractTokens("a EMAIL_ABCDEF123456 b EMP_001 c [IP_BLOCKED] d").sort(),
      ["EMAIL_ABCDEF123456", "EMP_001"].sort(),
    )
  })

  await check("applyRedactions blocks secrets and public IPs while keeping URLs", () => {
    const text = "see https://x.example/a@b.c and 8.8.8.8 or 10.0.0.1"
    const result = applyRedactions(
      text,
      [
        { start: text.indexOf("https"), end: text.indexOf(" and"), type: "EMAIL", score: 0.9 },
        { start: text.indexOf("8.8.8.8"), end: text.indexOf("8.8.8.8") + 7, type: "IP_ADDRESS", score: 0.7 },
        { start: text.indexOf("10.0.0.1"), end: text.indexOf("10.0.0.1") + 8, type: "IP_ADDRESS", score: 0.7 },
      ],
      tokenService,
    )
    assert.equal(result.text.includes("https://x.example/a@b.c"), true)
    assert.equal(result.text.includes("[IP_BLOCKED]"), true)
    assert.equal(result.text.includes("10.0.0.1"), true)
  })

  console.log(`\n${checks} checks passed (offline; live sidecar not exercised)`)
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
