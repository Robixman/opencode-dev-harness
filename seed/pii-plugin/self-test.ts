/**
 * Offline synthetic self-test. No sidecar, no network beyond a loopback restore
 * server started on an ephemeral port. Run with:
 *
 *   node self-test.ts
 *   bun run self-test.ts
 */

import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { mkdtempSync, readFileSync, rmSync, statSync, appendFileSync } from "node:fs"
import http from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { analyze, fetchRecognizers, isNonLatinScript, mixAnalysis } from "./analyze-client.ts"
import { AuditLog } from "./audit.ts"
import { rewriteBody } from "./body-rewrite.ts"
import { LruCache, SessionSkip, cacheKey, hashText } from "./cache.ts"
import { deriveRestoreSecret, writeRestoreSecretFile } from "./config.ts"
import { restoreHttpResponse } from "./http-restore.ts"
import { log, logPath } from "./log.ts"
import { adHocRecognizers, fallbackEngine, idSpanPlausible, loadPatternEngine, nerSpanPlausible, scan } from "./patterns.ts"
import { redactText } from "./redact.ts"
import { tightenSidecarSpan } from "./patterns.ts"
import { RetokenizeIndex, restoreToolInput, restoreTokens, seedRetokenizeIndex } from "./restore-text.ts"
import { startRestoreServer, startRestoreServerWithRetry } from "./restore-server.ts"
import { runPrimarySeam } from "./seams.ts"
import {
  applyRedactions,
  createTokenService,
  entityTypeForToken,
  extractTokens,
  isAllowlistedIp,
  isPlaceholder,
  isProtectedPlaceholder,
  normaliseValue,
} from "./tokenize.ts"
import { getVaultStore, VaultStore } from "./vault.ts"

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
  // Must be set before the first log() call in the process: log.ts caches the
  // resolved path lazily on first use.
  const diagnosticsPath = join(tempRoot, "diagnostics", "pii.log")
  process.env.HARNESS_PII_LOG = diagnosticsPath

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
    // Shape-only check: production wires vault membership through
    // isKnownToken, so a hex-shaped value passes through only when the vault
    // knows it. Without a predicate the legacy conservative behavior applies.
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

  await check("token-shaped internal IDs are redacted when not vault-known and stable when known", () => {
    const known = new Set()
    const scoped = createTokenService({
      key,
      scope: "global",
      isKnownToken: (value) => known.has(value),
    })
    const emp = "EMP_8FC6ED035FD3"
    const phone = "PHONE_5120390B10B1"
    const text = `employee ${emp} phone ${phone}`
    const spans = [
      { start: text.indexOf(emp), end: text.indexOf(emp) + emp.length, type: "EMPLOYEE_ID", score: 0.9 },
      { start: text.indexOf(phone), end: text.indexOf(phone) + phone.length, type: "PHONE", score: 0.9 },
    ]
    const first = applyRedactions(text, spans, scoped)
    assert.notEqual(first.text, text)
    const empToken = first.decisions.find((decision) => decision.entity_type === "EMPLOYEE_ID").token
    const phoneToken = first.decisions.find((decision) => decision.entity_type === "PHONE").token
    assert.match(empToken, /^EMP_[0-9A-F]{12}$/)
    assert.match(phoneToken, /^PHONE_[0-9A-F]{12}$/)
    assert.notEqual(empToken, emp)
    assert.notEqual(phoneToken, phone)
    assert.equal(first.text.includes(emp), false)
    assert.equal(first.text.includes(phone), false)
    // A hex-shaped value without vault membership is not a protected placeholder.
    assert.equal(isProtectedPlaceholder(emp, (value) => known.has(value)), false)
    assert.equal(isProtectedPlaceholder("EMP_042", () => false), true, "sequence tokens stay protected")
    assert.equal(isProtectedPlaceholder("[IP_BLOCKED]", () => false), true, "markers stay protected")

    known.add(empToken)
    known.add(phoneToken)
    const again = applyRedactions(
      first.text,
      [
        {
          start: first.text.indexOf(empToken),
          end: first.text.indexOf(empToken) + empToken.length,
          type: "EMPLOYEE_ID",
          score: 0.9,
        },
        {
          start: first.text.indexOf(phoneToken),
          end: first.text.indexOf(phoneToken) + phoneToken.length,
          type: "PHONE",
          score: 0.9,
        },
      ],
      scoped,
    )
    assert.equal(again.text, first.text, "vault-known tokens re-redact byte-identically")
    assert.equal(
      again.decisions.filter((decision) => decision.decision === "tokenize").length,
      0,
    )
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
    // Default posture (HARNESS_PII_BLOCK unset): public IPs and secrets mint
    // restorable tokens; the provider still only ever sees token bytes.
    assert.match(result.text, /IP_[0-9A-F]{12}/)
    assert.match(result.text, /SECRET_[0-9A-F]{12}/)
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
    assert.equal(result.decisions.filter((decision) => decision.decision === "block").length, 0)
  })

  await check("no block decision: secrets and public IPs are tokenized and vaulted", () => {
    // Operator policy (2026-11-08): blocking is abolished stack-wide. Every
    // detection mints a restorable token; the only non-token outcomes are
    // deliberate "keep" passes (allowlisted/private IPs, URLs, placeholders).
    const result = redactText(SYNTHETIC, {
      engine,
      tokenService,
      sidecarHits: [
        {
          entity_type: "PERSON",
          start: SYNTHETIC.indexOf(PERSON),
          end: SYNTHETIC.indexOf(PERSON) + PERSON.length,
          score: 0.92,
          rule: "spacy",
        },
      ],
    })
    assert.doesNotMatch(result.text, /\[IP_BLOCKED\]/)
    assert.doesNotMatch(result.text, /\[SECRET_BLOCKED\]/)
    assert.match(result.text, /SECRET_[0-9A-F]{12}/)
    assert.match(result.text, /IP_[0-9A-F]{12}/)
    for (const d of result.decisions) {
      if (d.decision === "tokenize") {
        assert.ok(d.token, `a tokenize row must carry a token (${d.entity_type} ${d.raw})`)
      }
    }
    assert.equal(
      result.decisions.some((d) => d.decision === "block"),
      false,
      "no block decisions may exist",
    )
    // Secrets are restorable: the token type comes back through the prefix map.
    const secretToken = result.text.match(/SECRET_[0-9A-F]{12}/)?.[0]
    assert.equal(entityTypeForToken(secretToken), "SECRET")

    // Legacy markers from older deployments stay placeholder-protected: the
    // plugin must never mistake them for redactable content.
    const legacy = "old transcript [IP_BLOCKED] and [SECRET_BLOCKED] markers"
    const re = redactText(legacy, { engine, tokenService, sidecarHits: [] })
    assert.equal(re.text, legacy)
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

  await check("NER plausibility rejects code fragments and keeps real names", () => {
    for (const junk of [
      "hostRequest('service",
      "DEGRADE_SECOND_CHANCE=0",
      "OMO_SLIM_VERSION=3.0.6",
      "credential.helper=!'/home",
      "glm-5.3",
    ]) {
      assert.equal(nerSpanPlausible("PERSON", junk), false, `NER gate should reject ${junk}`)
    }
    // "P&G"/"3M" were keepers until the 2026-11-08 length floor 4; now
    // deliberate recall costs (asserted in the later FP check).
    for (const real of ["Jean-Pierre", "O'Brien", "St. Mary's", "Jana Nováková"]) {
      assert.equal(nerSpanPlausible("PERSON", real), true, `NER gate should keep ${real}`)
      // ORGANIZATION normalises to ORG and must use the same gate.
      assert.equal(nerSpanPlausible("ORGANIZATION", real), true)
    }
    assert.equal(nerSpanPlausible("LOCATION", "glm-5.3"), false)
    // Parentheses are structural: a parenthetical label is a deliberate
    // false-negative cost of the gate.
    assert.equal(nerSpanPlausible("PERSON", "Muhammad Ali (boxer)"), false)
    // Non-NER entity types are out of scope.
    assert.equal(nerSpanPlausible("EMAIL", "a(b)@c.example"), true)
  })

  await check("sidecar NER plausibility drops code fragments but keeps pattern hits", () => {
    const junk = "hostRequest('service"
    const email = "jana@acme.example"
    const text = `call ${junk} with ${email}`
    const junkStart = text.indexOf(junk)
    const emailStart = text.indexOf(email)
    const result = redactText(text, {
      engine,
      tokenService,
      sidecarHits: [
        {
          entity_type: "PERSON",
          start: junkStart,
          end: junkStart + junk.length,
          score: 0.9,
          rule: "spacy",
        },
        {
          entity_type: "EMAIL_ADDRESS",
          start: emailStart,
          end: emailStart + email.length,
          score: 0.95,
          rule: "spacy",
        },
      ],
    })
    assert.equal(result.text.includes(junk), true, "implausible NER span must stay raw")
    assert.equal(result.text.includes(email), false, "email span is pattern-backed and still tokenised")
    assert.match(result.text, /EMAIL_[0-9A-F]{12}/)
    assert.equal(result.text.includes("PERSON_"), false)
  })

  await check("2026-11-08 audit FPs: acronym/file/lowercase NER spans, word-shaped ID spans, short phones", () => {
    // Live vault rows the pii-audit panel exposed; each skipped a gate.
    const nfp = [
      ["ORG", "API"], ["ORG", "SQL"], ["ORG", "SDK"], ["ORG", "PII"],
      ["ORG", "MCP"], ["ORG", "EADDRINUSE"], ["PERSON", "BIN"],
      ["ORG", "Button.tsx"], ["ORG", "audit.jsonl"], ["ORG", "stub-provider.mjs"],
      ["PERSON", "max"], ["PERSON", "claude"], ["ORG", "vscode"],
      ["ORG", "worldwide"], ["LOCATION", "sector"],
      // 2026-11-08 second pass: 1-3 character words and non-letter spans.
      ["ORG", "UI"], ["ORG", "IP"], ["ORG", "MAC"], ["ORG", "AI"],
      ["ORG", "A5"], ["ORG", "A6"], ["LOCATION", "GB"],
      ["PERSON", "ps"], ["PERSON", "-s"], ["ORG", "D3"], ["PERSON", "Tab"],
      ["ORG", ":** exit non-zero"], ["PERSON", "≥1 token"],
    ]
    for (const [type, value] of nfp) {
      assert.equal(nerSpanPlausible(type, value), false, `NER gate should reject ${type} ${value}`)
    }
    for (const real of ["Jana Nováková", "O'Brien", "St. Mary's", "Jean-Pierre", "Dan Li"]) {
      assert.equal(nerSpanPlausible("ORG", real), true, `NER gate must keep ORG ${real}`)
      assert.equal(nerSpanPlausible("PERSON", real), true, `NER gate must keep PERSON ${real}`)
    }
    assert.equal(nerSpanPlausible("LOCATION", "Berlin"), true)
    // Superseded keep cases (length floor 4 operator decision): recorded as
    // deliberate recalls, not keepers.
    assert.equal(nerSpanPlausible("ORG", "3M"), false)
    assert.equal(nerSpanPlausible("ORG", "P&G"), false)

    // Internal-ID family: a sidecar/registry span without a digit is a word.
    for (const [type, value] of [
      ["BIN", "binary"], ["BIN", "bind-mount"], ["BIN", "binding"],
      ["ORDER", "ordering"], ["ORDER", "ordinary"], ["ORDER", "order will"],
      ["SKU", "sku token"], ["SITE", "site staff"],
    ]) {
      assert.equal(idSpanPlausible(type, value), false, `ID gate should reject ${type} ${value}`)
    }
    // The gates apply inside the shared pipeline, not only as pure functions:
    // a sidecar hit that passes no gate stays raw, and the pipeline's engine
    // spans (pattern-backed, exact) are unaffected.
    const carry = "ship binary and ordering past sku token"
    const side = ["binary", "ordering", "sku token"].map((v) => ({
      entity_type: v === "binary" ? "BIN" : v === "ordering" ? "ORDER" : "SKU",
      start: carry.indexOf(v),
      end: carry.indexOf(v) + v.length,
      score: 0.9,
      rule: "spacy",
    }))
    const result = redactText(carry, { engine, tokenService, sidecarHits: side })
    assert.equal(result.text, carry, "word-shaped ID spans must not mint tokens")
    assert.equal(result.decisions.some((d) => d.decision === "tokenize"), false)
    // A digit-bearing counterpart mints normally (registry + plugin agree).
    const realIds = "BIN-42 and ORDER-2026-0042 ship out"
    const bin = realIds.indexOf("BIN-42")
    const ord = realIds.indexOf("ORDER-2026-0042")
    const realResult = redactText(realIds, {
      engine,
      tokenService,
      sidecarHits: [
        { entity_type: "BIN", start: bin, end: bin + "BIN-42".length, score: 0.9, rule: "bin" },
        { entity_type: "ORDER", start: ord, end: ord + "ORDER-2026-0042".length, score: 0.9, rule: "order" },
      ],
    })
    assert.match(realResult.text, /BIN_[0-9A-F]{12}/)
    assert.match(realResult.text, /ORDER_[0-9A-F]{12}/)

    // Short digit fragments must not become PHONE tokens via the sidecar.
    const shortPhone = "desk 16865 extension"
    const phoneHits = [{ entity_type: "PHONE", start: shortPhone.indexOf("16865"), end: shortPhone.indexOf("16865") + 5, score: 0.9 }]
    const phoneResult = redactText(shortPhone, { engine, tokenService, sidecarHits: phoneHits })
    assert.equal(phoneResult.text.includes("16865"), true, "a 5-digit fragment must stay raw")
    assert.equal(phoneResult.decisions.some((d) => d.decision === "tokenize"), false)
  })

  await check("email sidecar span tightens to the address inside quotes", () => {
    const quoted = `'jana.kowalska@example.com`
    const result = tightenSidecarSpan(quoted, "EMAIL", 0, quoted.length)
    assert.deepEqual(result, { start: 1, end: quoted.length })
    const wrapped = `[jana.kowalska@example.com]`
    const result2 = tightenSidecarSpan(wrapped, "EMAIL", 0, wrapped.length)
    // Only quote runs are stripped; brackets are not part of the contract.
    assert.deepEqual(result2, { start: 0, end: wrapped.length })
    const plain = `jana.kowalska@example.com`
    const result3 = tightenSidecarSpan(plain, "EMAIL", 0, plain.length)
    assert.deepEqual(result3, { start: 0, end: plain.length })
  })

  await check("whole-match NER spans shrink off a swallowed leading label word", () => {
    // Regression for the 2026-11-08 production Die(ReferenceError): this exact
    // branch is on the redact path of any ORG-labelled span starting with a
    // label word. raw/length mistakes here abort the provider call.
    const text = "Organization Acme Logistics Inc. replied"
    const start = text.indexOf("Organization Acme Logistics Inc.")
    const result = redactText(text, {
      engine,
      tokenService,
      sidecarHits: [
        { entity_type: "ORG", start, end: start + "Organization Acme Logistics Inc.".length, score: 0.9, rule: "spacy" },
      ],
    })
    assert.match(result.text, /ORG_[0-9A-F]{12} replied/)
    assert.equal(result.text.includes("Organization "), true, "the label word stays outside the token span")
    const mintedValue = result.text.match(/ORG_[0-9A-F]{12}/)
    assert.ok(mintedValue)
    // The value in the vault corresponds to the tightened remainder.
    assert.equal(tokenService.tokenFor("ORG", "Acme Logistics Inc."), mintedValue[0])
    // A non-label NER span stays whole.
    const unchanged = "Node Foundation met"
    const nStart = unchanged.indexOf("Node Foundation")
    const result2 = redactText(unchanged, {
      engine,
      tokenService,
      sidecarHits: [{ entity_type: "ORG", start: nStart, end: nStart + "Node Foundation".length, score: 0.9, rule: "spacy" }],
    })
    assert.equal(tokenService.tokenFor("ORG", "Node Foundation"), result2.text.match(/ORG_[0-9A-F]{12}/)[0])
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
    assert.match(result.body, /IP_[0-9A-F]{12}/)
    assert.match(result.body, /SECRET_[0-9A-F]{12}/)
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
    // A successful sidecar /recognizers sync must not drop the entities the
    // harness defines itself: the synced engine only carries registry patterns,
    // so the ad-hoc set has to keep supplying SITE/TENANT/SECRET as well.
    const syncedOnly = {
      patterns: engine.patterns.filter(
        (pattern) => !["SITE", "TENANT", "SECRET"].includes(pattern.entity)
      ),
    }
    const adHocSynced = adHocRecognizers(syncedOnly)
    for (const entity of ["SITE", "TENANT", "SECRET"]) {
      assert.equal(
        adHocSynced.some((item) => item.supported_entity === entity),
        true,
        `ad-hoc set lost ${entity} after a sidecar sync`
      )
    }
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

  await check("vault lookup/has see appends from a second instance after a file refresh", () => {
    const dir = join(tempRoot, "vault-refresh")
    const first = new VaultStore(dir)
    const second = new VaultStore(dir)
    first.append("EMP_ABCDEF123456", "employee")
    // Exercises the file-signature backstop, not the module singleton.
    assert.equal(second.lookup("EMP_ABCDEF123456"), "employee")
    assert.equal(second.has("EMP_ABCDEF123456"), true)
    const sharedA = getVaultStore(dir, {})
    const sharedB = getVaultStore(dir, {})
    assert.equal(sharedA, sharedB, "getVaultStore returns the same instance for one key")
    assert.equal(getVaultStore(dir, {}), sharedA)
  })

  await check("an externally wiped vault file stops lookup and clears ghost lookups", () => {
    // Repro of the 2026-11-08 plan-B report: vault.jsonl deleted mid-session,
    // the process kept restoring an NER false-positive ("Markdown") because the
    // in-memory records/decrypted maps outlived the file.
    const dir = join(tempRoot, "vault-wipe-ghost")
    const vault = new VaultStore(dir)
    const raw = "Markdown"
    const personToken = tokenService.tokenFor("PERSON", raw)
    vault.append(personToken, raw)
    assert.equal(vault.lookup(personToken), raw)

    rmSync(join(dir, "vault.jsonl"))
    // lookup()/has() verify the file signature before serving memory, so the
    // wiped file wins over this process's cached state.
    assert.equal(vault.has(personToken), false, "a wiped token must not stay known")
    assert.equal(
      vault.lookup(personToken),
      undefined,
      "a wiped value must not restore from a stale cache",
    )
  })

  await check("the reverse index reseeds after a vault wipe via the reload event", () => {
    const dir = join(tempRoot, "vault-wipe-index")
    const vault = new VaultStore(dir)
    const raw = "Markdown"
    const personToken = tokenService.tokenFor("PERSON", raw)
    vault.append(personToken, raw)

    const index = new RetokenizeIndex()
    seedRetokenizeIndex(index, vault)
    assert.equal(index.apply(`keep ${raw} formatting`), `keep ${personToken} formatting`)

    const reloads = []
    const unsubscribe = vault.onReload(() => reloads.push(1))
    rmSync(join(dir, "vault.jsonl"))
    // Any lookup refreshes the file view first and emits the reload event.
    assert.equal(vault.lookup(personToken), undefined)
    assert.equal(reloads.length >= 1, true, "wipe must fire the reload event")
    unsubscribe()

    // Production wiring (index.ts): a reload clears the index, then reseeds
    // from the fresh (now empty) vault view.
    index.clear()
    seedRetokenizeIndex(index, vault)
    assert.equal(
      index.apply(`keep ${raw} formatting`),
      `keep ${raw} formatting`,
      "ghost value must stop retokenizing after the wipe",
    )
  })

  await check("restore turns vault tokens back, repairs duplicated labels and escapes JSON", () => {
    const dir = join(tempRoot, "restore-text")
    const vault = new VaultStore(dir)
    const rawEmail = "abc@dce.it"
    const rawName = 'Jana "J" Kowalska'
    const email = tokenService.tokenFor("EMAIL", rawEmail)
    const name = tokenService.tokenFor("PERSON", rawName)
    vault.append(email, rawEmail)
    vault.append(name, rawName)
    assert.equal(restoreTokens(`mail ${email}`, vault).text, `mail ${rawEmail}`)
    // Production repro: the model duplicated the label prefix (same hex tail).
    assert.equal(restoreTokens(`EMAIL${email}`, vault).text, rawEmail)
    assert.equal(restoreTokens("EMP_8FC6ED035FD3", vault).text, "EMP_8FC6ED035FD3")
    assert.equal(restoreTokens(`{"to":"${email}"}`, vault, { jsonEscape: true }).text, `{"to":"${rawEmail}"}`)
    assert.equal(
      restoreTokens(`{"name":"${name}"}`, vault, { jsonEscape: true }).text,
      `{"name":"${JSON.stringify(rawName).slice(1, -1)}"}`,
    )
    // Unknown token-shaped strings without a known suffix are left as-is.
    assert.equal(restoreTokens("SITE_ABCDEF123456", vault).text, "SITE_ABCDEF123456")
  })

  await check("streaming SSE restore survives split tokens, held tails and CRLF/UTF-8 splits", async () => {
    const dir = join(tempRoot, "restore-sse")
    const vault = new VaultStore(dir)
    const rawEmail = "abc@dce.it"
    const rawPhone = "+36405346455"
    const email = tokenService.tokenFor("EMAIL", rawEmail)
    const phone = tokenService.tokenFor("PHONE", rawPhone)
    vault.append(email, rawEmail)
    vault.append(phone, rawPhone)
    const events = []
    const add = (piece) =>
      events.push(
        `data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: piece }, finish_reason: null }] })}\r\n\r\n`,
      )
    add(`Hi ${email.slice(0, 4)}`)
    add(email.slice(4, 11))
    add(email.slice(11))
    add(` and ${phone}`)
    events.push(`data: ${JSON.stringify({ choices: [{ index: 0, delta: {}, finish_reason: "stop" }] })}\r\n\r\n`)
    events.push("data: [DONE]\r\n\r\n")
    const bytes = new TextEncoder().encode(events.join(""))
    const stream = new ReadableStream({
      start(controller) {
        for (let index = 0; index < bytes.length; index += 3) {
          controller.enqueue(bytes.slice(index, index + 3))
        }
        controller.close()
      },
    })
    const event = {
      response: new Response(stream, { headers: { "content-type": "text/event-stream; charset=utf-8" } }),
    }
    restoreHttpResponse(event, { vault, retokenizeIndex: new RetokenizeIndex() })
    const output = await event.response.text()
    const text = output
      .split(/\r?\n/)
      .filter((line) => line.startsWith("data: ") && !line.includes("[DONE]"))
      .map((line) => JSON.parse(line.slice(6)))
      .map((item) => item.choices?.[0]?.delta?.content ?? "")
      .join("")
    assert.equal(text, `Hi ${rawEmail} and ${rawPhone}`)
    assert.equal(output.includes(email), false)
    assert.equal(output.includes(phone), false)
  })

  await check("SSE flush precedes lifecycle-closing events (Anthropic stop, Responses done)", async () => {
    const dir = join(tempRoot, "restore-close")
    const vault = new VaultStore(dir)
    const rawEmail = "abc@dce.it"
    const email = tokenService.tokenFor("EMAIL", rawEmail)
    vault.append(email, rawEmail)

    // Anthropic: the last delta ends with a token that is held; the flush must
    // be emitted before content_block_stop or the parser drops it.
    const anthropic = [
      `event: content_block_delta\ndata: ${JSON.stringify({ type: "content_block_delta", index: 0, delta: { type: "text_delta", text: `mail ${email}` } })}\n\n`,
      `event: content_block_stop\ndata: ${JSON.stringify({ type: "content_block_stop", index: 0 })}\n\n`,
      `event: message_stop\ndata: ${JSON.stringify({ type: "message_stop" })}\n\n`,
    ].join("")
    const anthropicEvent = {
      response: new Response(new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(anthropic))
          controller.close()
        },
      }), { headers: { "content-type": "text/event-stream" } }),
    }
    restoreHttpResponse(anthropicEvent, { vault, retokenizeIndex: new RetokenizeIndex() })
    const anthropicOut = await anthropicEvent.response.text()
    const stopIndex = anthropicOut.indexOf("content_block_stop")
    const rawIndex = anthropicOut.indexOf(rawEmail)
    assert.ok(rawIndex !== -1, anthropicOut)
    assert.ok(rawIndex < stopIndex, "flush must precede content_block_stop")

    // Responses: a held tool-arg tail must be flushed before output_item.done.
    const responses = [
      `data: ${JSON.stringify({ type: "response.function_call_arguments.delta", item_id: "fc_1", output_index: 0, delta: `{"to":"${email}` })}\n\n`,
      `data: ${JSON.stringify({ type: "response.output_item.done", output_index: 0, item: { id: "fc_1", type: "function_call", arguments: `{"to":"${email}"}` } })}\n\n`,
    ].join("")
    const responsesEvent = {
      response: new Response(new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(responses))
          controller.close()
        },
      }), { headers: { "content-type": "text/event-stream" } }),
    }
    restoreHttpResponse(responsesEvent, { vault, retokenizeIndex: new RetokenizeIndex() })
    const responsesOut = await responsesEvent.response.text()
    const responsesData = responsesOut
      .split("\n")
      .filter((line) => line.startsWith("data: "))
      .map((line) => JSON.parse(line.slice(6)))
    const done = responsesData.find((item) => item.type === "response.output_item.done")
    assert.ok(done, responsesOut)
    assert.deepEqual(JSON.parse(done.item.arguments), { to: rawEmail })
    assert.equal(responsesOut.includes(email), false, "token must not remain")
  })

  await check("non-stream JSON restores tool-argument strings with inner JSON escaping", async () => {
    const dir = join(tempRoot, "restore-json-args")
    const vault = new VaultStore(dir)
    const rawName = 'A"B Example'
    const name = tokenService.tokenFor("PERSON", rawName)
    vault.append(name, rawName)
    const body = JSON.stringify({
      choices: [{ message: { tool_calls: [{ function: { arguments: `{"name":"${name}"}` } }] } }],
    })
    const event = { response: new Response(body, { headers: { "content-type": "application/json" } }) }
    restoreHttpResponse(event, { vault, retokenizeIndex: new RetokenizeIndex() })
    const parsed = JSON.parse(await event.response.text())
    const args = parsed.choices[0].message.tool_calls[0].function.arguments
    assert.deepEqual(JSON.parse(args), { name: rawName })
  })

  await check("production repro: subagent prompt, child echo and final reply are restored to raw", async () => {
    const dir = join(tempRoot, "restore-repro")
    const vault = new VaultStore(dir)
    const rawEmail = "abc@dce.it"
    const rawPhone = "+36405346455"
    const email = tokenService.tokenFor("EMAIL", rawEmail)
    const phone = tokenService.tokenFor("PHONE", rawPhone)
    vault.append(email, rawEmail)
    vault.append(phone, rawPhone)

    const transform = async (body) => {
      const bytes = new TextEncoder().encode(body)
      const stream = new ReadableStream({
        start(controller) {
          for (let index = 0; index < bytes.length; index += 5) {
            controller.enqueue(bytes.slice(index, index + 5))
          }
          controller.close()
        },
      })
      const event = {
        response: new Response(stream, { headers: { "content-type": "text/event-stream" } }),
      }
      restoreHttpResponse(event, { vault, retokenizeIndex: new RetokenizeIndex() })
      return event.response.text()
    }
    const collect = (output, pick) =>
      output
        .split(/\r?\n/)
        .filter((line) => line.startsWith("data: ") && !line.includes("[DONE]"))
        .map((line) => JSON.parse(line.slice(6)))
        .map(pick)
        .join("")

    // Parent dispatch prompt (tool arguments) was persisted as a token.
    const task = `Do nothing else. Just reply with exactly this line, nothing more:\n\n${email} and ${phone}`
    const args = JSON.stringify({ prompt: task })
    const toolEvents = []
    for (let index = 0; index < args.length; index += 4) {
      toolEvents.push(
        `data: ${JSON.stringify({ choices: [{ index: 0, delta: { tool_calls: [{ index: 0, function: { arguments: args.slice(index, index + 4) } }] }, finish_reason: null }] })}\n\n`,
      )
    }
    toolEvents.push(`data: ${JSON.stringify({ choices: [{ index: 0, delta: {}, finish_reason: "stop" }] })}\n\n`, "data: [DONE]\n\n")
    const toolOut = await transform(toolEvents.join(""))
    assert.equal(
      JSON.parse(collect(toolOut, (item) => item.choices?.[0]?.delta?.tool_calls?.[0]?.function?.arguments ?? "")).prompt,
      task.replace(email, rawEmail).replace(phone, rawPhone),
    )
    assert.equal(toolOut.includes(email), false)

    // Child echo: its transcript must be raw, not tokens.
    const childText = `${email} and ${phone}`
    const childOut = await transform(
      `data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: childText.slice(0, 6) }, finish_reason: null }] })}\n\n` +
        `data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: childText.slice(6) }, finish_reason: null }] })}\n\n` +
        `data: ${JSON.stringify({ choices: [{ index: 0, delta: {}, finish_reason: "stop" }] })}\n\n` +
        "data: [DONE]\n\n",
    )
    assert.equal(collect(childOut, (item) => item.choices?.[0]?.delta?.content ?? ""), `${rawEmail} and ${rawPhone}`)

    // Parent final answer: the mock copy slip EMAILEMAIL_<hex> must be repaired.
    const slipped = `EMAIL${email} and ${phone}`
    const parentOut = await transform(
      `data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: slipped.slice(0, 8) }, finish_reason: null }] })}\n\n` +
        `data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: slipped.slice(8) }, finish_reason: null }] })}\n\n` +
        `data: ${JSON.stringify({ choices: [{ index: 0, delta: {}, finish_reason: "stop" }] })}\n\n` +
        "data: [DONE]\n\n",
    )
    assert.equal(collect(parentOut, (item) => item.choices?.[0]?.delta?.content ?? ""), `${rawEmail} and ${rawPhone}`)
    assert.equal(parentOut.includes("EMAILEMAIL"), false)
  })

  await check("second chance re-tokenises a restored value before the provider body is sent", () => {
    const dir = join(tempRoot, "restore-second-chance")
    const vault = new VaultStore(dir)
    const raw = "Una Restored"
    const personToken = tokenService.tokenFor("PERSON", raw)
    vault.append(personToken, raw)
    const index = new RetokenizeIndex()
    seedRetokenizeIndex(index, vault)
    const body = JSON.stringify({
      messages: [{ role: "user", content: `contact ${raw} please` }],
      temperature: 0,
    })
    const result = rewriteBody(body, {
      engine,
      tokenService,
      retokenize: (text) => index.apply(text),
    })
    assert.equal(result.retokenized, true)
    assert.equal(result.body.includes(raw), false, "raw restored value must not reach the provider body")
    assert.equal(JSON.parse(result.body).messages[0].content, `contact ${personToken} please`)
  })

  await check("second chance retokenization is scoped to content paths", () => {
    const raw = "glm-5.3"
    const token = tokenService.tokenFor("PERSON", raw)
    const retokenize = (text) => (text.includes(raw) ? text.split(raw).join(token) : text)

    const modelBody = JSON.stringify({ model: "glm-5.3-flash" })
    const modelResult = rewriteBody(modelBody, { engine, tokenService, retokenize })
    assert.equal(modelResult.retokenized, false)
    assert.equal(modelResult.body, modelBody, "a model ID must stay byte-identical")

    const messagesBody = JSON.stringify({ messages: [{ role: "user", content: `use ${raw}` }] })
    const messagesResult = rewriteBody(messagesBody, { engine, tokenService, retokenize })
    assert.equal(messagesResult.retokenized, true)
    assert.equal(JSON.parse(messagesResult.body).messages[0].content, `use ${token}`)

    const systemBody = JSON.stringify({ system: `you are ${raw}` })
    assert.equal(rewriteBody(systemBody, { engine, tokenService, retokenize }).retokenized, true)

    const metadataBody = JSON.stringify({ metadata: { content: raw } })
    const metadataResult = rewriteBody(metadataBody, { engine, tokenService, retokenize })
    assert.equal(metadataResult.retokenized, false, "a deny segment wins over a content segment")
    assert.equal(metadataResult.body, metadataBody)

    // An unparsable body has no paths, so retokenization is deliberately skipped.
    const rawBody = `use ${raw}`
    assert.equal(rewriteBody(rawBody, { engine, tokenService, retokenize }).retokenized, false)
    assert.equal(rewriteBody(rawBody, { engine, tokenService, retokenize }).body, rawBody)

    // Pattern redaction is still global, including the model field.
    const emailResult = rewriteBody(JSON.stringify({ model: "a@b.com" }), { engine, tokenService })
    assert.match(JSON.parse(emailResult.body).model, /^EMAIL_[0-9A-F]{12}$/)
  })

  await check("retokenize boundaries never rewrite a value adjacent to a hyphen", () => {
    const modelIndex = new RetokenizeIndex()
    const modelToken = tokenService.tokenFor("PERSON", "glm-5.3")
    modelIndex.remember(modelToken, "glm-5.3")
    assert.equal(modelIndex.apply("glm-5.3-flash"), "glm-5.3-flash")
    assert.equal(modelIndex.apply("glm-5.3"), modelToken)

    const nameIndex = new RetokenizeIndex()
    const nameToken = tokenService.tokenFor("PERSON", "Jean-Pierre")
    nameIndex.remember(nameToken, "Jean-Pierre")
    assert.equal(nameIndex.apply("Jean-Pierre met Ana."), `${nameToken} met Ana.`)
    assert.equal(nameIndex.apply("jean-pierre"), "jean-pierre", "matching stays case-sensitive")
    assert.equal(nameIndex.apply("Jean-"), "Jean-")
  })

  await check("tool input restore is copy-on-write and retokenises restored values on the next request", async () => {
    const dir = join(tempRoot, "restore-tool")
    const vault = new VaultStore(dir)
    const raw = "Jane Q. Public"
    const token = tokenService.tokenFor("PERSON", raw)
    vault.append(token, raw)
    const index = new RetokenizeIndex()
    const input = { prompt: `ping ${token}`, nested: { oldString: `x ${token}` }, count: 2 }
    const next = restoreToolInput(input, {
      restore: (text) => restoreTokens(text, vault),
      onRestore: (hit, value) => index.remember(hit, value),
    })
    assert.equal(next.prompt, `ping ${raw}`)
    assert.equal(next.nested.oldString, `x ${raw}`)
    assert.equal(input.prompt, `ping ${token}`, "restore must not mutate the model-authored object")
    assert.equal(index.apply(`contact ${raw}`), `contact ${token}`)

    // The primary seam re-tokenises a restored value before analysis so a
    // pattern-only tool-call unit cannot send the raw name to the provider.
    const audit = new AuditLog(join(dir, "audit.jsonl"), {
      mode: "enforce",
      policyVersion: "pii-v1:enforce",
      tokenService,
    })
    const event = {
      sessionID: "ses-restore-tool",
      messages: [{ content: [{ type: "tool-call", input: { prompt: `send ${raw}` } }] }],
    }
    const runtime = {
      config: {
        mode: "enforce",
        policyVersion: "pii-v1:enforce",
        analyzeMaxChars: 50000,
        timeoutMs: 1000,
        analyzerUrl: "http://127.0.0.1:1",
        entities: ["EMAIL_ADDRESS"],
        ipAllowlist: [],
      },
      tokenService,
      vault,
      audit,
      engine,
      cache: new LruCache(10),
      skip: new SessionSkip(),
      retokenize: (text) => index.apply(text),
    }
    await runPrimarySeam(event, runtime)
    assert.equal(event.messages[0].content[0].input.prompt, `send ${token}`)
  })

  await check("restore index seeds NER values from the vault so a restart still re-tokenises them", () => {
    const dir = join(tempRoot, "restore-seed")
    const vault = new VaultStore(dir)
    const rawName = "Orlaith Ni Bhraonain"
    const nameToken = tokenService.tokenFor("PERSON", rawName)
    const emailToken = tokenService.tokenFor("EMAIL", "seed@example.com")
    vault.append(nameToken, rawName)
    vault.append(emailToken, "seed@example.com")
    // A fresh process has no restore history; only the vault is available.
    const index = new RetokenizeIndex()
    const seeded = seedRetokenizeIndex(index, vault)
    assert.equal(seeded, 1, "only NER-covered values are seeded")
    assert.equal(index.apply(`hello ${rawName}`), `hello ${nameToken}`)
    // Pattern-covered entities are intentionally re-minted by the pattern engine.
    assert.equal(index.apply("seed@example.com"), "seed@example.com")
    assert.equal(vault.tokens?.().length >= 2, true)
  })

  await check("restore index seeding skips implausible NER raws when a predicate is supplied", () => {
    const dir = join(tempRoot, "restore-seed-plausible")
    const vault = new VaultStore(dir)
    const rawName = "Orlaith Ni Bhraonain"
    const nameToken = tokenService.tokenFor("PERSON", rawName)
    const junkToken = tokenService.tokenFor("PERSON", "glm-5.3")
    vault.append(nameToken, rawName)
    vault.append(junkToken, "glm-5.3")
    const index = new RetokenizeIndex()
    const seeded = seedRetokenizeIndex(index, vault, nerSpanPlausible)
    assert.equal(seeded, 1, "an implausible vault value is not seeded")
    assert.equal(index.apply(`hello ${rawName}`), `hello ${nameToken}`)
    assert.equal(index.apply("hello glm-5.3"), "hello glm-5.3")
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
    // Omitted direction is a mint row; old readers keep working.
    assert.equal(entry.direction, "mint")
    assert.equal(JSON.parse(line.trim()).mode, "shadow")
    assert.equal(statSync(join(dir, "audit.jsonl")).mode & 0o777, 0o600)
  })

  await check("restore is audited with direction=restore, the mint value_hmac and no raw value", async () => {
    const dir = join(tempRoot, "restore-audit")
    const vault = new VaultStore(dir)
    const audit = new AuditLog(join(dir, "audit.jsonl"), {
      mode: "enforce",
      policyVersion: "pii-v1:enforce",
      tokenService,
    })
    const raw = "restore-audit@example.com"
    const token = tokenService.tokenFor("EMAIL", raw)
    vault.append(token, raw)
    const mint = audit.record(
      {
        entity_type: "EMAIL",
        token,
        decision: "tokenize",
        rule: "email",
        score: 0.9,
        raw,
      },
      { sessionId: "ses-mint", seam: "context", rule: "primary", keyId: vault.keyId },
    )

    const handle = await startRestoreServer({
      vault,
      secret: "restore-audit-secret",
      host: "127.0.0.1",
      port: 0,
      mode: "enforce",
      audit,
      tokenService,
    })
    try {
      const response = await fetch(`http://127.0.0.1:${handle.port}/restore`, {
        method: "POST",
        headers: {
          "x-harness-pii-secret": "restore-audit-secret",
          "content-type": "application/json",
        },
        body: JSON.stringify({ tokens: [token] }),
      })
      assert.equal(response.status, 200)
      const payload = await response.json()
      assert.equal(payload.restored[token], raw)
    } finally {
      await handle.close()
    }

    // The http.response seam goes through the same audit path and carries the
    // session that produced the response.
    const event = {
      sessionID: "ses-restore-http",
      response: new Response(JSON.stringify({ text: `mail ${token}` }), {
        headers: { "content-type": "application/json" },
      }),
    }
    restoreHttpResponse(event, {
      vault,
      audit,
      tokenService,
      retokenizeIndex: new RetokenizeIndex(),
    })
    const restored = await event.response.json()
    assert.equal(restored.text, `mail ${raw}`)

    const text = readFileSync(join(dir, "audit.jsonl"), "utf8")
    const rows = text
      .split("\n")
      .filter((line) => line.trim() !== "")
      .map((line) => JSON.parse(line))
    const mintRow = rows.find((row) => row.direction === "mint" && row.token === token)
    const serverRow = rows.find(
      (row) => row.direction === "restore" && row.token === token && row.seam === "restore.server",
    )
    const httpRow = rows.find(
      (row) => row.direction === "restore" && row.token === token && row.seam === "http.response",
    )
    assert.ok(mintRow, "mint row missing")
    assert.ok(serverRow, "restore server row missing")
    assert.ok(httpRow, "http.response row missing")
    assert.equal(mintRow.value_hmac, mint.value_hmac)
    assert.equal(serverRow.value_hmac, mintRow.value_hmac, "restore must join the mint row by value_hmac")
    assert.equal(serverRow.decision, "tokenize", "restore keeps the tokenize decision")
    assert.equal(serverRow.entity_type, "EMAIL")
    assert.equal(serverRow.session_id, null)
    assert.equal(httpRow.value_hmac, mintRow.value_hmac)
    assert.equal(httpRow.session_id, "ses-restore-http")
    assert.equal(text.includes(raw), false, "audit output must never contain the raw value")
  })

  await check("restore server batches N token audits into one append with per-token value_hmac", async () => {
    const dir = join(tempRoot, "restore-audit-batch")
    const vault = new VaultStore(dir)
    const audit = new AuditLog(join(dir, "audit.jsonl"), {
      mode: "enforce",
      policyVersion: "pii-v1:enforce",
      tokenService,
    })
    const items = [
      { raw: "batch-restore@example.com", type: "EMAIL" },
      { raw: "+48 601 111 222", type: "PHONE" },
      { raw: "Batch Restore", type: "PERSON" },
    ]
    const tokens = []
    const mintByToken = new Map()
    for (const item of items) {
      const token = tokenService.tokenFor(item.type, item.raw)
      vault.append(token, item.raw)
      mintByToken.set(
        token,
        audit.record(
          {
            entity_type: item.type,
            token,
            decision: "tokenize",
            rule: "batch-test",
            score: 0.9,
            raw: item.raw,
          },
          { sessionId: "ses-batch-mint", seam: "context", rule: "primary", keyId: vault.keyId },
        ),
      )
      tokens.push(token)
    }

    // Prove the handler takes the batched path: one recordBatch call, no
    // per-token record calls. (Mint rows above were written before patching.)
    let recordCalls = 0
    let batchCalls = 0
    const realRecord = audit.record.bind(audit)
    const realRecordBatch = audit.recordBatch.bind(audit)
    audit.record = (decision, context) => {
      recordCalls += 1
      return realRecord(decision, context)
    }
    audit.recordBatch = (decisions, context) => {
      batchCalls += 1
      return realRecordBatch(decisions, context)
    }

    const handle = await startRestoreServer({
      vault,
      secret: "restore-batch-secret",
      host: "127.0.0.1",
      port: 0,
      mode: "enforce",
      audit,
      tokenService,
    })
    try {
      const response = await fetch(`http://127.0.0.1:${handle.port}/restore`, {
        method: "POST",
        headers: {
          "x-harness-pii-secret": "restore-batch-secret",
          "content-type": "application/json",
        },
        body: JSON.stringify({ tokens: [...tokens, "NOPE_000000000000"] }),
      })
      assert.equal(response.status, 200)
      const payload = await response.json()
      for (const item of items) {
        const token = tokenService.tokenFor(item.type, item.raw)
        assert.equal(payload.restored[token], item.raw)
      }
      assert.equal(Object.keys(payload.restored).length, items.length)
    } finally {
      await handle.close()
    }

    assert.equal(batchCalls, 1, "all restore rows must share one journal append")
    assert.equal(recordCalls, 0, "handler must not fall back to per-token appends")

    const text = readFileSync(join(dir, "audit.jsonl"), "utf8")
    const rows = text
      .split("\n")
      .filter((line) => line.trim() !== "")
      .map((line) => JSON.parse(line))
    const restoreRows = rows.filter(
      (row) => row.direction === "restore" && row.seam === "restore.server",
    )
    assert.equal(restoreRows.length, items.length, "one restore row per requested known token")
    assert.equal(rows.length, items.length * 2, "mint rows + restore rows only")
    const expectedKeys = [
      "decision",
      "direction",
      "entity_type",
      "key_id",
      "mode",
      "policy_version",
      "recognizer",
      "rule",
      "score",
      "seam",
      "session_id",
      "token",
      "ts",
      "v",
      "value_hmac",
    ]
    for (const item of items) {
      const token = tokenService.tokenFor(item.type, item.raw)
      const row = restoreRows.find((entry) => entry.token === token)
      assert.ok(row, `missing restore row for ${token}`)
      const mint = mintByToken.get(token)
      assert.equal(row.value_hmac, mint.value_hmac, `restore row ${token} must join its mint row`)
      assert.equal(row.decision, "tokenize")
      assert.equal(row.entity_type, item.type)
      assert.equal(row.mode, "enforce")
      assert.equal(row.policy_version, "pii-v1:enforce")
      assert.equal(row.key_id, vault.keyId)
      assert.equal(row.session_id, null)
      // Fixed key set, and never a raw field or raw value.
      assert.deepEqual(Object.keys(row).sort(), expectedKeys)
      assert.equal("raw" in row, false)
      assert.equal(text.includes(item.raw), false, `audit output leaked ${item.type}`)
    }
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

  await check("restore server retries EADDRINUSE and rebinds when the port frees", async () => {
    const dir = join(tempRoot, "restore-retry")
    const vault = new VaultStore(dir)
    // Find a concrete free port, then hold it so the retry loop sees EADDRINUSE.
    const owner = await startRestoreServer({ vault, secret: "retry-secret", port: 0 })
    const port = owner.port
    let bound = null
    let retryAttempts = 0
    let ownerGoneReports = 0
    const loop = startRestoreServerWithRetry({
      vault,
      secret: "retry-secret",
      port,
      retryMs: 50,
      onBound: (handle) => {
        bound = handle
      },
      onRetry: (_error, _attempt, cause) => {
        retryAttempts += 1
        if (cause && cause.ownerGone) ownerGoneReports += 1
      },
    })
    let whenBoundSettled = false
    const observer = loop.whenBound.then((value) => {
      whenBoundSettled = true
      return value
    })
    await new Promise((resolve) => setTimeout(resolve, 300))
    assert.equal(whenBoundSettled, false, "must not bind while the port is held")
    assert.equal(bound, null)
    assert.equal(retryAttempts, 0, "with a live /health owner the retry loop stays silent")
    await owner.close()
    const rebound = await Promise.race([
      observer,
      new Promise((resolve, reject) => {
        // Keep this timer referenced: production retry timers are unref'd, so
        // without a live handle the process could drain before a retry fires.
        setTimeout(() => reject(new Error("retry loop did not bind")), 3000)
      }),
    ])
    assert.ok(rebound, "whenBound resolves with the server handle")
    assert.equal(rebound.port, port)
    assert.equal(bound, rebound)
    assert.equal(ownerGoneReports <= 1, true, "an owner exit is reported at most once")
    await loop.stop()
    assert.equal(rebound.server.listening, false, "stop() closes the owned server")
  })

  await check("restore server reports a healthless port holder once, then takes over", async () => {
    const dir = join(tempRoot, "restore-retry-healthless")
    const vault = new VaultStore(dir)
    // Hold the port with a listener that serves no /health endpoint; the retry
    // loop must report the first EADDRINUSE and stay silent afterwards.
    const holder = http.createServer()
    await new Promise((resolve, reject) => {
      holder.once("error", reject)
      holder.listen(0, "127.0.0.1", () => resolve())
    })
    const port = holder.address().port
    let bound = null
    const reports = []
    const loop = startRestoreServerWithRetry({
      vault,
      secret: "retry-secret",
      port,
      retryMs: 40,
      onBound: (handle) => {
        bound = handle
      },
      onRetry: (_error, attempt, cause) => {
        reports.push({ attempt, ownerGone: Boolean(cause && cause.ownerGone) })
      },
    })
    await new Promise((resolve) => setTimeout(resolve, 400))
    assert.equal(bound, null, "the port stays held by the healthless listener")
    assert.ok(reports.some((entry) => entry.attempt === 1), "the first failed attempt is reported")
    assert.equal(
      reports.filter((entry) => entry.ownerGone).length,
      0,
      "no owner-gone report while the holder never served /health",
    )
    await new Promise((resolve, reject) => {
      holder.close(() => resolve())
      setTimeout(() => reject(new Error("holder close timed out")), 1000)
    })
    const rebound = await Promise.race([
      loop.whenBound,
      new Promise((resolve, reject) => {
        setTimeout(() => reject(new Error("retry loop did not settle")), 3000)
      }),
    ])
    assert.ok(rebound, "the loop takes over once the holder releases the port")
    assert.equal(rebound.port, port)
    assert.equal(bound, rebound)
    await loop.stop()
    assert.equal(rebound.server.listening, false, "stop() closes the owned server")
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

  await check("system/instruction text is patterns-only: no sidecar, no NER, no reverse index", async () => {
    const seamRoot = join(tempRoot, "seam-system-treatment")
    const vault = new VaultStore(join(seamRoot, "state"))
    const auditPath = join(seamRoot, "audit.jsonl")
    const audit = new AuditLog(auditPath, {
      mode: "enforce",
      policyVersion: "pii-v1:enforce",
      tokenService,
    })
    const runtime = {
      config: {
        mode: "enforce",
        policyVersion: "pii-v1:enforce",
        analyzeMaxChars: 50000,
        analyzerUrl: "http://stub.invalid",
        timeoutMs: 50,
        entities: ["EMAIL_ADDRESS", "PERSON", "LOCATION"],
        degradeSecondChance: false,
        ipAllowlist: [],
      },
      tokenService,
      vault,
      audit,
      engine,
      adHoc: adHocRecognizers(engine),
      cache: new LruCache(20),
      skip: new SessionSkip(),
      degradedLogged: false,
      analyzeFn: null,
      // A seeded reverse index (ghost word class). System text must bypass it.
      retokenize: (text) => text.split("Markdown").join("PERSON_XXXXXXXXXXXX"),
    }
    const analyzed = []
    runtime.analyzeFn = async (text) => {
      analyzed.push(text)
      return []
    }
    const systemText =
      "Reply in Markdown. Prefer Django. Today is Tue Nov 10. Ops pings ops@example.com."
    const event = {
      sessionID: "seam-system-treatment",
      system: [{ type: "text", text: systemText }],
      messages: [
        { role: "system", content: [{ type: "text", text: "Subagents keep notes. Mail cc@example.org." }] },
        { role: "user", content: [{ type: "text", text: "hello Markdown" }] },
      ],
    }

    await runPrimarySeam(event, runtime)

    // NER ran only for conversation text — never for instructions.
    assert.deepEqual(analyzed, ["hello Markdown"])
    // Instruction vocabulary is untouched: no NER mint, no reverse rewrite.
    assert.equal(event.system[0].text.includes("Markdown"), true)
    assert.equal(event.system[0].text.includes("Django"), true)
    assert.equal(event.system[0].text.includes("Tue Nov"), true)
    assert.equal(event.system[0].text.includes("PERSON_XXXXXXXXXXXX"), false, "system text must bypass the reverse index")
    assert.equal(event.messages[0].content[0].text.includes("Subagents"), true)
    // Pattern-shaped values inside instructions are still tokenised.
    assert.equal(event.system[0].text.includes("ops@example.com"), false)
    assert.match(event.system[0].text, /EMAIL_[0-9A-F]{12}/)
    assert.equal(event.messages[0].content[0].text.includes("cc@example.org"), false)
    // No PERSON/LOCATION rows were minted from instruction text.
    const rows = readFileSync(auditPath, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l))
    assert.equal(rows.some((r) => r.entity_type === "PERSON" || r.entity_type === "LOCATION"), false)
    assert.equal(rows.some((r) => r.entity_type === "EMAIL"), true)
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

  await check("applyRedactions tokenizes public IPs while keeping URLs and private ranges", () => {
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
    assert.match(result.text, /IP_[0-9A-F]{12}/)
    assert.equal(result.text.includes("10.0.0.1"), true)
  })

  await check("multilingual fallback pass fills non-Latin text the primary pass missed", () => {
    assert.equal(isNonLatinScript("변경한 설정은 한국어"), true)
    assert.equal(isNonLatinScript("встреча вWarsaw 2026"), true)
    assert.equal(isNonLatinScript("П datum 11/8/2026"), true)
    assert.equal(isNonLatinScript("reply from Safari via Django and Exit 0"), false)
    assert.equal(isNonLatinScript(""), false)

    const primary = [
      { entity_type: "PERSON", start: 0, end: 10, score: 0.85, rule: "presidio" },
      { entity_type: "EMAIL", start: 30, end: 52, score: 0.9, rule: "email_address" },
    ]
    const secondary = [
      // Covered by the primary PERSON span: dropped.
      { entity_type: "ORGANIZATION", start: 0, end: 6, score: 0.8, rule: "presidio" },
      // New, non-overlapping: merged in.
      { entity_type: "LOCATION", start: 60, end: 70, score: 0.8, rule: "presidio" },
    ]
    const merged = mixAnalysis(primary, secondary)
    assert.equal(merged.length, 3)
    assert.equal(merged.filter((h) => h.entity_type === "ORGANIZATION").length, 0)
    assert.equal(merged.some((h) => h.entity_type === "LOCATION" && h.start === 60), true)
    // Empty fallback changes nothing; empty primary keeps every fallback hit.
    assert.deepEqual(mixAnalysis(primary, []), primary)
    assert.deepEqual(mixAnalysis([], secondary), secondary)
  })

  await check("diagnostics log appends to HARNESS_PII_LOG", () => {
    assert.equal(logPath({ HARNESS_PII_LOG: diagnosticsPath }), diagnosticsPath)
    log("code=LOGTEST count=1")
    const content = readFileSync(diagnosticsPath, "utf8")
    assert.match(content, /^\d{4}-\d{2}-\d{2}T[^\s]+ code=LOGTEST count=1$/m)
    // Diagnostics carry codes/counts only, never message text or raw values.
    assert.equal(content.includes("employee@example.com"), false)
    assert.equal(content.includes("EMP_8FC6ED035FD3"), false)
  })

  await check("restore secret file is written 0600 with the derived secret", () => {
    const dir = join(tempRoot, "restore-secret")
    const secret = deriveRestoreSecret(key)
    const path = writeRestoreSecretFile(dir, secret)
    assert.equal(path, join(dir, "restore.secret"))
    assert.equal(statSync(path).mode & 0o777, 0o600)
    assert.equal(readFileSync(path, "utf8").trim(), secret)
  })

  console.log(`\n${checks} checks passed (offline; live sidecar not exercised)`)
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
