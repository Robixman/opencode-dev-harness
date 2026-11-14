/**
 * Offline self-test for the sensitive gate. No analyzer sidecar, no network, no
 * docker, no `effect` import (gate.ts is Effect-free by design).
 *
 *   bun run seed/sensitive-gate/self-test.ts
 *
 * Bun only: the sources use explicit `.ts` import specifiers (Node 22 needs
 * --experimental-strip-types for those).
 *
 * The ripgrep path is exercised through HARNESS_SENSITIVE_RG_BIN / deps.rgBin
 * pointing at a shell script, so the host does not need ripgrep installed.
 */

import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  symlinkSync,
  writeFileSync,
} from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { fallbackEngine } from "../pii-plugin/patterns.ts"
import { createTokenService } from "../pii-plugin/tokenize.ts"
import { VaultStore } from "../pii-plugin/vault.ts"
import {
  buildSearchFlags,
  gateConfig,
  pageText,
  recordGateAudit,
  renderSensitiveTarget,
  resolveSensitiveTarget,
  runSensitiveSearch,
  sensitiveGateEnabled,
} from "./gate.ts"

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

const key = createHash("sha256").update("sensitive-gate-self-test-key", "utf8").digest()
const tokenService = createTokenService({ key, scope: "global" })
const engine = fallbackEngine()

const EMAIL = "canary@example.com"
const PHONE = "+48 601 234 567"

function deps(overrides = {}) {
  return {
    engine,
    tokenService,
    roots: [],
    maxBytes: 1024 * 1024,
    maxEntries: 2000,
    pageLines: 2000,
    pageBytes: 50 * 1024,
    searchMaxLines: 200,
    searchLineChars: 2000,
    searchTimeoutMs: 5000,
    rgBin: "/usr/bin/rg",
    ipAllowlist: [],
    ...overrides,
  }
}

function target(path, roots) {
  const resolved = resolveSensitiveTarget(path, roots)
  assert.equal(resolved.ok, true, resolved.message)
  return resolved
}

/** A fake ripgrep that prints a canned file and exits with a canned status. */
function fakeRg(root, body, status = 0) {
  const path = join(root, "fake-rg.sh")
  writeFileSync(path, `#!/bin/sh\ncat "$FAKE_RG_OUTPUT"\nexit ${status}\n`)
  chmodSync(path, 0o755)
  return path
}

async function main() {
  const root = mkdtempSync(join(tmpdir(), "sensitive-gate-selftest-"))
  const outside = mkdtempSync(join(tmpdir(), "sensitive-gate-outside-"))
  const canaryFile = join(root, "contact.txt")
  const canaryText = `Name line\nReach ${EMAIL} or ${PHONE}\nLast line\n`
  writeFileSync(canaryFile, canaryText)
  const canary = target(canaryFile, [root])

  await check("read redacts email and phone through the pattern engine", () => {
    const result = renderSensitiveTarget(canary, {}, deps({ roots: [root] }))
    assert.equal(result.ok, true, result.message)
    assert.match(result.text, /EMAIL_[0-9A-F]{12}/)
    assert.match(result.text, /PHONE_[0-9A-F]{12}/)
    assert.equal(result.text.includes(EMAIL), false)
    assert.equal(result.text.includes("601 234 567"), false)
    assert.equal(result.decisions.length >= 2, true)
  })

  await check("symlink is refused even when it resolves inside a root", () => {
    const link = join(root, "link.txt")
    symlinkSync(canaryFile, link)
    const resolved = resolveSensitiveTarget(link, [root])
    assert.equal(resolved.ok, false)
    assert.equal(resolved.code, "symlink")
  })

  await check("'..' segment is refused before resolution", () => {
    const resolved = resolveSensitiveTarget(`${root}/../${root.split("/").pop()}/contact.txt`, [root])
    assert.equal(resolved.ok, false)
    assert.equal(resolved.code, "path_rejected")
    assert.equal(lexicalOk(), true)
  })

  function lexicalOk() {
    // An ordinary absolute path is still accepted.
    return resolveSensitiveTarget(canaryFile, [root]).ok === true
  }

  await check("path outside the configured roots is refused", () => {
    const stray = join(outside, "stray.txt")
    writeFileSync(stray, "x")
    const resolved = resolveSensitiveTarget(stray, [root])
    assert.equal(resolved.ok, false)
    assert.equal(resolved.code, "outside_roots")
  })

  await check("missing path is refused", () => {
    const resolved = resolveSensitiveTarget(join(root, "nope.txt"), [root])
    assert.equal(resolved.ok, false)
    assert.equal(resolved.code, "missing")
  })

  await check("NUL-byte file is refused as binary", () => {
    const binary = join(root, "binary.bin")
    writeFileSync(binary, Buffer.from([0x41, 0x00, 0x42]))
    const result = renderSensitiveTarget(target(binary, [root]), {}, deps({ roots: [root] }))
    assert.equal(result.ok, false)
    assert.equal(result.code, "binary")
  })

  await check("invalid UTF-8 file is refused as undecodable", () => {
    const bad = join(root, "bad.txt")
    writeFileSync(bad, Buffer.from([0xff, 0xfe, 0x41]))
    const result = renderSensitiveTarget(target(bad, [root]), {}, deps({ roots: [root] }))
    assert.equal(result.ok, false)
    assert.equal(result.code, "binary")
  })

  await check("oversize file is refused with sensitive_search guidance", () => {
    const big = join(root, "big.txt")
    writeFileSync(big, "x".repeat(200))
    const result = renderSensitiveTarget(target(big, [root]), {}, deps({ roots: [root], maxBytes: 100 }))
    assert.equal(result.ok, false)
    assert.equal(result.code, "too_large")
    assert.match(result.message, /sensitive_search/)
  })

  await check("directory listing is redacted and capped", () => {
    const listing = join(root, "listing")
    mkdirSync(listing)
    writeFileSync(join(listing, `${EMAIL}.txt`), "x")
    for (let index = 0; index < 8; index += 1) {
      writeFileSync(join(listing, `file-${index}.txt`), "x")
    }
    const result = renderSensitiveTarget(
      target(listing, [root]),
      {},
      deps({ roots: [root], maxEntries: 5 }),
    )
    assert.equal(result.ok, true, result.message)
    assert.match(result.text, /EMAIL_[0-9A-F]{12}/)
    assert.equal(result.text.includes(EMAIL), false)
    assert.match(result.text, /truncated, 4 more entries/)
    assert.equal(result.entries, 5)
  })

  await check("private IPs stay raw and public IPs tokenize (ipAllowlist threading)", () => {
    const ips = join(root, "ips.txt")
    writeFileSync(ips, "internal 10.0.0.5 external 203.0.113.9\n")
    const result = renderSensitiveTarget(target(ips, [root]), {}, deps({ roots: [root], ipAllowlist: [] }))
    assert.equal(result.ok, true, result.message)
    assert.equal(result.text.includes("10.0.0.5"), true)
    assert.match(result.text, /IP_[0-9A-F]{12}/)
    assert.equal(result.text.includes("203.0.113.9"), false)

    // The operator allowlist is threaded through too: a CIDR entry keeps its
    // addresses raw instead of tokenising them.
    const allowed = renderSensitiveTarget(
      target(ips, [root]),
      {},
      deps({ roots: [root], ipAllowlist: ["203.0.113.0/24"] }),
    )
    assert.equal(allowed.ok, true, allowed.message)
    assert.equal(allowed.text.includes("203.0.113.9"), true)
  })

  await check("gate tokens are stable pseudonyms and are not vaulted (not restorable)", () => {
    const vault = new VaultStore(join(root, "vault-state"))
    const scoped = createTokenService({
      key,
      scope: "global",
      isKnownToken: (token) => vault.has(token),
    })
    const first = renderSensitiveTarget(canary, {}, deps({ roots: [root], tokenService: scoped }))
    const second = renderSensitiveTarget(canary, {}, deps({ roots: [root], tokenService: scoped }))
    const token = /EMAIL_[0-9A-F]{12}/.exec(first.text)?.[0]
    assert.ok(token, "expected an email token")
    assert.equal(second.text.includes(token), true)
    // The P1 invariant: no vault entry means no /restore, http.response or
    // tool.execute.before can turn this token back into the raw value.
    assert.equal(vault.has(token), false)
    assert.equal(vault.lookup(token), undefined)
  })

  await check("no code path vaults a gate token (deliberate no-vault invariant)", () => {
    for (const file of ["index.ts", "gate.ts"]) {
      // Strip comments so the prose that documents the invariant cannot trip it.
      const source = readFileSync(join(import.meta.dir, file), "utf8")
        .replace(/\/\*[\s\S]*?\*\//g, "")
        .replace(/\/\/.*$/gm, "")
      assert.equal(
        /\bvault\s*\.\s*append\s*\(/.test(source),
        false,
        `${file} must not vault gate tokens`,
      )
    }
  })

  await check("page slicing happens after redaction (straddling value stays whole)", () => {
    const paged = join(root, "paged.txt")
    writeFileSync(paged, `header\nID ${EMAIL} tail\nfooter\n`)
    const base = target(paged, [root])
    const lineTwo = renderSensitiveTarget(base, { offset: 2, limit: 1 }, deps({ roots: [root] }))
    assert.equal(lineTwo.ok, true, lineTwo.message)
    assert.match(lineTwo.text, /EMAIL_[0-9A-F]{12}/)
    assert.equal(lineTwo.text.includes(EMAIL), false)
    assert.equal(lineTwo.text.includes("header"), false)
    assert.equal(lineTwo.text.includes("footer"), false)

    const lineOne = renderSensitiveTarget(base, { offset: 1, limit: 1 }, deps({ roots: [root] }))
    assert.equal(lineOne.text.includes(EMAIL), false)
    assert.equal(lineOne.text.includes("EMAIL_"), false)
    assert.match(lineOne.text, /more line\(s\)/)
  })

  await check("page clamps limit and reports truncation", () => {
    const paged = pageText("a\nb\nc\nd", { offset: 1, limit: 3 }, { pageLines: 2, pageBytes: 50 * 1024 })
    assert.equal(paged.text.includes("clamped to 2 lines"), true)
    assert.match(paged.text, /more line\(s\)/)
    assert.equal(paged.lines, 2)
  })

  await check("large line over the page byte cap is reported, not truncated", () => {
    const paged = pageText("x".repeat(400), {}, { pageLines: 2000, pageBytes: 100 })
    assert.match(paged.text, /over the 100-byte page cap/)
    assert.equal(paged.text.includes("x".repeat(101)), false)
  })

  await check("search flag allowlist refuses escapes and unknown flags", () => {
    for (const flag of ["--pre", "--pre-glob", "-f", "--file", "-L", "--follow", "--search-zip", "-z", "-uu", "-uuu", "-g", "--glob", "--type=py"]) {
      const parsed = buildSearchFlags([flag])
      assert.equal(parsed.ok, false, `expected refusal for ${flag}`)
    }
    const allowed = buildSearchFlags(["-i", "-n", "-C", "3", "--heading"])
    assert.equal(allowed.ok, true, allowed.message)
    assert.deepEqual(allowed.flags, ["-i", "-n", "-C", "3", "--heading"])
    assert.equal(buildSearchFlags(["-C", "x"]).ok, false)
  })

  await check("search refuses banned flags before spawning", () => {
    let spawned = 0
    const spawn = () => {
      spawned += 1
      return { status: 0, stdout: "", stderr: "" }
    }
    for (const flag of ["--pre", "-f", "-L"]) {
      const result = runSensitiveSearch(
        target(root, [root]),
        { pattern: "x", flags: [flag] },
        deps({ roots: [root], spawn }),
      )
      assert.equal(result.ok, false)
      assert.equal(result.code, "flag_rejected")
    }
    assert.equal(spawned, 0)
  })

  await check("search target must be a directory and inside roots", () => {
    const file = runSensitiveSearch(canary, { pattern: "x" }, deps({ roots: [root] }))
    assert.equal(file.ok, false)
    assert.equal(file.code, "not_directory")
    const stray = resolveSensitiveTarget(outside, [root])
    assert.equal(stray.ok, false)
    assert.equal(stray.code, "outside_roots")
  })

  await check("search output is redacted and matched lines are capped", () => {
    const outputPath = join(root, "rg-output.txt")
    writeFileSync(outputPath, `${EMAIL}:1:reach ${EMAIL} or ${PHONE}\n${EMAIL}:2:second\n`)
    process.env.FAKE_RG_OUTPUT = outputPath
    const result = runSensitiveSearch(
      target(root, [root]),
      { pattern: EMAIL },
      deps({ roots: [root], rgBin: fakeRg(root, "out") }),
    )
    assert.equal(result.ok, true, result.message)
    assert.match(result.text, /EMAIL_[0-9A-F]{12}/)
    assert.equal(result.text.includes(EMAIL), false)
    assert.equal(result.text.includes("601 234 567"), false)
    assert.equal(result.matches, 2)
  })

  await check("search reports truncation when more lines match than the cap", () => {
    const outputPath = join(root, "rg-many.txt")
    writeFileSync(outputPath, ["one", "two", "three", "four", "five"].map((line, index) => `f.txt:${index + 1}:${line}`).join("\n"))
    process.env.FAKE_RG_OUTPUT = outputPath
    const result = runSensitiveSearch(
      target(root, [root]),
      { pattern: "x" },
      deps({ roots: [root], rgBin: fakeRg(root, "many"), searchMaxLines: 2 }),
    )
    assert.equal(result.ok, true, result.message)
    assert.match(result.text, /showing 2 of 5 matched line\(s\)/)
  })

  await check("over-long search line becomes a marker, never raw content", () => {
    const outputPath = join(root, "rg-long.txt")
    const longLine = `f.txt:1:${EMAIL} ${"z".repeat(3000)}`
    writeFileSync(outputPath, `${longLine}\n`)
    process.env.FAKE_RG_OUTPUT = outputPath
    const result = runSensitiveSearch(
      target(root, [root]),
      { pattern: "x" },
      deps({ roots: [root], rgBin: fakeRg(root, "long") }),
    )
    assert.equal(result.ok, true, result.message)
    assert.match(result.text, /\[line too long, \d+ chars\]/)
    assert.equal(result.text.includes(EMAIL), false)
    assert.equal(result.text.includes("zzzz"), false)
  })

  await check("missing ripgrep and timeout fail with clear codes", () => {
    const missing = runSensitiveSearch(
      target(root, [root]),
      { pattern: "x" },
      deps({ roots: [root], rgBin: join(root, "no-such-rg") }),
    )
    assert.equal(missing.ok, false)
    assert.equal(missing.code, "rg_missing")

    const timeoutSpawn = () => ({ status: null, stdout: "", stderr: "", error: { code: "ETIMEDOUT" } })
    const timedOut = runSensitiveSearch(
      target(root, [root]),
      { pattern: "x" },
      deps({ roots: [root], spawn: timeoutSpawn, searchTimeoutMs: 1 }),
    )
    assert.equal(timedOut.ok, false)
    assert.equal(timedOut.code, "timeout")
  })

  await check("HARNESS_PII_MODE=off disables the gate", () => {
    assert.equal(sensitiveGateEnabled({ HARNESS_PII_MODE: "off" }), false)
    assert.equal(sensitiveGateEnabled({ HARNESS_PII_MODE: " OFF " }), false)
    assert.equal(sensitiveGateEnabled({ HARNESS_PII_MODE: "enforce" }), true)
    assert.equal(sensitiveGateEnabled({}), true)
  })

  await check("gateConfig drops '/' roots and parses env overrides", () => {
    const config = gateConfig({
      HARNESS_SENSITIVE_ROOTS: " / , /sensitive , /workspace ",
      HARNESS_SENSITIVE_MAX_BYTES: "2048",
      HARNESS_SENSITIVE_MAX_LINES: "7",
      HARNESS_SENSITIVE_SEARCH_TIMEOUT_MS: "1234",
      HARNESS_SENSITIVE_RG_BIN: "/opt/rg",
    })
    assert.deepEqual(config.roots, ["/sensitive", "/workspace"])
    assert.equal(config.maxBytes, 2048)
    assert.equal(config.searchMaxLines, 7)
    assert.equal(config.searchTimeoutMs, 1234)
    assert.equal(config.rgBin, "/opt/rg")
  })

  await check("audit records an invocation row plus decisions without raw values", () => {
    // Mirror AuditLog's fixed row shape: only the non-raw fields are kept.
    const project = (decision) => ({
      entity_type: decision?.entity_type ?? null,
      token: decision?.token ?? null,
      decision: decision?.decision ?? null,
    })
    const rows = []
    const audit = {
      record: (decision, context) => rows.push({ decision: project(decision), context }),
      recordBatch: (decisions, context) => {
        for (const decision of decisions) rows.push({ decision: project(decision), context })
      },
    }
    const result = renderSensitiveTarget(canary, {}, deps({ roots: [root] }))
    recordGateAudit(audit, {
      tool: "sensitive_read",
      realpath: canary.realpath,
      path: result.title,
      bytes: result.bytes,
      decisions: result.decisions,
      sessionId: "ses_test",
      keyId: "dk_test",
    })
    assert.equal(rows.length, 1 + result.decisions.length)
    assert.equal(rows[0].decision.entity_type, "SENSITIVE_GATE")
    assert.equal(rows[0].context.rule.includes(canary.realpath), true)
    assert.match(rows[0].context.rule, /\(title: .+\) \d+B$/)
    const serialised = JSON.stringify(rows)
    assert.equal(serialised.includes(EMAIL), false)
    assert.equal(serialised.includes("601 234 567"), false)
  })

  await check("audit failure warns but does not fail the result", () => {
    const warnings = []
    const broken = {
      record: () => {
        throw new Error("disk full")
      },
    }
    const written = recordGateAudit(
      broken,
      { tool: "sensitive_read", path: "x", bytes: 1, decisions: [] },
      (message) => warnings.push(message),
    )
    assert.equal(written, 0)
    assert.equal(warnings.length, 1)
    assert.match(warnings[0], /audit append failed/)
  })

  console.log(`\n${checks}/${checks} PASS`)
}

main().catch(() => {
  console.error(`self-test failed after ${checks} passing check(s)`)
  process.exitCode = 1
})
