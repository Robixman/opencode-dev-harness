# Plan review — Presidio PII redaction (model-bound context only, raw UI)

Review date: 2026-11-07. Scope: the shipped PII stack in this working tree versus
the original plan
`data/home/.config/openchamber/projects/path_L3dvcmtzcGFjZS9vcGVuY29kZS1kZXYtaGFybmVzcw/plans/1794054698633-presidio-pii-redaction-model-bound-context-only-raw-ui.md`.
Deepwork pass: `presidio-plan-review`. Oracle gates: attempt 1 (plan met
with documented deviations) and attempt 2 (accept with known issues).

## Verdict

**The plan's product goals are met; the implementation has documented deviations
and one verification gap.** The provider-bound copy is redacted, the persisted
transcript stays raw (including model output echoes), restore works for tokens the
storage lacks, and no restored raw value reaches the provider on the next request.
The plan's scripted stub-provider e2e is still a placeholder, and the deployed
restore build has not yet had its own live run. The isolated-stack fixture gate
(including the real analyzer's NER tier) now passes. The plan text's two stale
facts are recorded below; the original plan file is intentionally left unchanged
(this document is its addendum).

## Goal / invariant matrix

| Plan | Requirement | Status | Evidence |
|---|---|---|---|
| L3 | Redact the model-provider-bound context; transcript raw; restore only where raw is absent from storage | MET | `index.ts` registers `context` + `http.request` (enforce: `http.response`, `tool.execute.before`); `http-restore.ts` restores before persistence |
| S1 | Presidio sidecar: lg NER, recognizer YAML, internal-only, healthcheck, 2 GB, env knobs | MET | `docker/pii-analyzer.Dockerfile`, `docker/pii-recognizers.yaml`, `docker-compose.yml` |
| S2 | No-build Effect plugin registered in the managed/project config | MET | `seed/pii-plugin/package.json`, `index.ts`, `scripts/docker-entrypoint.sh` |
| S3 | `session.context` → `/analyze` → HMAC tokens → vault; LRU cache + per-part skip | MET | `seams.ts`, `analyze-client.ts`, `tokenize.ts`, `vault.ts`, `cache.ts` |
| S4 | `http.request` second chance: tokenize, never abort; `/recognizers` sync; fail-closed primary only | MET | `seams.ts` second-chance catch; `patterns.ts` fallback/sync; `index.ts` primary death |
| S5 | Loopback `/restore` + `pii-restore` panel | MET | `restore-server.ts`, `extensions/pii-restore/` |
| S6 | Fixture eval + stub-provider e2e + live gate | PARTIAL | Fixture eval (including real analyzer NER) passes in the isolated stack; stub e2e is still a placeholder; deployed restore build not re-run |
| S7 | README, `.env.example`, codemap/AGENTS | MET (stale lines fixed this pass) | `README.md`, `.env.example`, `codemap.md`, this document |
| L42 | Primary redaction only at `session.context`; no redaction in `session.prompt` / `tool.execute.after` | MET | only `context` is registered as a redactor; no prompt/after hooks |
| L43 | Second chance at `http.request` on the final body; replaced body is sent | MET | `body-rewrite.ts`; host `model-request.ts:334-364` |
| L44 | Detection in Presidio (patterns + NER), replacement in the plugin, no anonymizer | MET | no anonymizer service; `docker/pii-recognizers.yaml` |
| L45 | Custom recognizers in YAML + per-request `ad_hoc_recognizers` | MET | `docker/pii-recognizers.yaml`, `analyze-client.ts` |
| L51 | lg NER for PERSON/LOCATION/ORG, local CPU, not an LLM | MET | sidecar image pin + recognizer conf |
| L52 | Entity policy: public IP blocked, secrets blocked, IDs tokenized, URLs kept | MET | `tokenize.ts`, `patterns.ts`, fixture eval negatives |
| L53 | IP allowlist ranges | MET | `config.ts`, `tokenize.ts` |
| L55 | One global `HARNESS_PII_TOKEN_KEY` | MET | `config.ts` |
| L56 | Second chance tokenizes, never blocks; secrets blocked; audit `rule=second_chance` | MET | `seams.ts`, `body-rewrite.ts`, `audit.ts` |
| L57 | Pattern single source from `/recognizers`, embedded fallback | MET | `patterns.ts` |
| L58 | enforce / shadow / off; fail-closed primary only | MET | `config.ts`, `index.ts`, `seams.ts` |
| L59 | `HARNESS_PII_TIMEOUT_MS=8000` | MET | `config.ts` |
| L60 | Append-only vault + audit, 0600, audit never raw | MET (stronger) | `vault.ts` is AES-256-GCM, not plaintext; `audit.ts` uses `value_hmac` |
| L61 | LRU cache keyed text+policy; per-part skip | MET | `cache.ts` |
| L94 | Pattern precision ≥0.95 / recall ≥0.90; PERSON recall ≥0.60 | PARTIAL | pattern gate PASS; PERSON gate now requires a real analyzer (this pass) |
| L95(a)-(f) | Stub-provider e2e assertions | GAP | `verify-stack.sh` e2e is a placeholder and skips |
| L96 | Live gate | GAP | no Docker here; the restore build has not had its own `--live` run |
| L105 | Loopback-only restore auth | MET | `restore-server.ts` + secret header |

## Accepted deviations (post-plan)

| Deviation | Why | Safety / docs |
|---|---|---|
| `session.http.response` streaming restore (plan L83 said "buffers the stream — do not use") | The plan's claim is wrong for OpenCode v2.2.5: `model-request.ts:355-363` hands a lazy `Stream.toReadableStreamEffect` body, re-wrapped on read; the transform is incremental (one SSE event plus ≤58-char field tails) | `http-restore.ts`; plugin README "Output restore"; per-event fail-open; non-2xx/encoded skip; byte-identical when unchanged |
| 12-hex tokens (plan L54 says 8) | The code has used 12 hex since the first commit `fb2b521`; all current tokens, the panel regex, eval and self-test use 12. No install ever minted 8-hex tokens | `tokenize.ts`; plan L54 is stale, not a compatibility break |
| `tool.execute.before` restore | Closes the plan's own L3 "model output echoing tokens" case: subagent prompts and tool arguments need the real value to execute | Copy-on-write; never rejects; never mutates stored parts. It restores, it does not redact, so L42 is intact |
| `HARNESS_PII_HTTP_ONLY` (force provider transport HTTP) | WebSocket-trace providers bypass `http.response`; forcing HTTP makes the restore seam universal | Default on; env opt-out; an explicit provider config `transport: "websocket"` still wins (config applies after plugin transforms) |
| Reverse index + second-chance retokenize | Once output/tool restore puts raw back into the transcript, the next provider body must put the exact tokens back | Vault-seeded (NER prefixes), exact-substring, deterministic; bounded 512 entries; residuals documented |
| Egress carve-out (`webfetch`/`websearch`, env-configurable) | Prevents a model-authored URL/search from sending a restored raw value off-box | `HARNESS_PII_EGRESS_TOOLS`; shell/code-mode egress remains documented |
| Closing-event SSE ordering (Anthropic/Responses/Gemini) | Held token tails must flush before `content_block_stop` / `.done` / `finishReason` | Tested with interleaved blocks, CRLF, UTF-8, terminal/done fixtures |
| Encrypted vault | Stronger at-rest protection than the plan's plaintext JSONL | `vault.ts`; same append-only/0600/rotation contract |

## Verification evidence in this pass

| Gate | Result |
|---|---|
| `node seed/pii-plugin/self-test.ts` | 32/32 PASS (adds the production subagent/`EMAILEMAIL` repro, second-chance retokenize, closing-event, tool-input and seeded-index checks) |
| `node scratch/pii-eval/eval.mjs` (offline) | PASS pattern precision 1.000 ≥ 0.95, recall 1.000 ≥ 0.90; PERSON/ORG explicitly **not measured** offline (no NER in the embedded engine). With `--analyzer-url` the pattern tier still scores the embedded engine and the analyzer contributes NER-only spans (loopback stub: PERSON 6/6); a mid-run analyzer error fails the run. NER false positives are reported separately from the pattern tier. |
| `node extensions/pii-restore/service/self-test.js` | 5/5 PASS |
| Syntax (`node --check`, all plugin files) | PASS |
| Oracle gate | PLAN MET WITH DOCUMENTED DEVIATIONS; no code defect |
| Isolated `scripts/verify-stack.sh` (2026-11-07) | **ALL CHECKS PASSED**: plugin heartbeat, restore health/secret/extension, in-container fixture eval with the real analyzer (pattern tier + NER); stub e2e skipped by design |
| Production `tmp2/VERIFY-restore-fixes.md` | D1–D7/P1/P2 PASS, but predates the `http.response` build and did not run `verify-stack.sh` |
| Deployed Plan-B verification (2026-11-08, `ai-harness:test` `sha256:4b7be29…` / analyzer `sha256:02b425e…`) | **ALL GATES PASS**, incl. the `fcba5b4` SECRET-union/ID-precedence/span-tightening fix. Agent (in-container, bundle `evidence/20261108T084131Z/`): static 46/46 (plugin self-test 32, extension 5, `--require-analyzer` eval pattern 1.000/0.900 + PERSON recall 1.000); stub e2e enforce 13/13 (second-chance metadata + ECHO restore), shadow 6/6, off 5/5, fail-closed 3/3; A8 SKIP (no provider). Operator (host): O1–O6 PASS — real analyzer-outage fail-closed (UI `sidecar unavailable: ECONNREFUSED`, `primary seam failed; aborting provider call`, recovery OK), recreate + static 46 + restore 7/7, `.env` 0600 with secrets confined; O7 SKIP (same build). Sign-off in `test-plan/CHECKLIST.md`. Bundle and runnable assets (`run-all.sh`, `run-e2e.sh`, `stub-provider.mjs`, `assert-e2e.mjs`, `eval/`, `tools/`) live with the `pii-planb-test` deployment (`workspace/test-plan/`), outside this repo |

## Known issues (ranked)

1. **S6 stub-provider e2e — CLOSED 2026-11-08.** A5 runs the real recorder + real `opencode` session: enforce 13/13 covering provider-body, transcript-raw, second-chance and fail-closed assertions (`run-e2e.sh`, `stub-provider.mjs`, `assert-e2e.mjs` in the deployment's `workspace/test-plan/`).
2. **Live evidence staleness — CLOSED 2026-11-08.** A4/A5 + O1–O4 ran against the current image IDs (`4b7be29…` / `02b425e…`), including the `fcba5b4` fix.
3. **Real-NER fixture gate — closed in the isolated stack; re-confirmed 2026-11-08** in the deployed container (A3: PERSON recall 1.000 with `--require-analyzer`). Keep it in the live gate.
4. **Plan text stale at L54 (8 hex) and L83 (http.response buffers).** This
   document is the addendum; update the plan if it is kept as a living doc.
5. **Residuals:** reverse-index cap/raw-length limits; WS transport when
   `HARNESS_PII_HTTP_ONLY=0`; `output_text.done` transient delta-tail; shell /
   code-mode egress; NER recall (as the plan itself acknowledges).

## Next pass

1. ~~Implement the real stub-provider recorder and wire the plan's (a)–(f)
   assertions through an actual OpenCode session; run the scratch stack once.~~
   DONE 2026-11-08 (A5/A6: enforce 13/13, shadow 6/6, off 5/5, fail-closed 3/3).
2. ~~Run `verify-stack.sh --live` + `verify-restore-path.ts` on the deployed
   restore build and record the build ids.~~ DONE 2026-11-08 via the
   deployment's test-plan gates (A0–A7 + O1–O6) on the current image IDs
   (`4b7be29…` / `02b425e…`); `verify-stack.sh --live` as such was not run.
3. Fold the plan addendum into the plan document if it stays authoritative.
