# Research Plan — Best Practices Point 3: Minimise + Redact Before LLM
# Context: last-meter / micrologistics (stock + inventory, no vehicles)

Hand-over brief for another orchestrator. Goal: explore concrete options implementable **on this harness** (`opencode-dev-harness`) for PII minimisation / redaction / tokenisation before prompts reach the model — scoped to **micrologistics data, not vehicle telematics**.

## 0. What "3rd point" means

From the safety guide §4 Best-practice architecture:

1. Never direct prod — isolate (replica + read-only views)
2. Treat all DB rows + logs as untrusted input (policy gate)
3. **Minimise + redact before LLM ← this plan**
4. Immutable audit (who asked, what query, rows, blocks)

Pipeline assumed:
`source minimise → detect (schema rules + NER + secrets) → policy (block/drop/tokenise) → stable placeholders EMP_001 / EMAIL_001 / SKU_001 → LLM → output check → re-identify only at authorised boundary`
Mapping vault encrypted, scoped by tenant/site/purpose/expiry, outside prompts/traces/evals.

Out of scope for this business: VIN, plates, driver cards, tachograph, GPS trails, consignee signatures. Do not spend research on vehicle-telematics patterns.

## 1. Objective

Answer: **what can we actually build/run on this harness today** to prevent micrologistics PII from reaching model APIs via agent DB/log access, while keeping inventory debugging and stock-ops analysis useful?

In-scope data (real identifiers this business holds):
- Employee identifiers + roles (picker/packer/stockman, shift lead, site), shift/attendance hints in logs, performance notes
- Employee emails (incl. business emails — still personal data), possibly phone/contact on file
- Product identifiers / SKUs, inventory identifiers (bin/shelf/locker/bag, stock counts, adjustments, cycle-count logs)
- Partner stock-management identifiers (site/tenant IDs, partner SKU mappings, inbound/outbound order refs)
- Free-text fields staff can type into: exception notes, adjustment reasons, product names/descriptions, support tickets — attacker-controllable, therefore both PII risk and injection risk

Output must be buildable without forking OpenCode/OpenChamber: image definition, Compose contract, seed preset, entrypoint, or sidecar only.

## 2. Research questions

### Q1 — Detection options for stock/employee data
- Compare: Microsoft Presidio (self-hosted), PII Shield sandwich (`{{EMP_1}}` / `{{EMAIL_1}}` + short-lived vault), regex/schema-rules + checksum approach for employee IDs/order refs, NER for multilingual staff names (PL/DE + mixed scripts, names that are common words), email detectors, secret scanners for tokens/API keys in inventory logs.
- What recall/precision trade-offs? What does each miss: employee IDs that look like generic codes (`EMP-0042`, `op_17`), SKU-like strings vs staff initials, internal bin/locker codes that become personal when joined with shift rosters, emails in unusual fields?
- Can detection run fully offline in-container (GDPR: no extra transfer)? CPU/RAM cost on `node:24-bookworm-slim` base?

### Q2 — Enforcement point on this harness
Harness facts (see `codemap.md`): single `harness` container, OpenChamber supervises `opencode serve` on 127.0.0.1:4096, only port 3000 published, seed at `/opt/harness/seed/opencode` copied `cp -a -n` to bind-mounted home, `seed/project-preset.json` (`default-go`) merged at build, no app code.
- Where to hook redaction? Options to evaluate:
  a) MCP gateway/proxy in front of inventory DB / stock-log tools (allowlisted SELECT views, parser, row caps)
  b) OpenCode plugin/middleware or custom tool wrapper that redacts before `model.invoke`
  c) Sidecar container (new Compose service) for analyzer/anonymizer + vault, harness calls it over internal network
  d) Entrypoint/seed change only (prompt instructions, tool allowlists) — document why this alone is insufficient (prompt-level "SELECT-only" is a request, not a control)
- For each: what files change (`Dockerfile`, `docker-compose.yml`, `seed/project-preset.json`, `scripts/docker-entrypoint.sh`, new `scripts/*`)? Build-context impact (`.dockerignore` keeps `seed/` in, `.opencode/` out)? Healthcheck/verify impact (`scripts/verify-stack.sh`)?

### Q3 — Tokenisation / vault for employee + inventory IDs
- Stable typed placeholders (`EMP_001`, `ROLE_PICKER`, `EMAIL_001`, `SKU_001`, `BIN_001`, `ORDER_001`) vs one-way hashing vs format-preserving tokenisation. Must preserve joinability for debugging (same employee/SKU → same placeholder within a scoped session) without enabling cross-partner re-link. Re-identification only at final authorised boundary — how?
- Vault: where stored (bind-mount `./data/home` vs separate mount)? Encryption (age/sops, local CMEK analogue), scope by partner/site/purpose/expiry, exclusion from traces/evals/tool args/observability spans.
- Pseudonymisation ≠ anonymisation (EDPB 01/2025, 02/2026): document residual risk specific to micrologistics — small teams + rare SKU + shift time + bin location easily re-identifies a stockman even after name removal. No VW-style GPS case needed; small-team linkability is the argument.

### Q4 — Micrologistics field policy
- Propose per-field policy table (block / tokenise / keep + placeholder format) for:
  employee name, employee ID, role/shift, email, phone (if present), performance/disciplinary notes, SKU/product ID, partner SKU mapping, bin/shelf/locker/bag ID, stock counts/adjustments, order/ref IDs, site/tenant ID, exception/adjustment free text, support-ticket text.
- Purpose-limitation per partner/site + row-level scoping (partner/site sees only its inventory + its staff) — how to express as views/RLS + redaction policy?
- Aggregation alternatives: when to refuse raw row/log passthrough and return counts/top-offenders/adjustment stats instead (e.g. shrinkage analysis without employee-level rows)? Shelf/inventory clustering analogue to geo-clustering.

### Q5 — EU compliance fit
- How does each option support GDPR Art.5(1)(c) minimisation, Art.25 by design, Art.32 security, Art.35 DPIA evidence? What audit artefact does it produce (who asked, what fields, what was redacted, vault access)?
- Retention: redacted vs raw prompt retention, 30-day vendor abuse logs, AI Act 6-month log minimum vs storage limitation — what retention schedule for shift/stock logs (which often have short operational need)?
- Transfer: does the option itself cause a new transfer (cloud NER API vs local)? EU-hosted vs offline requirement. Works-council / employee-information duties for staff monitoring (role/shift/performance analytics triggers this faster than vehicle tracking did).

## 3. Constraints (do not violate)

- No application code in this repo — deliverables are image, Compose contract, env schema, seed preset, verification. Prototype code lives in scratch/`/tmp/opencode`, not as fake app dirs.
- Pinned versions, `autoupdate=false`, offline-prunable native binaries. Any new dependency must pin version + size cost.
- `OPENCHAMBER_UI_PASSWORD` mandatory, `OPENCODE_CONFIG_DIR` must stay unset, health = `http://127.0.0.1:3000/health`, state via bind mounts (`./data/home`, `./workspace`), unprivileged `harness` user via `setpriv`.
- `.env` gitignored, `data/`, `workspace/`, `.slim/` gitignored. Do not commit secrets or real employee/inventory data. Use synthetic fixtures only (fake SKUs, fake bins, fake staff).

## 4. Suggested lanes (parallel)

- **Lane A — Local redaction engines:** Presidio + alternatives tuned for emails/employee IDs/SKUs, offline benchmarks, Dockerfile layer cost, sample Compose sidecar. Validation: runs on `bookworm-slim`, no network egress, synthetic stock-log fixture (adjustment log with staff names + emails + SKUs + bin IDs) correctly redacted.
- **Lane B — Gateway enforcement:** MCP proxy / SQL parser over inventory DB (single SELECT, allowlisted tables/functions, no stacking, prepared statements, row caps), RLS per partner/site. Validation: stacked-statement bypass (`COMMIT; DROP SCHEMA`) blocked, over-broad role cannot dump employee table, partner A cannot query partner B site.
- **Lane C — Policy + vault + audit:** placeholder scheme for EMP/ROLE/EMAIL/SKU/BIN/ORDER, vault encryption/expiry/scoping, per-field table, audit log format, DPIA/DPA wording snippets for employee + partner-stock data. Validation: re-identification only at boundary, logs reconstruct request→auth→action→result, agent cannot modify logs.

Each lane: no shared write scopes; reference paths/lines, don't paste whole files.

## 5. Deliverable shape (for the implementing orchestrator)

1. Evaluation matrix: option × GDPR-fit × offline × latency × accuracy on emails/employee-IDs/SKUs/free-text × build cost × maintenance. With version pins + source URLs.
2. Recommended stack (1 default + 1 fallback), with exact file changes: `Dockerfile` diff, `docker-compose.yml` diff, `seed/project-preset.json` diff, entrypoint/verify deltas.
3. Per-field policy table for micrologistics fields (field → block/tokenise/keep + placeholder format + example).
4. Synthetic test fixtures + red-team cases (poisoned product name / adjustment reason / exception note carrying instructions, `DB read → external send`) and expected block/redact behaviour. No vehicle-log cases.
5. Open questions needing legal sign-off (employee-monitoring retention, joint-controller allocation with stock partners, DPF/SCC fallback for the model API).

## 6. Non-goals

- No vehicle-telematics research (plates/VIN/GPS/tachograph explicitly out), no vendor procurement, no real employee/inventory ingestion, no model fine-tuning, no full-suite rewrite. Focused checks per lane only; full `verify-stack.sh` once after reconcile.
- Not legal advice; flag DPIA/counsel + works-council checkpoints.

## 7. Starting pointers

- Repo: `codemap.md`, `Dockerfile`, `docker-compose.yml`, `seed/project-preset.json`, `scripts/docker-entrypoint.sh`, `scripts/verify-stack.sh`, `scripts/codemap.md`
- Prior evidence: OWASP LLM02/LLM06 + Agentic Top 10 2026 ASI02/ASI10, NIST AI 600-1, ENISA 2025 + frontier-AI 2026, ANSSI agentic guide (deny-by-default, approval outside agent reach), EDPB Op.28/2024 + LLM report Apr 2025 + Guidelines 01/2025 pseudonymisation + 02/2026 anonymisation, AEPD Agentic AI v1.1 Feb 2026, CNIL/CIANum Jul 2026 note, Supabase "never connect agents directly to prod", Datadog MCP SQL-injection case, Presidio docs, PII Shield pattern. Vehicle-specific sources (ECTA truck guide, VW/Cariad, tachograph rules) are background only — do not carry their field lists into the policy table.
