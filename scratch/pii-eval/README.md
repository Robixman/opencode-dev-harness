# PII redaction eval fixtures (synthetic only)

Committed corpus for the **Presidio PII redaction — model-bound context only,
raw UI** gate. Everything here is fake: names, cards, IBANs, IPs, secrets and
inventory IDs. Email domains use the reserved `example.com` domain — a bare
`.example` TLD is invisible to Presidio (its email validator rejects unknown
suffixes via tldextract), so fixtures must keep a real suffix. Never replace a
value with production data.

- `cases.json` — labeled cases. `tier=pattern` covers the deterministic
  recognizers (email, phone, credit card, IBAN, public IP, secret, internal IDs
  `EMP`/`OP`/`SKU`/`ORDER`/`BIN`/`SITE`/`TENANT`); `tier=ner` covers
  `PERSON`/`ORGANIZATION` names. Negative cases must produce zero detections.
  The pattern tier is scored by the embedded `patterns.ts` engine only; the
  analyzer's pattern recognizers are a separate production layer and are not
  mixed into that gate. With `--analyzer-url`, the analyzer contributes only
  `PERSON`/`LOCATION`/`ORGANIZATION` spans to the NER tier.
- `eval.mjs` — offline, dependency-free scorer plus the mode/second-chance/
  fail-closed contract checks.

## Run

```sh
node scratch/pii-eval/eval.mjs
```

The script imports the in-repo detector automatically: `seed/pii-plugin/detect.js`
first, then Lane B's `seed/pii-plugin/patterns.ts` (embedded engine). Without
either, the built-in reference recognizer scores the same corpus, so the gate
runs before the image detector is merged. Exit code is **0** only when:

- pattern precision >= **0.95** and pattern recall >= **0.90**;
- `PERSON`/`ORGANIZATION` recall >= **0.60** only when `--analyzer-url` is
  supplied (real Presidio NER). Offline the embedded pattern engine has no NER,
  so the tier prints `SKIP` instead of scoring a synthetic gazetteer against
  itself; it is not a passing gate without the sidecar. NER false positives are
  reported separately and do not lower the pattern-tier precision. An analyzer
  error during scoring fails the run when `--analyzer-url` was supplied (no
  silent SKIP);
- the offline mode contract passes (below).

Override the gates explicitly when trialling a detector:

```sh
node scratch/pii-eval/eval.mjs --detector /tmp/detect.js
node scratch/pii-eval/eval.mjs --min-pattern-precision 0.9 --min-pattern-recall 0.8
```

## Negotiated spans

`eval.mjs` accepts any of the detector shapes `analyze`, `detect`,
`detectSpans`, `scan` (or the same under `default`). A span may provide a
`start`/`end` pair or a `value`/`text`; types are normalised
(`EMAIL_ADDRESS` -> `EMAIL`, `NAME`/`PER` -> `PERSON`,
`API_KEY`/`AWS_KEY` -> `SECRET`, `EMP`/`OP` -> `EMPLOYEE_ID`, `ORG` ->
`ORGANIZATION`, and so on). Existing `TYPE_XXXXXXXXXXXX` placeholders and old
`EMP_001` style tokens are masked before scoring.

## What the corpus pins

| Group | Cases |
|---|---|
| Pattern positives | mixed adjustment row, card + IBAN + public IP, AWS/GitHub secret + order, DE phone/email, partner SKU/bin/site/tenant |
| NER positives | `Jana Kowalska`, `Jürgen Müller`, `Anna Wolf`, `Hans Mueller`, `Acme Logistics GmbH`, `Nordic Freight AB` |
| Negatives | code identifiers (`ORDER_ID`, `SKU_LENGTH`, ...), existing tokens, allowlisted `10/172.16/192.168` + `host.docker.internal` IPs, common-word names (`wolf`, `mark`, `rose`, `will`), dates/times/counts, invalid Luhn card, non-email text |

The card case `1090 1014 0000 0712` inside the IBAN is Luhn-valid on purpose:
the reference recognizer must not double-report an IBAN group as a card.
`1234 5678 9012 3456` is Luhn-invalid and must stay a negative.

## Mode contract (offline)

- **off** — text unchanged, analyzer never called, no audit.
- **shadow** — both seams (`session.context`, `http.request`) audited as
  `would-tokenise`, text unchanged.
- **enforce** — leaks replaced with `TYPE_<12 uppercase hex>` tokens.
- **second chance** — a synthetic leak that bypassed the primary seam is
  tokenized at the `http.request` body seam and the call still succeeds; tokens
  are deterministic for one key/scope and rotate with the key.
- **fail-closed** — an unreachable analyzer (deliberately unbound
  `127.0.0.1:1`) rejects a new prompt in enforce; the same outage in shadow
  keeps the text and records the audit.
- **sidecar-names parity** — replays the exact names-only production sync (the
  11 recognizer names the deployed sidecar returns) through the plugin's own
  `definitionsFromNames` + `withEmbeddedCustomPatterns`, and requires: the
  union engine keeps `SECRET` (`AKIAFAKE…` → `[SECRET_BLOCKED]`, no raw leak);
  overlapping NER `ORG` + ID spans resolve to the ID token with zero `ORG`
  tokens; `tightenSidecarSpan("ECHO_ME=jana.kowalska@example.com",
  "EMAIL_ADDRESS",0,33)` returns `{start:8,end:33}`. This is the regression
  gate for the 2026-11-07 enforce failure: a names-only sync must never again
  drop in-plugin detection while the embedded-only pattern tier stays green.
  Any failure calls `fail()` — a gate, never a `SKIP`.

## Sidecar-dependent parts (skipped without a daemon)

Pass `--analyzer-url http://127.0.0.1:3000` (or the container URL) to run the
live block; otherwise it prints `SKIP` and the offline gates still decide the
exit code.

- **health / analyze** — polls `/health`, posts two synthetic texts and requires
  an `EMAIL` span plus at least one `PERSON`/`ORGANIZATION` span.
- **live fail-closed** — `SKIP`: stopping the analyzer is a destructive Docker
  action, not something this script does; the identical failure is asserted
  offline.
- **live second-chance** — `SKIP`: tokenisation is the plugin's body seam, not
  the analyzer; the offline contract covers it.

Full `scripts/verify-stack.sh` additionally polls the `pii-analyzer` service,
asserts the plugin registration/readiness marker and the `pii-restore`
folder-install, and runs this eval against the image detector when present.
That path needs a Docker host; a sandbox without one only runs the offline
commands above.
