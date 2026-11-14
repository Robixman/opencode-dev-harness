# Hardened PII deployment

A separate deploy profile for sessions that work **only** on sensitive data.
The everyday stack is unchanged: different Compose project, different env file,
different state directory, different published port. See
[`README.md`](README.md) for the ordinary production deployment, and the PII
section of the root `README.md` for how redaction works.

```
deploy/
  docker-compose.yml   everyday production stack
  .env.example         everyday production env
  README.md            everyday guide
  harden.md            this file
```

The hardened profile itself lives in the repository: its Compose file is
`docker-compose.harden.yml` and its env schema is `.env.harden.example`.

## What this profile is

One image, two run modes. `docker-compose.harden.yml` builds the same harness
recipe as the everyday stack; only at runtime, with `HARNESS_PROFILE=harden`,
does the entrypoint write a root-owned managed OpenCode policy into
`/etc/opencode/opencode.json`. The policy exists only in this profile, so
everyday sessions see no behavior change.

Deploy it with its own env file, always:

```bash
cp .env.harden.example .env.harden          # then edit
docker compose --env-file .env.harden -f docker-compose.harden.yml up -d --build
```

**Never drop `--env-file`.** Without it Compose reads `./.env` — the everyday
file — and silently picks up everyday pins and secrets while every mandatory
`:?` guard still passes. The result would look healthy and be the wrong stack.

## Guarantees

Operator-facing threat model; each item is asserted by the gate or by the
service itself.

- Nothing under `/sensitive` reaches the model provider, the session database
  or transcripts, the UI, or any tool output **unsanitized**. The only
  sanctioned channels are the gate tools below.
- Gate output is redacted **deterministically** by the pattern engine — shape
  validators for email, phone, card (Luhn), IBAN and IP — with no LLM and no
  NER on that path. Redaction runs before the text leaves the tool.
- Builtin `read`, `grep`, `glob`, `shell`, `webfetch`, `websearch`, MCP and
  Code Mode are denied by a root-owned policy the agent cannot modify:
  `/etc/opencode/opencode.json`, `root:root`, mode `0644`, rewritten from the
  image seed on every hardened boot. A `.jsonc` shadow, a missing `jq` or a
  policy that cannot be installed makes the container refuse to start
  (fail-closed).
- The sanctioned channels:
  - **`sensitive_read` / `sensitive_search`** — files under `/sensitive` and
    `/workspace`, symlink-refusing, redacted before paging.
  - **`sqlgate`** — read-only queries through the `sql-gate` sidecar, which
    holds every DSN. The harness container never receives a connection string.
  - **`sensitive_shell`** — `ls` and `git status` only, argv array, no shell,
    stdout and stderr redacted like any other gate output.
- Tokens are deterministic HMAC pseudonyms (`EMAIL_XXXXXXXXXXXX`). In the
  hardened profile gate tokens are **intentionally not restorable**: no vault
  entry is written, so the transcript stays sanitized. Contrast: everyday
  provider-bound tokens do restore, which is what keeps that transcript raw.

## Non-guarantees and residuals

Stated plainly; each is accepted by design, not an oversight.

- User-typed chat text is redacted provider-bound, but the UI transcript shows
  it raw by design.
- Model-authored writes to `/workspace` carry restored raw values — the
  audit-watched vault round-trip, unchanged from the everyday profile.
- Free-text person and company names in file content are **not** caught by the
  pattern gate; NER stays provider-bound only.
- SQL expression oracles survive. `SELECT substring(phone,1,3) …` returns a raw
  three-digit prefix: the gate redacts cells, not expressions.
- `edit` resolves paths lexically. A symlink in `/workspace` can make it read
  raw `/sensitive` content into the transcript DB. Writes stay blocked by the
  `:ro` mount, and the model only sees success/count.
- Binaries and oversize files are refused, not degraded. A single line over
  the byte cap becomes a marker.
- 12-hex tokens are pseudonymous personal data: they correlate a value across
  sessions and must be treated as sensitive.
- OpenChamber UI surfaces can inline files by absolute path. That boundary is
  UI authentication.
- The pii-audit panel reads nothing in the hardened profile — its sandbox
  cannot see the profile state directory. It fails closed rather than showing
  everyday data.

## Host prerequisites

The sensitive source must be root-owned and **readable but not writable** by
the harness user, because the `:ro` bind mount preserves host ownership and
the gate tools run in-process as that user:

```bash
sudo chown root:root /path/to/sensitive
sudo chmod 755 /path/to/sensitive     # 750 with group = PGID is tighter
```

Point `HARNESS_SENSITIVE_DIR` at it in `.env.harden`. `PUID=0` is refused in
this profile (root would bypass the gate). The state directory defaults to
`./data/home-h`, distinct from the everyday `./data/home`.

Secrets are per-profile. `HARNESS_PII_TOKEN_KEY` and
`HARNESS_PII_RESTORE_SECRET` **must differ** from the everyday values: tokens
are cross-profile incompatible by design (key **and** scope — `harden` is
mixed into every token HMAC), so a token minted in one profile can never
restore in the other. The state directory is baked as
`/home/harness/.local/share/pii-plugin-harden`; the only thing copied to the
everyday path is the restore-secret compatibility file the `pii-restore` panel
reads.

## Database setup (sql-gate)

The `sql-gate` sidecar owns the database credentials; the harness reaches it
over the profile network. Create one read-only role per database:

```sql
CREATE ROLE gate_ro LOGIN PASSWORD '...';
GRANT CONNECT ON DATABASE metrics TO gate_ro;
GRANT USAGE ON SCHEMA public TO gate_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO gate_ro;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO gate_ro;
-- optional, belt and suspenders:
ALTER ROLE gate_ro SET statement_timeout = '30s';
```

DSNs go in `SQLGATE_DSNS` (a JSON map) in `.env.harden`:

```dotenv
SQLGATE_DSNS={"metrics":"postgres://gate_ro:...@db:5432/metrics"}
```

Those values reach **only** the `sql-gate` container. `SQLGATE_ALIASES` on the
harness side lists the alias names the `sqlgate` tool may use, so the model can
name `metrics` but never an arbitrary DSN.

The service enforces single-statement SQL server-side, a first-keyword
allowlist (`SELECT`, `WITH`, `VALUES`, `EXPLAIN`, `TABLE`, `SHOW`), row and byte
caps, and redacts every returned cell through the same engine before the
response leaves the sidecar. Audit rows record alias, SQL hash, rowcount and
error class — never raw SQL — at
`${HARNESS_DATA_DIR}/sqlgate-audit/audit.jsonl`.

## Verification

```bash
./scripts/verify-stack.sh --profile harden
```

Runs isolated: its own project, scratch state, no published ports, and an
ephemeral token key and UI password. It proves the compose contract
(`/sensitive` read-only, `HARNESS_PROFILE`, PII scope and state dir), that the
running container received the hardened values and a token key distinct from
the everyday `.env`, the managed policy's shape, root ownership and
immutability for the harness user, the `/sensitive` write lockout, the gate
self-test, a direct gate canary, the tool catalog, and that the managed PII
plugin survives the policy. It also asserts the everyday example carries no
hardened variables.

`--live` is refused for this profile: verify the hardened stack isolated.

Set `HARNESS_VERIFY_PII_E2E=1` to add the session canary end to end — a real
OpenCode session against a local stub provider, proving the provider body
carries only tokens and that raw canary values are absent from the persisted
session store.

## Operations

```bash
# status and logs
docker compose --env-file .env.harden -f docker-compose.harden.yml ps
docker compose --env-file .env.harden -f docker-compose.harden.yml logs -f harness

# teardown (state lives in the bind mounts)
docker compose --env-file .env.harden -f docker-compose.harden.yml down
```

The UI is on `HARNESS_PORT` (default `3001`, so both profiles can run side by
side). Do not expose it to the internet; use a VPN, an SSH tunnel or a reverse
proxy with TLS.

Updating means rebuilding: the image is pinned, and the profile is
runtime-gated inside that image. Rebuild both profiles when a pin changes so
they stay on one image. Rotating `HARNESS_PII_TOKEN_KEY` re-tokenizes
everything and old gate tokens stop correlating — accept that or keep the key.
