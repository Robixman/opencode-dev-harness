# opencode-dev-harness/ — Master Entry Point

## Responsibility

Packaging and operations repository for a single-container AI coding harness. It owns the **OCI image definition**, **Compose service contract**, **environment schema**, **seed agent preset**, **Presidio PII plugin**, **OpenChamber guest extensions** (`preset-switcher`, `pii-restore`), and **acceptance verification** for a stack that bundles OpenCode (`@opencode/cli`), OpenChamber (`@openchamber/web`), the oh-my-opencode-slim orchestration plugin, and Bun. It contains first-party application code in `seed/pii-plugin/` (the no-build redaction/restore plugin) and under `extensions/`: its deliverables are a pinned image, a running `harness` container, and bind-mounted host state.

## Design

- **Pinned-version image build**: `BUILD_OPENCODE_VERSION`, `BUILD_OPENCHAMBER_VERSION`, `BUILD_OMO_SLIM_VERSION`, `BUILD_CHISLE_VERSION`, `BUILD_BUN_VERSION`, `BUILD_YQ_VERSION`, `BUILD_HARNESS_VERSION` and `BUILD_PRESIDIO_REF` are build-only args (the `BUILD_` prefix marks "a change requires a rebuild"; the old unprefixed names remain accepted as fallbacks for one release), while `OMO_SLIM_PRESET`, `HARNESS_SMALL_MODEL` and `HARNESS_SMALL_MODEL_VARIANT` are dual-use (build arg plus runtime env var); the five CLIs are installed globally in one npm layer, so tool versions are coupled to the image and never self-update (`autoupdate = false` patched into the seed with `jq`). The oh-my-opencode-slim plugin is likewise registered by the absolute path of the image's global install (seed patched at build time, re-applied to older homes on every start): a bare npm package name would make OpenCode resolve the plugin from the npm registry at runtime, hanging first boots on a blocked registry and silently drifting off the pinned version despite `autoupdate = false`. Chisle (terse/YAGNI ruleset + `/chisle` skill + native OpenCode v2 tool-output compression plugin, `plugins/chisle/` with `Plugin.define`) is installed into the seed at build time and the entrypoint re-runs the pinned installer (`chisle --only opencode`, `OPENCODE_CONFIG_DIR` scoped to that invocation) on every start, so existing homes get refreshed skills/plugin and a stale v1 entrypoint is removed; its compressor state dir is redirected off the config root (`CHISLE_STATE_DIR=/home/harness/.local/state/chisle` — spill files can hold pre-redaction tool bytes), and `CHISLE_DEFAULT_MODE` passes through compose (empty = upstream default `on`). Boot-time model metadata likewise comes from the models.dev snapshot bundled with the pinned OpenCode build (`OPENCODE_DISABLE_MODELS_FETCH=1` exported by the entrypoint; opt back in with `HARNESS_MODELS_FETCH=1`): a live fetch retries a network that may silently drop outbound connections, stalling boot ~2 minutes per attempt at the kernel's SYN timeout.
- **Native-binary pruning**: npm installs every linux-x64 variant of `@opencode/cli` and `@ast-grep`; the install layer deletes the baseline/musl builds it never executes and hardlinks the glibc `ast-grep`/`sg` binaries into the platform-agnostic path. Build-time smoke tests (`opencode --version`, `node -e require(...yaml)`, `ast-grep --version`) fail the build if pruning removes a live binary.
- **Seed vs. state separation**: the image generates a starter OpenCode + oh-my-opencode-slim config at build time into `/opt/harness/seed/opencode` under a throwaway `HOME`. The entrypoint copies it with `cp -a -n` into the bind-mounted home; existing files are never overwritten.
- **Preset composition**: the installer only ships `openai` and `opencode-go`; a custom preset (`my-preset-glm-skills` in `seed/project-preset.json`, the default; `default-go` is kept for existing homes) is installed over the `openai` base, then every preset in the seed file is merged into the seed with a `jq --slurpfile` transform that also selects the requested `OMO_SLIM_PRESET`, which must be defined in that file. Unsupported names fall back with a warning. `OMO_SLIM_PRESET` is a build arg (baked seed selection) and, when passed as a container env var, a runtime pin: the entrypoint re-applies the selection on every start (like `HARNESS_SMALL_MODEL`), making the env effective on homes seeded before the bake; unset it to leave the selection to the Preset Switcher panel. The skills the seed presets reference are preinstalled at the user level: `seed/skills/` is copied into the seed's `skills/` dir (ships as `~/.config/opencode/skills/`), so a fresh home gets `research`, `codebase-design`, `diagnosing-bugs`, `domain-modeling`, `prototype`, and `tdd` without project-level install.
- **Small-model pinning**: `HARNESS_SMALL_MODEL`/`_VARIANT` are baked into the seed's `agents.title.model` and re-applied on every start to both `opencode.json` and OpenChamber's session settings, preventing OpenChamber's flash/luna/haiku tier scan.
- **Bind-mount state model**: no named volumes. `${HARNESS_DATA_DIR:-./data/home}` → `/home/harness` and `${HARNESS_WORKSPACE:-./workspace}` → `/workspace` carry all mutable state, making `down`/`up` and rebuilds non-destructive.
- **Privilege-drop entrypoint**: PID 1 starts as root only to reconcile UID/GID (`PUID`/`PGID`) and ownership, then re-execs itself via `setpriv` as the unprivileged `harness` user.
- **Fail-closed configuration**: Compose interpolation makes `OPENCHAMBER_UI_PASSWORD` mandatory (`:?`); `OPENCODE_CONFIG_DIR` is deliberately left unset to avoid OpenCode loading the same directory twice (it treats the variable as an *additional* config layer).
- **Pull-based health contract**: the container is healthy only when `http://127.0.0.1:3000/health` returns OK; Compose polls it every 30s and `verify-stack.sh` reads the resulting health status via `docker inspect`.
- **Declarative build context**: `.dockerignore` excludes the agent workspace (`.opencode/` skills are dev-only for this repo), secrets, state dirs, docs, and codemaps; `seed/` stays in the context as image content.
- **PII redaction invariants** (`seed/pii-plugin/`, full detail in its README): a names-only sidecar `/recognizers` sync never drops in-plugin detection (the primary engine unions the embedded harness-only `SECRET`/ID patterns); precise internal-ID spans outrank NER `PERSON`/`LOCATION`/`ORG` on overlap; over-wide sidecar spans are tightened before merging (shrink-only, sidecar hits only: label prefixes, quoted email delimiters, NER label words) and all sidecar spans are dropped before minting when implausible — the NER-family shapes predicate (length ≥ 4, letter-initial, structural punctuation incl. `_`/`+`, camelCase, file suffixes, ALL-CAPS acronyms, lowercase-only words, letter ratio < 0.5), an internal-ID-family digit requirement (`binary` must not mint as `BIN`), and the pattern-engine shape validators (Luhn/mod-97/phone digit count/IP form) reapplied to sidecar hits — with the predicates also applied when the restore reverse index is seeded from the vault (pattern-engine spans are never dropped and restore of vaulted values is never gated). The registry YAML keeps digit-required captures for `SKU`/`ORDER`/`BIN` so its JSON-serialised output cannot shadow English words under Presidio's case-insensitive default flags. The fixture eval pins these offline via its `sidecar-names parity` gate, and the deployed stub-provider e2e proves them against live traffic. The second chance keeps pattern redaction on every request-body string but applies the reverse-index rewrite (raw→token) only on message-content paths, never provider metadata such as `model`/`modelId` (a model ID is not personal data, and rewriting it corrupts the call).

## Flow

1. **Build** (`Dockerfile`): `node:24-bookworm-slim` → apt runtime tooling (no C toolchain; native bindings are prebuilt) → replace the `node` user with `harness` (UID/GID 1000) → `npm -g` install the five pinned packages and prune unused native variants → run `oh-my-opencode-slim install --no-tui --preset=…` into the seed dir (3.0.8+ dropped `--background-subagents`; the plugin disables OpenCode's built-in general/explore subagents at runtime, `replaceBuiltinSubagents` default on), preinstall `seed/skills/` into the seed's user-level `skills/`, run `chisle --only opencode` into the seed (ruleset fence in the seed's `AGENTS.md`, `/chisle` skill, v2 compression plugin), merge every seed-file preset, patch `autoupdate=false` and `agents.title.model`, then `chown` to `harness` → copy `scripts/docker-entrypoint.sh` to `/usr/local/bin/harness-entrypoint`.
2. **Start — root phase** (`docker-entrypoint.sh`): default `PUID`/`PGID`, renumber the `harness` group/user, repair `/home/harness` ownership using the `$APP_HOME/.harness-owner` marker, adopt a root-owned workspace (mount point only), then `setpriv` re-exec.
3. **Start — user phase**: export `HOME`/XDG dirs and `OPENCHAMBER_DATA_DIR`; create config/state/cache/SSH dirs; seed missing config (`cp -a -n`); pin the small model in `opencode.json` and OpenChamber settings; write a default `.gitconfig` (`safe.directory = *`), optionally set git identity from `GIT_USER_NAME`/`GIT_USER_EMAIL`, generate an ed25519 key; launch a background GitHub auto-bind job; finally `exec openchamber serve --host $OPENCHAMBER_HOST --port $OPENCHAMBER_PORT --foreground`.
4. **Runtime**: OpenChamber supervises `opencode serve` on `127.0.0.1:4096`; only port `3000` is published. The auto-bind job logs in to the local UI, binds every top-level workspace repository to the connected GitHub account (credential helper written per repo), and logs under `[harness][git-autobind]`.
5. **Verify** (`scripts/verify-stack.sh`): require `.env` → `compose config -q` → isolated stack `up -d` (separate project, scratch state, no published ports; base file is the tracked example `docker-compose.pii.yml`, overridable via `HARNESS_VERIFY_COMPOSE`) → wait for `healthy` (90 × 2s) → assert tool versions and seed files (both presets, `OMO_SLIM_PRESET` runtime pin, user-level skills, chisle v2 plugin + ruleset fence + skill) → mode-aware PII gate (plugin registration, lazy-init trigger, heartbeat; restore endpoint and analyzer health when not off) → PII fixture eval → write `/home/harness/.harness-verify` → `down` + `up` → assert marker/config survived → entrypoint static-hook and git-transport checks → tear the scratch stack down. `--live` runs the same gate against the local `docker-compose.yml` working copy (restarts it).
6. **Rebuild path**: edit pins/preset/small model in `.env` → `docker compose up -d --build`; bind-mounted state is preserved because the entrypoint only fills gaps.

## Integration

- **`Dockerfile`** ↔ **`docker-compose.pii.yml`**: every `BUILD_*` `ARG` has a matching `${VAR:-default}` build arg with the same default; the compose value also accepts the pre-rename name (`${BUILD_X:-${X:-default}}`) for one release. The Compose `image:` tag is derived from `HARNESS_IMAGE_TAG`.
- **`Dockerfile`** ↔ **`seed/project-preset.json`**: the seed preset file is copied to `/opt/harness/project-preset.json` and merged only when `OMO_SLIM_PRESET` matches its `preset` key. It is image content, not project-level OpenCode config — `.opencode/` holds only dev-only skills for working on this repo.
- **`docker-compose.pii.yml`** ↔ **`.env`**: all host knobs (`HARNESS_PORT`, `HARNESS_DATA_DIR`, `HARNESS_WORKSPACE`, `PUID`, `PGID`, `HARNESS_IMAGE_TAG`, `HARNESS_CONTAINER_NAME`, `GIT_USER_*`, `OMO_SLIM_PRESET`, `HARNESS_SMALL_MODEL*`, `TZ`, `OPENCHAMBER_LAN_URL`) are interpolated; `.env.example` documents the schema and `.env` is gitignored. `OMO_SLIM_PRESET` doubles as build arg and runtime pin (passed to the container only when explicitly set; unset leaves the preset selection to the Preset Switcher panel).
- **`docker-entrypoint.sh`** ↔ image: consumes the baked seed at `/opt/harness/seed/opencode`, the globally installed CLIs, `HARNESS_WORKSPACE_DIR`, `OMO_SLIM_PRESET` (runtime pin, optional), `HARNESS_SMALL_MODEL*`, and `PUID`/`PGID`; exposes the container as PID 1 for Docker signal semantics.
- **`scripts/verify-stack.sh`** ↔ Compose: drives `docker compose` as its only interface, targets service `harness`, reads the healthcheck, and exits non-zero on any failed assertion (`set -eu`).
- **Consumers**: operators/agents entering via `docker compose exec --user harness harness <cmd>`; OpenChamber UI clients on `HARNESS_PORT`; CI or humans invoking `scripts/verify-stack.sh` as the acceptance gate.
- **Out of scope but referenced**: gitignored runtime state (`data/`, `workspace/`, `.slim/`), provider credentials and sessions inside `./data/home`, and the oh-my-opencode-slim config surface documented in `README.md`.

## Repository Directory Map

| Directory | Responsibility | Link |
|-----------|----------------|------|
| `./` (root) | Image definition, Compose service contract (tracked example `docker-compose.pii.yml`; the general-name file is a gitignored local copy), environment schema, seed preset, Preset Switcher panel, operator documentation | this file |
| `scripts/` | PID-1 entrypoint (privilege drop, seeding, small-model/git bootstrap, PII registration, extension install + reload watch), acceptance gate (isolated by default), production image builder, and release cutting | [View Map](scripts/codemap.md) |
| `deploy/` | Production deployment bundle: image-only Compose file (harness + pii-analyzer), `.env` schema, and deployment guide — no build context, no repository files | [Guide](deploy/README.md) |
| `docker/` | Presidio sidecar image definition, recognizer registry YAML (patterns + internal IDs) and NLP conf derivation (`en_core_web_lg` + `xx_ent_wiki_sm` fallback, syntactic components excluded, ORGANIZATION/MISC ignored) | no sub-map |
| `seed/` | Image seed inputs: `my-preset-glm-skills` (default) + `default-go` orchestration presets, user-level skill preinstalls (`seed/skills/`), and `pii-plugin` no-build redaction plugin (baked to `/opt/harness/pii-plugin`, live-mounted) | no sub-map (preset + plugin READMEs) |
| `extensions/` | Bundled OpenChamber guest extension(s): `preset-switcher` rail panel + `pii-restore` restore-view panel + read-only `pii-audit` audit-log reader | [View Map](extensions/codemap.md) |
| `.opencode/` | Dev-only project skills for working on this repo (`docker-build-strategies`, `docker-compose-patterns`, `docker-project-foundations`); never baked into the image | no sub-map (skill dirs only) |

### Root Assets

| File | Role |
|---|---|
| `VERSION` | Stack version (single source of truth; baked into the image, checked by `verify-stack.sh`). |
| `Dockerfile` | Builds the pinned image: Node 24 base, apt tooling, pinned mikefarah/yq binary, global npm CLIs, native-binary pruning, generated/merged seed config, entrypoint wiring. |
| `docker-compose.pii.yml` | Tracked example of the full stack: `harness` + `pii-analyzer` services with build contexts, live source mounts, mandatory UI password, `host.docker.internal`, healthchecks; PII redaction on. This is the canonical contract the isolated verify gate builds. |
| `docker-compose.yml` | Local working copy of the example — **gitignored**, created per developer with `cp docker-compose.pii.yml docker-compose.yml` and routinely diverged (e.g. `pii-analyzer` commented out, `HARNESS_PII_MODE=off`). `verify-stack.sh --live` targets this file; `release.sh` never touches it. |
| `docker-compose.verify.yml` | Isolated-test overlay for `verify-stack.sh`: separate container name, no published ports (`!override`), scratch mounts. |
| `.env.example` | Documented schema for port, bind paths, UID/GID, image tag, pins, preset, small model, git identity, optional LAN URL. |
| `README.md` | Operator guide: quick start, first-run provider auth, persistence table, GitHub HTTPS auto-bind, operations, production deployment (two images, build, deploy bundle), security, troubleshooting. |
| `.gitignore` | Excludes secrets and state from version control: `.env`, `data/`, `workspace/`, `.slim/`. |
| `.dockerignore` | Keeps git metadata, secrets, state, docs, codemaps, and `.opencode/` out of the build context; `seed/` stays in. |
| `AGENTS.md` | Agent onboarding pointer: read this codemap before working, then the relevant folder map. |
| `seed/project-preset.json` | Seed presets (`my-preset-glm-skills` default + `default-go`): orchestrator, oracle, explorer, designer, fixer, observer model/variant/skill/MCP matrix. |
| `seed/skills/` | User-level skill preinstalls the seed presets reference (`research`, `codebase-design`, `diagnosing-bugs`, `domain-modeling`, `prototype`, `tdd`); copied into the image seed's `skills/`. |
| `extensions/preset-switcher/` | `preset-switcher` rail panel (1.6.3): manifest + `panel/index.html`/`main.js` (IIFE, no build); in-panel scrollable Model/Effort popovers, full live model catalog via the entrypoint-published `preset-switcher-models.json` snapshot. Baked to `/opt/harness/extensions/preset-switcher`, live-mounted over the image copy, folder-installed by the entrypoint. Full behavior: `extensions/preset-switcher/README.md`. |
| `extensions/pii-restore/` | Restore-view rail panel: paste-scanned token lookup via the plugin loopback `/restore`, view-only overlay. |
| `extensions/pii-audit/` | Read-only audit-log reader panel + host service over `~/.local/share/pii-plugin/audit.jsonl`. |
| `.opencode/skills/` | Project skills (`docker-build-strategies`, `docker-compose-patterns`, `docker-project-foundations`) loaded by the orchestrator. |
| `codemap.md` | This master entry point: repo-wide responsibility, design, flow, integration, and directory routing. |

## Planning Surface Inventory — mandatory scope rule for plans

Every plan must sweep this table before its file inventory is frozen: each artifact
class the plan creates or changes pulls the listed scripts into scope, with its own
verification pass. Added 2026-11-14 after the hardened-PII profile plan shipped
without release-path scope — `build-images.sh`/`release.sh` were in no lane and no
verification pass, so the third production image (`sql-gate`) and the hardened
compose were never built, pinned, or shipped by the release pipeline. Script
contracts live in `scripts/codemap.md`.

| Artifact the plan touches | Also in scope (read the contract first) | Verification owed |
|---|---|---|
| `Dockerfile`, `docker/*.Dockerfile` (image definitions) | `scripts/build-images.sh` — one build entry per image; prints `HARNESS_IMAGE`/`HARNESS_PII_IMAGE` for `deploy/.env` | `build-images.sh <tag>` builds the new/changed image |
| Compose file, new service, new env var | `docker-compose.pii.yml` contract, `.env.example` schema, `deploy/` bundle, `scripts/release.sh` cut list, `verify-stack.sh` gates | `release.sh --skip-verify` dry check sees the file |
| `VERSION`, pins, `BUILD_*` args | `scripts/release.sh` `PINNED` list + its sed/grep pin lines, `build-images.sh` pin resolution, `.env.example`, `README.md` | `release.sh` pin-consistency greps pass |
| `seed/*` (presets, skills, `pii-plugin`) | `Dockerfile` build steps, `entrypoint` seeding/registration, `verify-stack.sh` assertions | isolated verify gate |
| `extensions/*` | `entrypoint` install + reload watch, `verify-stack.sh` | isolated verify gate |
| Plugin/hook runtime behavior | `verify-stack.sh` mode-aware PII gate, plugin self-tests | e2e + self-test |

Rules:

1. A new image, compose file, deploy-bundle artifact, or pinned knob puts the
   release scripts (`build-images.sh`, `release.sh`) into plan scope by default —
   no exceptions, including "config-only" phases.
2. Every lane's verification includes its delivery surface; runtime e2e never
   substitutes for it.
3. A plan's file inventory is complete only when it names the producer/consumer
   scripts from this table for every artifact it touches.
