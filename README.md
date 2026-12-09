# AI harness stack

Stack version: `0.1.1` (see `VERSION`).

Two containers that together run a complete OpenCode coding harness:

| Component | Version | Role |
|---|---|---|
| [OpenCode](https://opencode.ai) | `2.4.6` (`@opencode/cli`) | the coding agent / TUI / server |
| [OpenChamber](https://github.com/openchamber/openchamber) | `2.9.1` (`@openchamber/web`) | browser UI, sessions, terminals, project management |
| [oh-my-opencode-slim](https://github.com/alvinunreal/oh-my-opencode-slim) | `3.0.9` | multi-agent orchestration plugin (orchestrator + specialists) |
| [Chisle](https://github.com/JayPokale/Chisle) | `3.14.2` | always-on terse/YAGNI ruleset + `/chisle` skill + OpenCode v2 tool-output compression plugin |
| [Bun](https://bun.sh) | `1.4.4` | `bun`/`bunx` for plugin tooling and project runtimes |

OpenCode is pinned to `2.4.6` together with OpenChamber `2.9.1`, which embeds
the `2.4.6` client/schema (`@opencode/client`/`@opencode/schema`) — bump the
two together whenever either moves. oh-my-opencode-slim `3.0.9` declares
`engines: opencode >= 2.4.3` and imports the plugin API type-only, so it
accepts the 2.4.x line; its OpenTUI `0.7` optional dependencies only affect TUI
plugin renderers, which this serve-based stack never loads. OpenCode `2.5.0`
is held: OpenChamber `2.9.1` still embeds the `2.4.6` client and neither
project attests `2.5.0`, so it lands only after `scripts/verify-stack.sh`
passes on it on a Docker host.

The stack is **two images** built locally by Compose and running as two
containers: the harness itself and a Presidio analyzer sidecar used for PII
detection. Nothing is published. All state lives in
bind-mounted host directories, so `docker compose down` / `up`, image rebuilds
and version bumps never lose config, provider logins or sessions.

| Image | Container | Role |
|---|---|---|
| `ai-harness:<tag>` | `ai-harness` | UI + agents + `harness-pii` plugin (redaction) |
| `ai-harness-pii-analyzer:<tag>` | `ai-harness-pii-analyzer` | Presidio sidecar: PII spans only, internal network, no published port |

For a deployment that does not need this repository (production), see
[Production deployment](#production-deployment).

```
              host                                  container
  ┌───────────────────────────┐        ┌──────────────────────────────────┐
  │ ./data/home               │        │ /home/harness                    │
  │  .config/opencode         │◄──────►│  config, oh-my-opencode-slim     │
  │  .local/share/opencode    │        │  auth, sessions, sqlite db       │
  │  .local/state/opencode    │        │  prompt history, state           │
  │  .cache/opencode          │        │  plugin cache, downloaded bins   │
  │  .config/openchamber      │        │  UI settings, projects, auth     │
  │  .ssh                     │        │  git SSH key                     │
  ├───────────────────────────┤        ├──────────────────────────────────┤
  │ ./workspace (or any path) │◄──────►│ /workspace                       │
  └───────────────────────────┘        └──────────────────────────────────┘
```

## Requirements

- Docker Engine with the Compose v2 plugin (`docker compose version`)
- ~4 GB free disk for both images, network access for the first build and for
  the first start (npm packages are fetched then)
- The analyzer sidecar runs spaCy `en_core_web_lg` (parser/senter excluded at
  load; "parser" and "senter" are never read by Presidio) plus
  `xx_ent_wiki_sm` as the fallback language "xx"; ~2 GB RSS cap
- Linux host recommended. macOS/Windows work through Docker Desktop, but file
  ownership options (`PUID`/`PGID`) matter less there.

## Quick start

The tracked example `docker-compose.pii.yml` is the full stack (harness +
Presidio analyzer, PII redaction on). `docker-compose.yml` is your **local
working copy** — gitignored, like `.env` — that you create from the example
and edit freely:

```bash
cp docker-compose.pii.yml docker-compose.yml
cp .env.example .env
# edit .env: set OPENCHAMBER_UI_PASSWORD (openssl rand -base64 24)
mkdir -p data/home workspace

docker compose up -d --build
```

Open <http://localhost:3000>, sign in with the password from `.env`.

Check status and logs:

```bash
docker compose ps
docker compose logs -f harness
```

## First run

1. **Connect a model provider.** In the UI open **Settings → Providers** and
   sign in there, or use the CLI:

   ```bash
   docker compose exec --user harness harness opencode auth login
   docker compose exec --user harness harness opencode models   # check the list
   ```

   Provider credentials are stored in `./data/home/.local/share/opencode`
   (`auth.json`) and survive recreation.

2. **Add your work directory as a project.** In OpenChamber add a project and
   point it at `/workspace`. The host directory bound there is
   `HARNESS_WORKSPACE` in `.env`.

3. **Pick models for the agents.** The image seed carries the
   `OMO_SLIM_PRESET` preset (`openai`, `opencode-go`, or the `default-go` /
   `my-preset-glm-skills` seed presets in `seed/project-preset.json`); set
   `"preset"` to the one you want and rebuild. This checkout no longer ships a
   project-level preset, so local work on the harness itself uses the container
   default (`my-preset-glm-skills`: orchestrator GLM 5.3 Flash, explorer
   DeepSeek V4.1 Flash free + paid fallback, oracle GLM 5.2 max). Inside a
   session you can also switch presets with `/preset <name>`. Restart the
   container after editing the file directly:

   ```bash
   docker compose restart harness
   ```

4. **Verify the agents** in a session:

   ```
   ping all agents
   ```

## Verify the stack

After the first build, run the acceptance check:

```bash
./scripts/verify-stack.sh
```

It spins up an **isolated** copy of the stack (separate project
`harness-verify`, container `ai-harness-verify`, fresh scratch state per run
under `$TMPDIR`, no published ports — so no port conflicts and no shared
sqlite/auth state), proves the pinned tools run, the config seeds from
scratch, and persisted state survives recreation, then tears it down and
deletes the scratch dir. Your running harness is never touched: safe to run
anytime, even mid-session. The isolated gate builds from the **tracked
example** `docker-compose.pii.yml` (the canonical full-stack contract), not
your local working copy; `--live` verifies the local `docker-compose.yml`
instead. Both paths are PII-mode-aware. If you changed tool pins, rebuild the
image first (`docker compose build`); the check fails on a stale image. To
point the scratch state elsewhere: `HARNESS_VERIFY_DATA_DIR`,
`HARNESS_VERIFY_WORKSPACE` (kept after the run when customized). To verify
another compose variant in isolation: `HARNESS_VERIFY_COMPOSE=<file>`.

To verify the **live** stack instead — proving *your* state survives
recreation — pass `--live`. This restarts the primary container, so run it
when no session is in progress:

```bash
./scripts/verify-stack.sh --live
```

## Persistence

| Host path (default) | Container path | Contents |
|---|---|---|
| `./data/home` | `/home/harness` | everything below |
| `./data/home/.config/opencode` | `/home/harness/.config/opencode` | `opencode.json`, `oh-my-opencode-slim.json`, agents, commands, skills |
| `./data/home/.local/share/opencode` | `/home/harness/.local/share/opencode` | `auth.json`, `opencode.db`, `storage/`, `repos/`, `log/`, `snapshot/` |
| `./data/home/.local/state/opencode` | `/home/harness/.local/state/opencode` | prompt history, cached model list, locks |
| `./data/home/.cache/opencode` | `/home/harness/.cache/opencode` | npm plugin cache (oh-my-opencode-slim), downloaded binaries |
| `./data/home/.config/openchamber` | `/home/harness/.config/openchamber` | UI settings, projects, themes, plans, passkeys |
| `./data/home/.ssh` | `/home/harness/.ssh` | generated git SSH key |
| `./workspace` | `/workspace` | your code (bind any host path) |

`docker compose down` only removes the container; the bind directories are the
container's state. `docker compose down -v` is irrelevant here because no named
volumes are used. `HARNESS_DATA_DIR` in `.env` can point the state at any host
path, including another disk.

First start seeds a default OpenCode + oh-my-opencode-slim config from the image
if the config directory is empty. Existing files are never overwritten: the seed
is `cp -n`. The oh-my-opencode-slim plugin package itself is downloaded into
`.cache/opencode` on first start (one time, persistent), then reused offline.

### Bind a different work directory

Set an absolute path in `.env` and recreate the container:

```dotenv
HARNESS_WORKSPACE=/home/you/src/my-project
```

```bash
docker compose up -d
```

### Move or back up the state

```bash
docker compose stop
tar -czf harness-backup-$(date +%F).tar.gz data/home
docker compose start
```

The archive contains provider tokens and the UI auth material — treat it as a
secret.

## Common operations

```bash
# Shell in the container as the runtime user
docker compose exec --user harness harness bash

# OpenCode TUI inside the container
docker compose exec --user harness harness opencode

# Run the oh-my-opencode-slim installer/CLI again
docker compose exec --user harness harness oh-my-opencode-slim --help

# Restart / stop / start
docker compose restart harness
docker compose stop
docker compose start

# Follow OpenChamber logs
docker compose logs -f harness

# Update pinned versions (edit .env first)
docker compose up -d --build

# Rebuild the image from scratch
docker compose build --no-cache
docker compose up -d

# What gets built: two images sharing one tag (HARNESS_IMAGE_TAG, default
# is VERSION). The sidecar is a second container, not a process in harness:
#   ai-harness:<tag>              — OpenChamber + OpenCode + pii-plugin + panels
#   ai-harness-pii-analyzer:<tag> — Presidio detection sidecar (internal-only)
# Build a test pair without touching the default tag:
HARNESS_IMAGE_TAG=test docker compose build
docker images | grep 'ai-harness.*test'

# Wipe the harness entirely (keeps ./workspace)
docker compose down
rm -rf data/home
```

Updating the image keeps all state: the entrypoint only seeds missing files and
never rewrites `opencode.json`, `oh-my-opencode-slim.json`, `auth.json` or
sessions.

### Updating OpenChamber from the UI

The in-app update dialog works inside the container. Clicking Update runs
`npm install -g @openchamber/web@<version>` in the container (the image grants
the runtime user write access to npm's global dirs for exactly that install),
a background watcher notices the on-disk version changed, and the container
restarts onto the new version — the dialog reloads when the server comes back.
Follow it in `docker compose logs -f harness` (`[harness][update-watch]`).

Caveats:

- The update lives in the container's filesystem, not the image. A rebuild or
  `docker compose up -d --build` (or `down` + `up -d --build`) recreates the
  container and returns to the pinned `BUILD_OPENCHAMBER_VERSION`; bump that pin
  in `.env` when you want a self-update to become permanent.
- A newer OpenChamber may need a newer OpenCode. When the pinned OpenCode is too
  old the update is refused with that message; bump `BUILD_OPENCODE_VERSION` and
  rebuild.
- The update needs outbound npm registry access from the container.

## Configuration notes

- **OpenCode config**: `./data/home/.config/opencode/opencode.json` (JSONC is
  also supported). The generated file lists `oh-my-opencode-slim` as a plugin
  by absolute path (`/usr/local/lib/node_modules/oh-my-opencode-slim`), so the
  plugin loads from the image and never resolves through the npm registry at
  runtime — a bare package name made first boots depend on (and hang on) the
  registry and drifted the plugin off the pinned version. It also enables LSP
  and disables the CLI's self-update so versions stay tied to the image.
  Model metadata comes from the models.dev snapshot bundled with the pinned
  OpenCode build (set `HARNESS_MODELS_FETCH=1` in `.env` to fetch the live
  catalog instead; on networks that silently drop outbound traffic the fetch
  stalls boot for minutes). Project-level config in `/workspace/.opencode/`
  is also picked up.
- **Instruction files**: since OpenCode 2.3.1 a `CLAUDE.md` is loaded again
  wherever a directory has no `AGENTS.md` (and `~/.claude/CLAUDE.md` acts as a
  global fallback), so workspace projects can carry agent instructions in
  either filename. Seeded `AGENTS.md` files keep precedence in their own
  directories. Set `OPENCODE_DISABLE_CLAUDE_CODE_PROMPT=1` in the container
  environment to keep the pre-2.3.1, `AGENTS.md`-only behavior.
- **oh-my-opencode-slim config**:
  `./data/home/.config/opencode/oh-my-opencode-slim.json`. Background subagents
  and keyless websearch are enabled through container environment variables, so
  they work without shell startup files. The seed presets `my-preset-glm-skills`
  (default) and `default-go` (`seed/project-preset.json`) are merged into that
  container file at build time. The skills the presets reference
  (`research`, `codebase-design`, `diagnosing-bugs`, `domain-modeling`,
  `prototype`, `tdd`) are preinstalled at the user level
  (`~/.config/opencode/skills/`) from `seed/skills/`.
- **OpenChamber data**: `./data/home/.config/openchamber`. Moving it is not
  needed; it is inside the persisted home.
- **UI password**: change `OPENCHAMBER_UI_PASSWORD` in `.env`, then
  `docker compose up -d`. Sessions and config are unaffected.
- **UI port**: change `HARNESS_PORT` in `.env` and run `docker compose up -d`.
- **Container name**: `HARNESS_CONTAINER_NAME` in `.env` (default `ai-harness`) — only needed when a second stack must coexist on one host.
- **Git identity**: commits need a name and email. Set `GIT_USER_NAME` and
  `GIT_USER_EMAIL` in `.env` (applied on the first start, when `~/.gitconfig` has
  no identity yet), or configure it later from inside the container:
  `docker compose exec --user harness harness git config --global user.email …`.
  OpenChamber also has a git identities setting that writes the same file.
- **Git push after connecting GitHub**: `git push` over HTTPS may stop with
  `could not read Username for 'https://github.com'` (or
  `No such device or address`) when a repository is not yet bound to your
  GitHub account. The token is fine: OpenChamber stores it in the persisted
  data dir (`./data/home/.config/openchamber/github-auth.json`), and the
  credential helper is written per repository into that repo's `.git/config`
  (`credential.helper` + `credential.useHttpPath`), never baked into the image.
  On start the container auto-binds workspace repositories to the connected
  GitHub account once it is healthy, so a push works shortly after boot. Both
  the binding and each repo's `.git/config` live in bind mounts, so this
  survives rebuilds and `docker compose down`.
  If a repo is still unbound, open the **Git** panel and assign the GitHub
  identity (same transport binding), or restart the container and check
  `docker compose logs harness | grep '[git-autobind]'`. Re-run
  `./scripts/verify-stack.sh` to confirm every top-level workspace repo reports
  `bound`; it skips that check when no GitHub account is connected. The SSH key
  the entrypoint logs only matters for `git@github.com:` remotes — HTTPS pushes
  use the helper above.
- **Starter preset**: `OMO_SLIM_PRESET` in `.env` (`openai`, `opencode-go`,
  `default-go`, or `my-preset-glm-skills` from `seed/project-preset.json`)
  is baked into the image seed, and — while set — also pinned at runtime: the
  entrypoint re-applies the selection on every start, so an existing home
  follows the stack default on upgrade (same philosophy as
  `HARNESS_SMALL_MODEL`). To switch presets from the **Preset Switcher** rail
  panel, with `/preset`, or by editing `oh-my-opencode-slim.json` and keep that
  choice across restarts, comment `OMO_SLIM_PRESET` out of `.env` first.
- **Small model (session titles + background tasks)**:
  `HARNESS_SMALL_MODEL` / `HARNESS_SMALL_MODEL_VARIANT` in `.env`
  (defaults: `opencode-go/muse-spark-1.3-contributor`, `low`). Baked into the
  image seed (`agents.title.model`) and enforced on every container start —
  both the OpenCode title agent and OpenChamber's **Settings → Sessions →
  Small Model** override — so editing `.env` and running
  `docker compose up -d` applies without a rebuild. Without it, OpenChamber
  tier-scans the session provider for a flash/luna/haiku model, which is where
  `gpt-6-luna` came from. To manage the small model from the UI instead, leave
  `HARNESS_SMALL_MODEL` empty.
- **Chisle (token efficiency)**: pinned `chisle` (`BUILD_CHISLE_VERSION` in
  `.env`) ships the always-on terse/YAGNI ruleset (fenced block in
  `~/.config/opencode/AGENTS.md`), the `/chisle` skill and an OpenCode v2
  tool-output compression plugin (`~/.config/opencode/plugins/chisle/`). The
  seed carries it and the entrypoint re-runs the pinned installer on every
  start, so upgrades apply on container recreate. Compression is on by
  default; set `CHISLE_DEFAULT_MODE=off` in `.env` to stay dormant until a
  session runs `/chisle` (does not require a rebuild). Compressor state —
  spill files can hold pre-redaction tool bytes — lives outside the config
  root at `~/.local/state/chisle`; savings ledger: `chisle --stats` inside
  the container.
- **Extra environment variables** (API tokens, proxies): add them under
  `services.harness.environment` in `docker-compose.yml`, or use OpenChamber's
  **Settings → General → Environment variables** so they persist in
  `environment.json` inside the data dir.
- **Preset Switcher panel**: the `extensions/preset-switcher` OpenChamber
  extension (rail panel, v1.7.0) lists every preset, shows per-seat
  model/effort/skills/MCPs, saves edits in place for presets you made
  (Save) or as a new preset (Save-as), deletes user presets, and applies
  with a managed-OpenCode reload. Presets preseeded by the image
  (`openai`, `opencode-go`, `default-go`, `my-preset-glm-skills`) can't be
  overwritten or deleted — the entrypoint publishes their names in
  `~/.config/openchamber/preset-switcher-preseeded.json` so the panel knows.
  The container installs it on every start and live-mounts the source
  over the image copy, so no rebuild is needed for panel edits.
  Details: `extensions/preset-switcher/README.md`.
- **Host services**: `host.docker.internal` resolves to the host, so LM Studio,
  Ollama or a local gateway can be used as an OpenCode provider
  (`http://host.docker.internal:1234/v1`, `:11434/v1`, ...).
- **Ports**: only `3000` (OpenChamber) is published. OpenChamber starts and
  supervises its own `opencode serve` on `127.0.0.1:4096` inside the container.
- **SELinux hosts** (Fedora, RHEL): append `:z` to the volume entries in
  `docker-compose.yml`, e.g. `${HARNESS_WORKSPACE:-./workspace}:/workspace:z`.

## Security

This container can read and write your code, run commands and use your model
credentials. Treat it like a shell account.

- Always set `OPENCHAMBER_UI_PASSWORD` before publishing the port. Compose
  refuses to start without it.
- Do not expose port 3000 directly to the internet. Use a VPN, an SSH tunnel
  (`ssh -L 3000:localhost:3000 host`), or OpenChamber's tunnel/pairing features.
- The image runs as `harness` (UID `PUID`, default 1000), not root. The
  entrypoint only uses root to fix ownership and drop privileges.
- `./data/home` holds provider tokens (`auth.json`) and UI auth; keep it out of
  version control and backups you share.

## PII redaction (Pass 1 shipped; plan review in `PLAN-REVIEW-pii.md`)

Model-provider-bound context is redacted; the OpenChamber UI keeps showing raw
text. A Presidio analyzer sidecar (`pii-analyzer`, internal-only port 3000)
detects spans; the no-build `seed/pii-plugin` replaces them in the
`session.context` request copy with deterministic `TYPE_+12hex` HMAC tokens
(one global `HARNESS_PII_TOKEN_KEY`). A second-chance `http.request` layer
tokenizes anything the primary seam missed — it never blocks. Mappings live in
an AES-256-GCM vault journal (`~/.local/share/pii-plugin/`, mode 0600);
`/restore` on loopback `:7331` (shared-secret header) backs the `pii-restore`
rail panel's restored view. Tokens a model copies into its output or a tool
argument are restored from the vault before persistence (`http.response`,
streaming) and before execution (`tool.execute.before`), so the transcript stays
raw and subagents/tools receive real values; `HARNESS_PII_RESTORE_OUTPUT=0`
disables that, and `HARNESS_PII_HTTP_ONLY=1` keeps provider transport on HTTP so
the streaming restore always applies. `HARNESS_PII_MODE=enforce` (default, primary
fail-closed) / `shadow` (audit both seams, replace neither) / `off`.
Public IPs and secrets are tokenized like every other detection (restorable
`IP_…`/`SECRET_…`), private ranges stay raw, URLs are kept. There is no block
decision anywhere in the stack.
Synthetic fixtures only: `node scratch/pii-eval/eval.mjs` (offline fixture
thresholds pass; the in-container run against the real sidecar is part of the
live gate). `scripts/verify-stack.sh` is the stack gate; `scripts/verify-restore-path.ts`
verifies the restore chain against a deployed instance. The scripted
stub-provider e2e is still a placeholder and the restore build has not yet had
its own `--live` run — both are listed in `PLAN-REVIEW-pii.md`.

### Running without PII redaction

`docker-compose.yml` (your local, gitignored working copy) is where you turn
the stack down. Two edits, exactly what this repository's own checkout runs:

1. Comment out the whole `pii-analyzer` service block (no presidio image is
   built or run).
2. Set `HARNESS_PII_MODE=off` in `.env`.

With `off`, the entrypoint unregisters the PII plugin before OpenCode starts,
skips the `pii-restore`/`pii-audit` extension installs, and requires no PII key
material or analyzer URL — the baked `pii-*` files stay in the image but are
inert. The harness itself is identical otherwise.

Switching between PII on and off is non-destructive (sessions and vault state
live under the bind mounts), but do not run both service sets at once: the
container names and port defaults collide.

`scripts/verify-stack.sh` covers both sides: the default isolated gate
verifies the tracked full-stack example (`docker-compose.pii.yml`, redaction
on), while `--live` verifies your local file and is mode-aware — in `off` mode
it asserts the plugin is absent from the config and the readiness marker says
`off`. To re-enable redaction, restore the `pii-analyzer` block in your local
copy, set `HARNESS_PII_MODE=enforce` plus key material in `.env`, and
`docker compose up -d --build`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `permission denied` writing in `/workspace` | Set `PUID`/`PGID` to `id -u`/`id -g`, then `docker compose up -d`. If files are owned by another user, chown them on the host once. |
| Compose: `Set OPENCHAMBER_UI_PASSWORD in .env` | `cp .env.example .env` and set a password. |
| UI loads but sessions fail with "OpenCode is restarting" | Wait for the managed server; check `docker compose logs -f harness`. Usually a provider/model error or the config-reload restart window. |
| Agents fail: plugin not found, boot hangs on a blocked registry | Should not happen: the image registers `oh-my-opencode-slim` by absolute path (`/usr/local/lib/node_modules/oh-my-opencode-slim`), not by npm name, and the entrypoint re-applies that pin to older homes on every start. Check `~/.config/opencode/opencode.json`: a bare `"oh-my-opencode-slim"` string means a pre-pin home — restart the container, or re-apply the path by hand. |
| Settings → Providers: "Failed to load provider authentication methods" | The browser is scoping requests to a directory that does not exist in the container (OpenCode answers `LocationNotFoundError` as HTTP 404). OpenChamber stores the last directory in browser `localStorage`, not in the bind mount, so it survives recreates. Switch the working directory to `/workspace`, or clear `lastDirectory`/`homeDirectory` in DevTools → Application → Local Storage. |
| `oh-my-opencode-slim` agents have unavailable models | Edit `oh-my-opencode-slim.json` (or `/preset`) after authenticating the provider listed in the preset. |
| TUI complains about no TTY | Use `docker compose exec --user harness harness opencode` from a real terminal, or use the terminal panel in OpenChamber. |
| Git says "dubious ownership" in the workspace | The image sets `safe.directory = *` in `~/.gitconfig`; if you replaced it, add that entry. |
| Chisle rule text or `/chisle` missing after an upgrade | The entrypoint re-runs the pinned installer on every start; check the boot log for `chisle ruleset/skills/plugin present`. If it says the refresh failed, run `docker compose exec --user harness harness chisle --only opencode` (resolves the config root like the plugin does). The ruleset block lives in `~/.config/opencode/AGENTS.md` between the `<!-- chisle-begin -->` / `<!-- chisle-end -->` fence. |
| `git commit` fails: "Please tell me who you are" | Set `GIT_USER_NAME`/`GIT_USER_EMAIL` in `.env`, or run `git config --global user.name/user.email` in the container. |
| UI update dialog spins forever, never applies | Used to happen: the update install died silently on `EACCES` (root-owned npm dirs) and the server never restarted. Fixed — the image now grants the runtime user npm global write access and the entrypoint runs an apply watcher. If it recurs, check `docker compose logs -f harness` for `[harness][update-watch]` and npm registry reachability from the container. |

## Production deployment

Development (`docker compose up -d --build` in this checkout) mounts live
extension and plugin sources. Production must not: the images carry them, and
the deployment folder carries only two files.

**1. Build both images on a build host** (this checkout, committed tree):

```bash
./scripts/build-images.sh 0.0.1                  # tags from VERSION by default
./scripts/build-images.sh 0.0.1 --no-cache         # cold rebuild
REGISTRY=ghcr.io/you ./scripts/build-images.sh 0.0.1 \
  --platforms linux/amd64,linux/arm64 --push      # multi-arch, pushed
```

Build args (tool pins, preset, small model) come from the environment or
`.env`, same as Compose. `BUILD_` marks a build-only value — changing it does
nothing until the image is rebuilt: `BUILD_OPENCODE_VERSION`,
`BUILD_OPENCHAMBER_VERSION`, `BUILD_OMO_SLIM_VERSION`, `BUILD_CHISLE_VERSION`,
`BUILD_BUN_VERSION`, `BUILD_YQ_VERSION`, `BUILD_HARNESS_VERSION`,
`BUILD_PRESIDIO_REF`.
`OMO_SLIM_PRESET`, `HARNESS_SMALL_MODEL` and `HARNESS_SMALL_MODEL_VARIANT` stay
unprefixed because the entrypoint also applies them at runtime; the old
unprefixed pin names still work as fallbacks for one release.

**2. Move the images to the target host** — pull from the registry, or copy
them offline:

```bash
docker save ai-harness:0.0.1 ai-harness-pii-analyzer:0.0.1 | gzip > harness-0.0.1.tar.gz
# on the target: gunzip -c harness-0.0.1.tar.gz | docker load
```

**3. Deploy with `deploy/`** — `docker-compose.yml` + `.env`, no repository,
no build context:

```bash
mkdir -p /opt/ai-harness && cd /opt/ai-harness
# copy deploy/docker-compose.yml and deploy/.env.example → .env
chmod 600 .env
docker compose up -d && docker compose ps
```

`.env` needs `OPENCHAMBER_UI_PASSWORD`, `HARNESS_PII_TOKEN_KEY`,
`HARNESS_PII_RESTORE_SECRET`, the two image references
(`HARNESS_IMAGE` / `HARNESS_PII_IMAGE`), and absolute state paths. Upgrades
are `docker compose pull && docker compose up -d` with new versioned
references; state, secrets and the PII vault survive.

Full details, health checks, rollback and troubleshooting:
[`deploy/README.md`](deploy/README.md).

## Releases

The stack version lives in `VERSION` and is baked into the image as the
`org.opencontainers.image.version` OCI label and `/opt/harness/VERSION`.
The Compose image tag defaults to the same version
(`ai-harness:${HARNESS_IMAGE_TAG:-<version>}`). `./scripts/verify-stack.sh`
fails when these pins drift apart.

To cut a release:

```bash
./scripts/release.sh 0.0.2
```

It bumps `VERSION` and every default pinned to it (`Dockerfile`,
`docker-compose.pii.yml`, `.env.example`, `README.md` — never your gitignored
local `docker-compose.yml`), rebuilds the image
(without restarting the running stack), runs the isolated
`./scripts/verify-stack.sh`, then commits and tags `v0.0.2` (after asking,
unless `--yes`). Flags: `--skip-verify` (pins + commit + tag only),
`--push` (push the commit and tag to origin). Safe to run anytime, even
mid-session.

## Repository layout

```
.
├── Dockerfile                  # node 24 + opencode + openchamber + oh-my-opencode-slim
├── docker-compose.pii.yml      # tracked example: full stack (harness + pii-analyzer)
├── docker-compose.yml          # local working copy (gitignored; cp from the example)
├── docker-compose.verify.yml   # isolated acceptance-test overlay (no ports, scratch state)
├── .env.example                # ports, paths, UID/GID, pinned versions (incl. BUILD_YQ_VERSION)
├── deploy/                     # PRODUCTION deployment: image-only compose + .env schema + guide
├── docker/pii-analyzer.Dockerfile  # Presidio sidecar image (pinned source + lg NER)
├── docker/pii-recognizers.yaml     # sidecar recognizer registry (patterns + internal IDs)
├── scripts/docker-entrypoint.sh
├── scripts/verify-stack.sh     # acceptance gate (isolated by default, --live for primary)
├── scripts/build-images.sh     # build/push both production images (versioned tags, multi-arch)
├── scripts/release.sh          # cut a release: bump pins, build, verify, commit, tag
├── scripts/bump-pin.sh         # bump one tool pin across every surface, then check
├── seed/project-preset.json    # seed presets (default: my-preset-glm-skills) merged into the image seed
├── seed/skills/                # preset skills preinstalled to the user level in the image seed
├── seed/pii-plugin/            # harness-pii plugin: tokenise request copy, restore output, vault, /restore
├── extensions/preset-switcher/ # Preset Switcher rail panel (see its README)
├── extensions/pii-restore/     # token restore-view rail panel
├── extensions/pii-audit/       # read-only audit-log rail panel (see extensions/codemap.md)
├── .opencode/skills/             # project skills for working on this repo (dev-only, not baked into the image)
├── data/home/                  # created on first run (gitignored)
└── workspace/                  # default work directory (gitignored)
```

Production hosts need only `deploy/docker-compose.yml` and `deploy/.env`; see
[Production deployment](#production-deployment).
