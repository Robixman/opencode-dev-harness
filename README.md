# AI harness stack

Stack version: `0.0.1` (see `VERSION`).

A single Docker container that runs a complete OpenCode coding harness:

| Component | Version | Role |
|---|---|---|
| [OpenCode](https://opencode.ai) | `2.2.5` (`@opencode/cli`) | the coding agent / TUI / server |
| [OpenChamber](https://github.com/openchamber/openchamber) | `2.6.1` (`@openchamber/web`) | browser UI, sessions, terminals, project management |
| [oh-my-opencode-slim](https://github.com/alvinunreal/oh-my-opencode-slim) | `3.0.6` | multi-agent orchestration plugin (orchestrator + specialists) |
| [Bun](https://bun.sh) | `1.4.4` | `bun`/`bunx` for plugin tooling and project runtimes |

The image is built locally by Compose. Nothing is published. All state lives in
bind-mounted host directories, so `docker compose down` / `up`, image rebuilds
and version bumps never lose config, provider logins or sessions.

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
- ~2 GB free disk for the image, network access for the first build and for the
  first start (npm packages are fetched then)
- Linux host recommended. macOS/Windows work through Docker Desktop, but file
  ownership options (`PUID`/`PGID`) matter less there.

## Quick start

```bash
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
   `OMO_SLIM_PRESET` preset (`openai`, `opencode-go`, or the `default-go`
   seed preset in `seed/project-preset.json`); set `"preset"` to the one
   you want and rebuild. This checkout no longer ships a project-level
   preset, so local work on the harness itself uses the container default
   (orchestrator: Muse Spark 1.3, explorer: DeepSeek V4.1 Flash free + paid
   fallback, when `default-go` is selected). Inside a session you can
   also switch presets with `/preset <name>`. Restart the container after
   editing the file directly:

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
anytime, even mid-session. If you changed tool pins, rebuild the image first
(`docker compose build`); the check fails on a stale image. To point the
scratch state elsewhere: `HARNESS_VERIFY_DATA_DIR`,
`HARNESS_VERIFY_WORKSPACE` (kept after the run when customized).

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

# Wipe the harness entirely (keeps ./workspace)
docker compose down
rm -rf data/home
```

Updating the image keeps all state: the entrypoint only seeds missing files and
never rewrites `opencode.json`, `oh-my-opencode-slim.json`, `auth.json` or
sessions.

## Configuration notes

- **OpenCode config**: `./data/home/.config/opencode/opencode.json` (JSONC is
  also supported). The generated file lists `oh-my-opencode-slim` as a plugin,
  enables LSP and disables the CLI's self-update so versions stay tied to the
  image. Project-level config in `/workspace/.opencode/` is also picked up.
- **oh-my-opencode-slim config**:
  `./data/home/.config/opencode/oh-my-opencode-slim.json`. Background subagents
  and keyless websearch are enabled through container environment variables, so
  they work without shell startup files. The `default-go` seed preset
  (`seed/project-preset.json`) is merged into that container file at
  build time when `OMO_SLIM_PRESET=default-go`.
- **OpenChamber data**: `./data/home/.config/openchamber`. Moving it is not
  needed; it is inside the persisted home.
- **UI password**: change `OPENCHAMBER_UI_PASSWORD` in `.env`, then
  `docker compose up -d`. Sessions and config are unaffected.
- **UI port**: change `HARNESS_PORT` in `.env` and run `docker compose up -d`.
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
  or `default-go` from `seed/project-preset.json`)
  is baked into the image seed. On an existing
  install, switch presets from the **Preset Switcher** rail panel,
  with `/preset`, or by editing `oh-my-opencode-slim.json`.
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
- **Extra environment variables** (API tokens, proxies): add them under
  `services.harness.environment` in `docker-compose.yml`, or use OpenChamber's
  **Settings → General → Environment variables** so they persist in
  `environment.json` inside the data dir.
- **Preset Switcher panel**: the `extensions/preset-switcher` OpenChamber
  extension (rail panel, v1.6.1) lists every preset, shows per-seat
  model/effort/skills/MCPs, edits into a new preset via Save-as,
  deletes user presets, and applies with a managed-OpenCode reload.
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

## PII redaction (Plan-B sketch)

Model-provider-bound context is redacted; the OpenChamber UI keeps showing raw
text. A Presidio analyzer sidecar (`pii-analyzer`, internal-only port 3000)
detects spans; the no-build `seed/pii-plugin` replaces them in the
`session.context` request copy with deterministic `TYPE_+12hex` HMAC tokens
(one global `HARNESS_PII_TOKEN_KEY`). A second-chance `http.request` layer
tokenizes anything the primary seam missed — it never blocks. Mappings live in
an AES-256-GCM vault journal (`~/.local/share/pii-plugin/`, mode 0600);
`/restore` on loopback `:7331` (shared-secret header) backs the `pii-restore`
rail panel's restored view. `HARNESS_PII_MODE=enforce` (default, primary
fail-closed) / `shadow` (audit both seams, replace neither) / `off`.
Public IPs are blocked (`[IP_BLOCKED]`), private ranges allowlisted, URLs kept.
Synthetic fixtures only: `node scratch/pii-eval/eval.mjs`. Full image build +
live verify owed on a Docker host.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `permission denied` writing in `/workspace` | Set `PUID`/`PGID` to `id -u`/`id -g`, then `docker compose up -d`. If files are owned by another user, chown them on the host once. |
| Compose: `Set OPENCHAMBER_UI_PASSWORD in .env` | `cp .env.example .env` and set a password. |
| UI loads but sessions fail with "OpenCode is restarting" | Wait for the managed server; check `docker compose logs -f harness`. Usually a provider/model error or a first-start plugin fetch. |
| Agents fail: plugin not found | First start needs network to fetch `oh-my-opencode-slim` into `~/.cache/opencode`. Check connectivity, then `docker compose restart harness`. |
| `oh-my-opencode-slim` agents have unavailable models | Edit `oh-my-opencode-slim.json` (or `/preset`) after authenticating the provider listed in the preset. |
| TUI complains about no TTY | Use `docker compose exec --user harness harness opencode` from a real terminal, or use the terminal panel in OpenChamber. |
| Git says "dubious ownership" in the workspace | The image sets `safe.directory = *` in `~/.gitconfig`; if you replaced it, add that entry. |
| `git commit` fails: "Please tell me who you are" | Set `GIT_USER_NAME`/`GIT_USER_EMAIL` in `.env`, or run `git config --global user.name/user.email` in the container. |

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
`docker-compose.yml`, `.env.example`, `README.md`), rebuilds the image
(without restarting the running stack), runs the isolated
`./scripts/verify-stack.sh`, then commits and tags `v0.0.2` (after asking,
unless `--yes`). Flags: `--skip-verify` (pins + commit + tag only),
`--push` (push the commit and tag to origin). Safe to run anytime, even
mid-session.

## Repository layout

```
.
├── Dockerfile                  # node 24 + opencode + openchamber + oh-my-opencode-slim
├── docker-compose.yml          # single service, bind mounts, password requirement
├── docker-compose.verify.yml   # isolated acceptance-test overlay (no ports, scratch state)
├── .env.example                # ports, paths, UID/GID, pinned versions
├── scripts/docker-entrypoint.sh
├── scripts/verify-stack.sh     # acceptance gate (isolated by default, --live for primary)
├── scripts/release.sh          # cut a release: bump pins, build, verify, commit, tag
├── seed/project-preset.json    # default-go preset merged into the image seed
├── extensions/preset-switcher/ # Preset Switcher rail panel (see its README)
├── .opencode/skills/             # project skills for working on this repo (dev-only, not baked into the image)
├── data/home/                  # created on first run (gitignored)
└── workspace/                  # default work directory (gitignored)
```
