# opencode-dev-harness/

## Responsibility

Packaging and operations repository for a single-container AI coding harness. It owns the **image definition**, **Compose service contract**, **environment schema**, and **acceptance verification** for a stack that bundles OpenCode (`@opencode/cli`), OpenChamber (`@openchamber/web`), the oh-my-opencode-slim orchestration plugin, and Bun. It contains no application code: its deliverables are an OCI image, a running container, and a persisted host-side state directory.

## Design

- **Pinned-version image build**: four build args (`OPENCODE_VERSION`, `OPENCHAMBER_VERSION`, `OMO_SLIM_VERSION`, `BUN_VERSION`) are installed globally with npm in one layer, so tool versions are coupled to the image and never self-update (`autoupdate = false` patched into the seed config with `jq`). The same layer deletes unused native-binary platform variants (npm installs every linux-x64 `@opencode/cli` build; only the glibc one is linked into `bin/`) and build-time smoke tests fail the build if pruning ever removes a live binary.
- **Seed vs. state separation**: the image generates a starter OpenCode/oh-my-opencode-slim config at build time into `/opt/harness/seed/opencode` under a throwaway `HOME`; the entrypoint copies it with `cp -a -n` into the bind-mounted home. Existing files are never overwritten.
- **Bind-mount state model**: no named volumes. `./data/home` → `/home/harness` and `./workspace` → `/workspace` carry all mutable state, making `down`/`up` and rebuilds non-destructive.
- **Privilege-drop entrypoint**: PID 1 starts as root only to reconcile UID/GID (`PUID`/`PGID`) and ownership, then re-execs itself via `setpriv` as the unprivileged `harness` user.
- **Fail-closed configuration**: Compose interpolation makes `OPENCHAMBER_UI_PASSWORD` mandatory (`:?`), and `OPENCHAMBER_CONFIG_DIR` is deliberately left unset to avoid OpenCode loading the same config directory twice (it treats the variable as an *additional* layer).
- **Pull-based health contract**: the container is healthy only when `http://127.0.0.1:3000/health` returns OK, which `verify-stack.sh` polls via `docker inspect` health status.

## Flow

1. **Build** (`Dockerfile`): `node:24-bookworm-slim` → apt runtime tooling → create `harness` user (UID/GID 1000) → `npm -g` install the four pinned packages → run `oh-my-opencode-slim install --no-tui --background-subagents=yes --preset=$OMO_SLIM_PRESET` into the seed dir and disable autoupdate → copy `scripts/docker-entrypoint.sh` to `/usr/local/bin/harness-entrypoint`.
2. **Start** (`docker-entrypoint.sh`): root phase normalizes group/user IDs, repairs `/home/harness` ownership using the `$APP_HOME/.harness-owner` marker, takes over a root-owned workspace, then `setpriv` re-exec. User phase exports `HOME`/XDG dirs, creates config/state/cache/SSH dirs, seeds missing config, writes a default `.gitconfig` (`safe.directory = *`), optionally sets git identity from `GIT_USER_NAME`/`GIT_USER_EMAIL`, generates an ed25519 key, and finally `exec openchamber serve --host $OPENCHAMBER_HOST --port $OPENCHAMBER_PORT --foreground`.
3. **Runtime**: OpenChamber supervises `opencode serve` on `127.0.0.1:4096`; only port `3000` is published. Compose healthcheck polls `/health` every 30s.
4. **Verify** (`scripts/verify-stack.sh`): require `.env` → `compose config -q` → `up -d` → wait for `healthy` (90 × 2s) → print tool versions and assert seed files exist → write `/home/harness/.harness-verify` → `down` + `up` → assert the marker and config survived.
5. **Rebuild path**: edit pinned versions in `.env` → `docker compose up -d --build`; bind-mounted state is preserved because the entrypoint only fills gaps.

## Integration

- **`Dockerfile`** ↔ **`docker-compose.yml`**: every `ARG` has a matching `${VAR:-default}` build arg.
- **`docker-compose.yml`** ↔ **`.env`**: all host knobs (`HARNESS_PORT`, `HARNESS_DATA_DIR`, `HARNESS_WORKSPACE`, `PUID`, `PGID`, `HARNESS_IMAGE_TAG`, `HARNESS_CONTAINER_NAME`, `GIT_USER_*`, `TZ`, `OPENCHAMBER_LAN_URL`) are interpolated; `.env.example` documents the schema.
- **`docker-entrypoint.sh`** ↔ image: reads the baked seed at `/opt/harness/seed/opencode`, the binaries installed globally by npm, and `HARNESS_WORKSPACE_DIR` from Compose.
- **`scripts/verify-stack.sh`** ↔ Compose: drives `docker compose` as its only interface, uses the `harness` service name and the healthcheck, and exits non-zero on any failed assertion (`set -eu`).
- **Consumers**: operators/agents entering the container via `docker compose exec --user harness harness <cmd>`; OpenChamber UI clients on `HARNESS_PORT`; external CI or humans invoking `scripts/verify-stack.sh` as the acceptance gate.
- **Out of scope but referenced**: `/workspace` project content, `./data/home` secrets (`auth.json`, `opencode.db`, SSH key), and the oh-my-opencode-slim config surface documented in `README.md`.

## Repository Directory Map

| Directory | Responsibility | Link |
|-----------|----------------|------|
| `./` (root) | Image definition, Compose service contract, environment schema, operator documentation | this file |
| `scripts/` | Container entrypoint (process supervision, privilege drop, first-run seeding) and post-build acceptance/persistence verification | [View Map](scripts/codemap.md) |

### Root Assets

| File | Role |
|---|---|
| `Dockerfile` | Builds the pinned image: Node 24 base, apt tooling, global npm CLIs, generated seed config, entrypoint wiring. |
| `docker-compose.yml` | Single `harness` service: build args, mandatory UI password, bind mounts, `host.docker.internal`, `/health` healthcheck. |
| `.env.example` | Documented schema for ports, paths, UID/GID, pins, git identity, optional LAN URL. |
| `README.md` | Operator guide: quick start, first-run provider auth, persistence table, operations, troubleshooting, security. |
| `.gitignore` / `.dockerignore` | Keep secrets (`.env`, `data/`, `workspace/`) out of git and the build context. |
