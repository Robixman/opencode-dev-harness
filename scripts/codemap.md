# scripts/

## Responsibility
Owns the container lifecycle contract of the harness: `docker-entrypoint.sh` is PID 1 — it reconciles the runtime UID/GID with the host, drops root, seeds first-run OpenCode/OpenChamber config, and hands off to `openchamber serve`. `verify-stack.sh` is the post-build acceptance gate that proves pinned tools run, seed config exists, and user state survives container recreation.

## Design
- **POSIX `sh` + `set -eu`** in both scripts: no bashisms, fail-fast on unset vars and non-zero commands; recovery paths are explicit (`2>/dev/null || true`, `|| log "warning: ..."`) so a degraded seed/SSH step never kills the entrypoint.
- **Privilege-drop cascade**: root → renumber `harness` user via `groupmod --gid`/`usermod --uid` → repair ownership → `exec setpriv --reuid harness --regid harness --init-groups -- "$0" "$@"`. The entrypoint re-execs *itself* as the unprivileged user, so phases 3–5 have a single code path regardless of start UID. `PUID=0` short-circuits to "continue as root".
- **Ownership marker idempotency**: `$APP_HOME/.harness-owner` stores `PUID:PGID`; `chown -R` of `/home/harness` runs only when the home dir's uid disagrees or the marker differs, avoiding a full recursive chown on every start. A root-owned `$HARNESS_WORKSPACE_DIR` is chowned non-recursively (mount-point only).
- **Non-destructive seeding**: `cp -a -n` from `/opt/harness/seed/opencode` never overwrites operator or agent edits; seeding repeats harmlessly each boot.
- **Conditional, non-clobbering identity**: `~/.gitconfig` written only if absent; `GIT_USER_NAME`/`GIT_USER_EMAIL` applied only when no global `user.email` exists; ed25519 key generated only if `id_ed25519` is missing.
- **`exec`-based handoff**: final `exec` (user command or `openchamber serve`) keeps the process as PID 1's replacement, so Docker signal semantics and exit codes propagate.
- **Verification as black-box compose driver**: `verify-stack.sh` never inspects internals — it drives `docker compose` and asserts via `compose exec --user harness`, treating the container as an opaque service.

## Flow
`docker-entrypoint.sh`:
1. **Configure** — defaults `PUID`/`PGID`=1000, `HARNESS_WORKSPACE_DIR`=`/workspace`, `SEED_DIR=/opt/harness/seed/opencode`.
2. **Renumber & chown** (root only) — align group/user IDs to `PGID`/`PUID`, chown `$APP_HOME` if marker/uid mismatch, write/refresh `.harness-owner`, adopt root-owned workspace.
3. **Drop** — `setpriv` re-exec; from here `HOME=/home/harness`.
4. **Env + dirs** — `CONFIG_DIR=${OPENCODE_CONFIG_DIR:-$HOME/.config/opencode}` (deliberately *not* exported: OpenCode treats it as an extra config dir and would double-load); exports `OPENCHAMBER_DATA_DIR`, `XDG_CONFIG/DATA/STATE/CACHE_HOME`, prepends `~/.local/bin` to `PATH`; `mkdir -p` config/data/state/cache/`~/.ssh` (0700).
5. **Seed** — `cp -a -n` seed tree into `$CONFIG_DIR`.
6. **Git/SSH** — baseline `.gitconfig` (default branch `main`, `safe.directory=*`), optional commit identity, ed25519 key + public-key log.
7. **Start** — if `$# > 0`, `exec "$@"`; else `OPENCHAMBER_HOST` (0.0.0.0) / `OPENCHAMBER_PORT` (3000), warn when `OPENCHAMBER_UI_PASSWORD` unset, `exec openchamber serve --host … --port … --foreground`.

`verify-stack.sh` (restarts the stack; `SERVICE=harness`, `MARKER=/home/harness/.harness-verify`):
1. `cd` to repo root; require `.env` (else exit 1 with copy hint); `docker compose config -q`.
2. `compose up -d`; poll `wait_healthy` — `docker inspect` health status, 90 × 2 s (~3 min), drains last 60 log lines on timeout.
3. Assert tool versions as `--user harness`: `opencode`, `openchamber`, `bun`, `oh-my-opencode-slim` (via `node -p` on its global `package.json`).
4. Assert seed/state: `opencode.json` **or** `opencode.jsonc`, `oh-my-opencode-slim.json`, `~/.config/openchamber` dir.
5. Persistence: write `$MARKER`, `compose down` + `compose up -d`, `wait_healthy`, then assert marker plus config files survive → prints `ALL CHECKS PASSED`.

## Integration
- **Dockerfile** provides the binaries the entrypoint assumes (`openchamber`, `opencode`, `bun`, `oh-my-opencode-slim` under `/usr/local/lib/node_modules`) and the `/opt/harness/seed/opencode` tree; it wires `docker-entrypoint.sh` as `ENTRYPOINT`, making it PID 1 and the target of the self-`exec` re-entry.
- **docker-compose.yml** defines service `harness` with the healthcheck `wait_healthy` depends on, bind mounts `/home/harness` (and the workspace) so persistence claims hold, publishes host `HARNESS_PORT` to container port `3000` (the entrypoint's `OPENCHAMBER_PORT` default; Compose does not set it), and supplies `HARNESS_WORKSPACE_DIR=/workspace`, `OPENCHAMBER_HOST`, `OPENCHAMBER_DATA_DIR`, `PUID`, `PGID`.
- **.env** supplies `OPENCHAMBER_UI_PASSWORD` (mandatory via Compose `:?`), `HARNESS_PORT`, `HARNESS_DATA_DIR`, `HARNESS_WORKSPACE`, `PUID`, `PGID`, `HARNESS_IMAGE_TAG`, `GIT_USER_NAME`, `GIT_USER_EMAIL`, `TZ`, and the pinned versions; `verify-stack.sh` refuses to run without it, and an unset `OPENCHAMBER_UI_PASSWORD` (passed through) triggers the entrypoint's open-access warning.
- **Container paths** form the contract: `/home/harness` (persisted home, `HOME`), `/home/harness/.config/opencode` and `/home/harness/.config/openchamber` (seed + state asserted by verify), `~/.ssh`, `/workspace` (default workspace).
- **Consumers of exit codes**: Docker restarts on non-zero from `openchamber serve`; `verify-stack.sh` returns non-zero on missing `.env`, invalid compose config, unhealthy container, failed `exec` assertion, or lost marker — suitable for CI/`make verify`. Both scripts are invoked directly (entrypoint by Docker, verifier by the operator) and share no library code.
