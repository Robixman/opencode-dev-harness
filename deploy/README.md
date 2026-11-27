# Production deployment

The harness deploys from these three files alone — no repository checkout,
no build context, no source mounts. Everything it needs (OpenCode,
OpenChamber, the `harness-pii` plugin, the `pii-restore` panel, the seed
config) is baked into the images at build time.

```
deploy/
  docker-compose.yml   two services, image references only
  .env.example         full production schema (copy to .env)
  README.md            this file
```

## 1. Build the images (build host)

Run on a machine with the repository checkout and Docker:

```bash
./scripts/build-images.sh 0.0.1
```

That builds both images, tagged from `VERSION` by default:

| Image | Contents |
|---|---|
| `ai-harness:<version>` | OpenChamber + OpenCode + oh-my-opencode-slim + `harness-pii` plugin + `pii-restore` panel + seed config |
| `ai-harness-pii-analyzer:<version>` | Presidio analyzer sidecar (pattern recognizers + spaCy `en_core_web_lg` NER), detection only |

Both are **required**: the harness calls the sidecar over the Compose network
at `http://pii-analyzer:3000`. The sidecar has no published port.

Build options:

```bash
./scripts/build-images.sh 0.0.1 --no-cache          # cold rebuild
REGISTRY=ghcr.io/you ./scripts/build-images.sh 0.0.1 \
  --platforms linux/amd64,linux/arm64 --push        # multi-arch + push
```

Tool pins are build args (`BUILD_OPENCODE_VERSION`, `BUILD_OPENCHAMBER_VERSION`,
`BUILD_OMO_SLIM_VERSION`, `BUILD_CHISLE_VERSION`, `BUILD_BUN_VERSION`,
`BUILD_YQ_VERSION`,
`BUILD_HARNESS_VERSION`, `BUILD_PRESIDIO_REF`); `OMO_SLIM_PRESET`,
`HARNESS_SMALL_MODEL` and `HARNESS_SMALL_MODEL_VARIANT` stay unprefixed because
they are also runtime settings. For `build-images.sh`, set them
in the environment or in the **repo-root** `.env` (sourced by the script); note
that `deploy/.env` is runtime-only and is *not* read for builds. Explicit
environment variables override repo-root `.env`. `OMO_SLIM_PRESET` defaults to
`my-preset-glm-skills`, the production standard. Never build production images
from an uncommitted tree — tag what you commit.

## 2. Move the images to the target host

Either pull from a registry (references set in `.env`, below), or, on a host
without registry access:

```bash
# build host
docker save ai-harness:0.0.1 ai-harness-pii-analyzer:0.0.1 | gzip > harness-0.0.1.tar.gz
scp harness-0.0.1.tar.gz target:/tmp/

# target host
gunzip -c /tmp/harness-0.0.1.tar.gz | docker load
```

## 3. Configure and start

On the target host, copy `deploy/` (two files are enough: the compose file
and a filled-in `.env`):

```bash
mkdir -p /opt/ai-harness && cd /opt/ai-harness
# copy docker-compose.yml here, then:
cp .env.example .env
```

Edit `.env` (mode 0600 — it holds secrets):

- `OPENCHAMBER_UI_PASSWORD` — required, `openssl rand -base64 24`
- `OMO_SLIM_PRESET` — optional runtime pin: when set, the entrypoint re-applies
  this preset selection on every start (like `HARNESS_SMALL_MODEL`); leave it
  out to let the Preset Switcher panel own the selection
- `HARNESS_PII_TOKEN_KEY` — required in enforce mode, `openssl rand -hex 32`
- `HARNESS_PII_RESTORE_SECRET` — required in enforce mode, `openssl rand -hex 32`.
  The plugin also materialises this value at
  `~/.local/share/pii-plugin/restore.secret` (mode 0600) so the `pii-restore`
  panel's guest service can read it — OpenChamber strips non-allowlisted
  variables from guest-service environments, so it cannot arrive as an env var
- `HARNESS_IMAGE` / `HARNESS_PII_IMAGE` — the exact versioned references
  (`ghcr.io/you/ai-harness:0.0.1` and `...-pii-analyzer:0.0.1`, or the local
  names from `docker load`)
- `HARNESS_DATA_DIR` / `HARNESS_WORKSPACE` — absolute paths that survive
  upgrades/reboots

```bash
docker compose up -d
docker compose ps
docker compose logs -f harness
```

The UI is on `HARNESS_PORT` (default 3000). Do not expose that port to the
internet: use a VPN, SSH tunnel or a reverse proxy with TLS.

Keep the three secrets across upgrades — rotating `HARNESS_PII_TOKEN_KEY`
re-tokenises everything and old tokens stop resolving through `/restore`.

## 4. Upgrade / roll back

```bash
# set the new version in .env first (HARNESS_IMAGE / HARNESS_PII_IMAGE)
docker compose pull      # if the images come from a registry
docker compose up -d     # recreates containers, keeps bind-mounted state
```

Rollback is the same with the previous versioned references — state is
forward-compatible because the entrypoint only fills in missing config.

OpenChamber's in-app update also works inside the production container: it
installs the new version over the old one in the container's filesystem and a
watcher restarts the container onto it (`restart: unless-stopped`). That update
is lost on the next `pull` + `up -d` recreation — make it permanent by shipping
a new image with a bumped pin.

## Health and troubleshooting

```bash
docker compose ps                     # both containers should be running/healthy
docker compose exec harness \
  curl -fsS http://pii-analyzer:3000/health   # sidecar reachable from harness
```

- `harness` unhealthy: check `docker compose logs harness`; the entrypoint
  refuses to start in `enforce` mode without `HARNESS_PII_TOKEN_KEY` and
  `HARNESS_PII_RESTORE_SECRET` (fail-closed by design).
- Sessions error with "analyzer HTTP 400/500" or abort in enforce mode: the
  sidecar is down or misconfigured — `docker compose logs pii-analyzer`.
  Set `HARNESS_PII_MODE=shadow` to keep working while diagnosing (detections
  are audited, raw text is sent — only for a deliberate temporary window).
- The analyzer is memory-hungry (spaCy `en_core_web_lg`): ~2 GB limit is set
  in the compose file; give it time on a cold start (60 s start period).
- Settings → Providers says "Failed to load provider authentication methods":
  OpenCode answers `LocationNotFoundError` (HTTP 404) when the request names a
  directory that does not exist in the container. OpenChamber keeps the last
  working directory in browser `localStorage`, so a path from a previous host
  or a 1:1 mount survives `docker compose down -v`. Switch to `/workspace` in
  the UI, or clear `lastDirectory`/`homeDirectory` in DevTools → Application →
  Local Storage. Confirm with
  `curl -fsS -u opencode:$PW "http://127.0.0.1:$PORT/api/integration?location%5Bdirectory%5D=%2Fworkspace"`.
- Booting or opening Settings during a config reload shows the same toast:
  OpenChamber's API gate answers 404 while the managed OpenCode restarts. Wait
  for `Detected OpenCode port` in the log and reload the page.
- The image never resolves `oh-my-opencode-slim` through the registry: it
  registers the plugin by absolute path and boots from the bundled models.dev
  snapshot (`HARNESS_MODELS_FETCH=1` re-enables the live catalog fetch). A
  blocked, slow or proxied registry therefore cannot delay boot, and
  `npm ERR!`/registry errors at startup mean the config still has a bare plugin
  name — restart the container to re-apply the pin, or fix the entry by hand.
