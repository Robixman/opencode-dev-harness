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

Tool pins are build args (`OPENCODE_VERSION`, `OPENCHAMBER_VERSION`,
`OMO_SLIM_VERSION`, `OMO_SLIM_PRESET`, `BUN_VERSION`, `HARNESS_SMALL_MODEL`,
`HARNESS_SMALL_MODEL_VARIANT`, `PRESIDIO_REF`); set them in the environment
or `.env` before building. Never build production images from an uncommitted
tree — tag what you commit.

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
- `HARNESS_PII_TOKEN_KEY` — required in enforce mode, `openssl rand -hex 32`
- `HARNESS_PII_RESTORE_SECRET` — required in enforce mode, `openssl rand -hex 32`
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
