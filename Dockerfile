# syntax=docker/dockerfile:1.7

# AI harness image: OpenCode + OpenChamber + oh-my-opencode-slim, ready for
# docker compose. See README.md for usage, persistence layout and operations.

FROM node:24-bookworm-slim

# BUILD_ marks an argument consumed only at build time: changing it has no
# effect until the image is rebuilt. ARGs without the prefix
# (OMO_SLIM_PRESET, HARNESS_SMALL_MODEL*) are also runtime env vars applied by
# the entrypoint on every start.
ARG BUILD_OPENCODE_VERSION=2.4.2
ARG BUILD_OPENCHAMBER_VERSION=2.8.1
ARG BUILD_OMO_SLIM_VERSION=3.0.8
# Chisle: always-on terse/YAGNI ruleset + skills + OpenCode v2 tool-output
# compression plugin (native `Plugin.define` entrypoint, shipped upstream in
# 3.12.0). Installed into the seed at build time; the entrypoint re-runs the
# pinned installer on every start to refresh existing homes.
ARG BUILD_CHISLE_VERSION=3.14.2
ARG OMO_SLIM_PRESET=my-preset-glm-skills
ARG BUILD_BUN_VERSION=1.4.4
# mikefarah/yq: pinned single-binary YAML processor (jq-style syntax). The
# Debian `yq` apt package is a different implementation (kislyuk/yq) with
# incompatible syntax; this image ships the Go binary instead. The sha256
# values below are the upstream release checksums for v4.54.3 (the release's
# multi-hash `checksums` file is ambiguous to parse, so they are hardcoded;
# they are deliberately not build args, and any mismatch fails the build).
ARG BUILD_YQ_VERSION=4.54.3
# Stack version: keep the default in sync with the VERSION file. Baked into
# the image as an OCI label and /opt/harness/VERSION.
ARG BUILD_HARNESS_VERSION=0.1.1
# Default small model baked into the seed config (session titles + background
# tasks). Without it OpenChamber tier-scans the session provider, which is
# where `gpt-6-luna` came from. Runtime `HARNESS_SMALL_MODEL*` env vars
# (compose) can still override this per start via the entrypoint.
ARG HARNESS_SMALL_MODEL=opencode-go/muse-spark-1.3-contributor
ARG HARNESS_SMALL_MODEL_VARIANT=low

LABEL org.opencontainers.image.title="ai-harness" \
      org.opencontainers.image.description="OpenCode + OpenChamber + oh-my-opencode-slim in one container" \
      org.opencontainers.image.version="${BUILD_HARNESS_VERSION}"

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

# Runtime tooling. No C toolchain: the npm packages below ship prebuilt
# native bindings (node-pty, sherpa-onnx). Add build-essential yourself if a
# project inside the harness needs to compile native modules.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bash \
      ca-certificates \
      curl \
      git \
      jq \
      less \
      nano \
      openssh-client \
      passwd \
      procps \
      python3 \
      ripgrep \
      tzdata \
      unzip \
      util-linux \
      xz-utils \
 && rm -rf /var/lib/apt/lists/*

# mikefarah/yq: pinned single-binary YAML processor, checksum-verified against
# the hardcoded values above.
RUN set -eu \
 && case "$(uname -m)" in \
      x86_64) yq_arch=amd64;  yq_sha256=129534601871538efe0ba4c5e62a34fb1d5f469bcb975c4fddeb467d82974973;; \
      aarch64) yq_arch=arm64; yq_sha256=89f69310b61b68d1245065a1241d1fc843f7a36cd6103ffd77ad987613bd1b67;; \
      *) echo "unsupported architecture: $(uname -m)" >&2; exit 1;; \
    esac \
 && curl -fsSL -o "/tmp/yq_linux_${yq_arch}" \
      "https://github.com/mikefarah/yq/releases/download/v${BUILD_YQ_VERSION}/yq_linux_${yq_arch}" \
 && echo "${yq_sha256}  /tmp/yq_linux_${yq_arch}" | sha256sum -c - \
 && install -m 755 "/tmp/yq_linux_${yq_arch}" /usr/local/bin/yq \
 && yq --version \
 && rm -f "/tmp/yq_linux_${yq_arch}"

# Unprivileged runtime user. UID/GID default to 1000 and can be matched to the
# host user at runtime with PUID/PGID.
RUN userdel -r node >/dev/null 2>&1 || true \
 && groupdel node >/dev/null 2>&1 || true \
 && groupadd --gid 1000 harness \
 && useradd --uid 1000 --gid 1000 --create-home --home-dir /home/harness --shell /bin/bash harness

# CLI packages, pinned by build arg so updates are deliberate.
# Bun is included because the oh-my-opencode-slim docs and OpenChamber's
# project runtime use `bun`/`bunx`; OpenCode itself embeds its own runtime.
# Size note: @opencode/cli and @ast-grep ship one native binary per platform
# as optionalDependencies. npm installs every linux-x64 variant (it cannot
# tell glibc/musl or baseline apart), so the tail of the install step removes
# the variants this image never executes. Safe to re-run after version bumps:
# rm -rf ignores names that no longer exist, and the build-time smoke tests
# below fail the build if pruning ever removes a live binary.
RUN npm install --global --no-fund --no-audit \
      "bun@${BUILD_BUN_VERSION}" \
      "@opencode/cli@${BUILD_OPENCODE_VERSION}" \
      "@openchamber/web@${BUILD_OPENCHAMBER_VERSION}" \
      "oh-my-opencode-slim@${BUILD_OMO_SLIM_VERSION}" \
      "chisle@${BUILD_CHISLE_VERSION}" \
 && npm cache clean --force \
 && rm -rf /root/.npm /tmp/* /var/tmp/* \
 && rm -rf /usr/local/lib/node_modules/@opencode/cli/node_modules/@opencode/cli-linux-x64-baseline \
          /usr/local/lib/node_modules/@opencode/cli/node_modules/@opencode/cli-linux-x64-musl \
          /usr/local/lib/node_modules/@opencode/cli/node_modules/@opencode/cli-linux-x64-baseline-musl \
 && ln -f /usr/local/lib/node_modules/oh-my-opencode-slim/node_modules/@ast-grep/cli-linux-x64-gnu/ast-grep \
          /usr/local/lib/node_modules/oh-my-opencode-slim/node_modules/@ast-grep/cli/ast-grep \
 && ln -f /usr/local/lib/node_modules/oh-my-opencode-slim/node_modules/@ast-grep/cli-linux-x64-gnu/sg \
          /usr/local/lib/node_modules/oh-my-opencode-slim/node_modules/@ast-grep/cli/sg \
 && opencode --version \
 && node -e "require('/usr/local/lib/node_modules/@openchamber/web/node_modules/yaml/dist/index.js')" \
 && /usr/local/lib/node_modules/oh-my-opencode-slim/node_modules/@ast-grep/cli/ast-grep --version

# OpenChamber UI self-update support: the in-app update route re-runs
# `npm install -g @openchamber/web@<version>` as the unprivileged harness
# user (output discarded, detached), so npm needs harness-writable global
# directories. Scoped to exactly what that install touches: npm's global
# root (staging dirs), the bin dir it relinks, and the @openchamber scope
# tree. Every other CLI stays root-owned. Without this the UI update dies
# on EACCES with no log anywhere and the dialog just waits forever.
RUN chown harness:harness /usr/local/lib/node_modules /usr/local/bin \
 && chown -R harness:harness /usr/local/lib/node_modules/@openchamber

# Generate the oh-my-opencode-slim starter config at build time. The entrypoint
# copies it into a fresh config volume and never overwrites existing files.
# A throwaway HOME keeps the runtime home clean during the build.
# The installer only ships its built-in presets (openai, opencode-go): a custom
# OMO_SLIM_PRESET such as my-preset-glm-skills is installed via the openai
# base, then merged in from the seed preset file below — the merge copies every
# preset the file defines (currently default-go + my-preset-glm-skills) and
# selects the requested OMO_SLIM_PRESET, which must be defined in that file. The file lives in seed/ (not
# .opencode/) on purpose: it is image content, not this repo's own agent
# config. Project skills under .opencode/skills are dev-only and never baked
# into the image; the seed/skills/ presets' skill dependencies ARE image
# content and preinstall to the user level (see below).
COPY seed/project-preset.json /opt/harness/project-preset.json
COPY seed/skills/ /opt/harness/seed/skills/
RUN mkdir -p /opt/harness/seed/opencode /opt/harness/install-home \
 && case "${OMO_SLIM_PRESET}" in \
      openai|opencode-go) INSTALL_PRESET="${OMO_SLIM_PRESET}";; \
      *) INSTALL_PRESET=openai;; \
    esac \
 && HOME=/opt/harness/install-home \
    OPENCODE_CONFIG_DIR=/opt/harness/seed/opencode \
    oh-my-opencode-slim install --no-tui --preset="${INSTALL_PRESET}" \
 && if [ "${OMO_SLIM_PRESET}" != "${INSTALL_PRESET}" ]; then \
      if jq -e --arg n "${OMO_SLIM_PRESET}" --slurpfile p /opt/harness/project-preset.json \
           '($p[0].presets // {}) | has($n)' /opt/harness/project-preset.json >/dev/null 2>&1; then \
        jq --slurpfile p /opt/harness/project-preset.json --arg sel "${OMO_SLIM_PRESET}" \
          '.presets += $p[0].presets | .preset = $sel' \
          /opt/harness/seed/opencode/oh-my-opencode-slim.json >/tmp/seed-slim.json \
        && mv /tmp/seed-slim.json /opt/harness/seed/opencode/oh-my-opencode-slim.json; \
      else \
        echo "WARNING: unsupported OMO_SLIM_PRESET=${OMO_SLIM_PRESET}; seed keeps ${INSTALL_PRESET}" >&2; \
      fi; \
    fi \
 && for _seed_cfg in /opt/harness/seed/opencode/opencode.json /opt/harness/seed/opencode/opencode.jsonc; do \
       if [ -f "$_seed_cfg" ]; then \
       SMALL_PROVIDER="${HARNESS_SMALL_MODEL%%/*}"; SMALL_NAME="${HARNESS_SMALL_MODEL#*/}"; \
      jq --arg provider "$SMALL_PROVIDER" --arg model "$SMALL_NAME" --arg variant "$HARNESS_SMALL_MODEL_VARIANT" \
         --arg omo /usr/local/lib/node_modules/oh-my-opencode-slim \
         '.autoupdate = false | .agents.title.model = {providerID: $provider, model: $model, variant: $variant} | (if has("plugin") then .plugin |= map(if . == "oh-my-opencode-slim" then $omo else . end) else . end) | (if has("plugins") then .plugins |= map(if . == "oh-my-opencode-slim" then $omo elif (type == "object" and .package == "oh-my-opencode-slim") then (.package = $omo) else . end) else . end)' \
            "$_seed_cfg" >/tmp/seed-opencode.json \
         && mv /tmp/seed-opencode.json "$_seed_cfg"; \
       fi; \
     done; unset _seed_cfg \
 && cp -a /opt/harness/seed/skills/. /opt/harness/seed/opencode/skills/ \
 && HOME=/opt/harness/install-home \
    OPENCODE_CONFIG_DIR=/opt/harness/seed/opencode \
    CHISLE_STATE_DIR=/opt/harness/install-home/.local/state/chisle \
    chisle --only opencode \
 && rm -rf /opt/harness/install-home /opt/harness/seed/opencode/*.bak /opt/harness/seed/opencode/.*write-lock \
 && chown -R harness:harness /opt/harness

ENV HOME=/home/harness

COPY scripts/docker-entrypoint.sh /usr/local/bin/harness-entrypoint
RUN chmod 755 /usr/local/bin/harness-entrypoint \
 && echo "${BUILD_HARNESS_VERSION}" > /opt/harness/VERSION \
 && chown harness:harness /opt/harness/VERSION

# Preset-switcher OpenChamber extension (rail panel). Copied last so edits to
# the extension sources only invalidate this layer, never the CLI install or
# seed layers above. The entrypoint folder-installs it from this exact path on
# every start, so an image update refreshes the extension in place.
COPY --chown=harness:harness extensions/preset-switcher /opt/harness/extensions/preset-switcher
COPY --chown=harness:harness extensions/pii-restore /opt/harness/extensions/pii-restore
COPY --chown=harness:harness extensions/pii-audit /opt/harness/extensions/pii-audit
COPY --chown=harness:harness seed/pii-plugin /opt/harness/pii-plugin

# OPENCODE_CONFIG_DIR is intentionally not set: OpenCode would treat it as an
# extra config directory on top of ~/.config/opencode. That path is the global
# config dir, so leaving it unset avoids loading the same files twice.
ENV OPENCHAMBER_DATA_DIR=/home/harness/.config/openchamber \
    OPENCHAMBER_HOST=0.0.0.0 \
    OPENCODE_EXPERIMENTAL_BACKGROUND_SUBAGENTS=true \
    OPENCODE_ENABLE_EXA=1 \
    CHISLE_STATE_DIR=/home/harness/.local/state/chisle

WORKDIR /workspace
EXPOSE 3000

ENTRYPOINT ["/usr/local/bin/harness-entrypoint"]
