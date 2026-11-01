# syntax=docker/dockerfile:1.7

# AI harness image: OpenCode + OpenChamber + oh-my-opencode-slim, ready for
# docker compose. See README.md for usage, persistence layout and operations.

FROM node:24-bookworm-slim

ARG OPENCODE_VERSION=2.2.5
ARG OPENCHAMBER_VERSION=2.5.3
ARG OMO_SLIM_VERSION=3.0.6
ARG OMO_SLIM_PRESET=openai
ARG BUN_VERSION=1.4.4

LABEL org.opencontainers.image.title="ai-harness" \
      org.opencontainers.image.description="OpenCode + OpenChamber + oh-my-opencode-slim in one container"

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

# Unprivileged runtime user. UID/GID default to 1000 and can be matched to the
# host user at runtime with PUID/PGID.
RUN userdel -r node >/dev/null 2>&1 || true \
 && groupdel node >/dev/null 2>&1 || true \
 && groupadd --gid 1000 harness \
 && useradd --uid 1000 --gid 1000 --create-home --home-dir /home/harness --shell /bin/bash harness

# CLI packages, pinned by build arg so updates are deliberate.
# Bun is included because the oh-my-opencode-slim docs and OpenChamber's
# project runtime use `bun`/`bunx`; OpenCode itself embeds its own runtime.
RUN npm install --global --no-fund --no-audit \
      "bun@${BUN_VERSION}" \
      "@opencode/cli@${OPENCODE_VERSION}" \
      "@openchamber/web@${OPENCHAMBER_VERSION}" \
      "oh-my-opencode-slim@${OMO_SLIM_VERSION}" \
 && npm cache clean --force

# Generate the oh-my-opencode-slim starter config at build time. The entrypoint
# copies it into a fresh config volume and never overwrites existing files.
# A throwaway HOME keeps the runtime home clean during the build.
RUN mkdir -p /opt/harness/seed/opencode /opt/harness/install-home \
 && HOME=/opt/harness/install-home \
    OPENCODE_CONFIG_DIR=/opt/harness/seed/opencode \
    oh-my-opencode-slim install --no-tui --background-subagents=yes --preset="${OMO_SLIM_PRESET}" \
 && if [ -f /opt/harness/seed/opencode/opencode.json ]; then \
      jq '.autoupdate = false' /opt/harness/seed/opencode/opencode.json >/tmp/seed-opencode.json \
      && mv /tmp/seed-opencode.json /opt/harness/seed/opencode/opencode.json; \
    fi \
 && rm -rf /opt/harness/install-home /opt/harness/seed/opencode/*.bak /opt/harness/seed/opencode/.*write-lock \
 && chown -R harness:harness /opt/harness

ENV HOME=/home/harness

COPY scripts/docker-entrypoint.sh /usr/local/bin/harness-entrypoint
RUN chmod 755 /usr/local/bin/harness-entrypoint

# OPENCODE_CONFIG_DIR is intentionally not set: OpenCode would treat it as an
# extra config directory on top of ~/.config/opencode. That path is the global
# config dir, so leaving it unset avoids loading the same files twice.
ENV OPENCHAMBER_DATA_DIR=/home/harness/.config/openchamber \
    OPENCHAMBER_HOST=0.0.0.0 \
    OPENCODE_EXPERIMENTAL_BACKGROUND_SUBAGENTS=true \
    OPENCODE_ENABLE_EXA=1

WORKDIR /workspace
EXPOSE 3000

ENTRYPOINT ["/usr/local/bin/harness-entrypoint"]
