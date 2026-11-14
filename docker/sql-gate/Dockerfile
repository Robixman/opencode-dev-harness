# syntax=docker/dockerfile:1.7

# SQL gateway (hardened profile, plan P2 / R6): the ONLY component that holds
# database credentials. The harness container receives an alias list, never a
# DSN, and reaches this service on the Compose network only.
#
# No `bun install` and no lockfile: Bun runs the TypeScript sources directly and
# Bun.sql is built into the runtime, so the image is a Bun base plus three
# source trees. The engine is BAKED, not mounted — a hardened session must not
# be able to inject plugin sources (same rule as the harness image).
ARG BUILD_BUN_VERSION=1.4.4
FROM oven/bun:${BUILD_BUN_VERSION}-slim

# Fixed unprivileged identity. 10001 must own the audit directory: with a host
# bind mount Docker creates the directory as root, so the operator has to
# `chown 10001:10001` it (documented in docker-compose.harden.yml).
RUN groupadd --gid 10001 sqlgate \
 && useradd --uid 10001 --gid sqlgate --create-home --shell /usr/sbin/nologin sqlgate \
 && mkdir -p /app/state \
 && chown 10001:10001 /app/state

# Engine bake, keeping the repo's relative layout: src/service.ts imports
# ../pii-plugin/*.ts (the same convention as seed/sensitive-gate), so the
# pseudonyms minted here are byte-identical to sensitive_read's for the same
# HARNESS_PII_TOKEN_KEY + HARNESS_PII_SCOPE.
COPY --chown=10001:10001 seed/pii-plugin /app/pii-plugin
COPY --chown=10001:10001 seed/sensitive-gate /app/sensitive-gate
COPY --chown=10001:10001 docker/sql-gate/src /app/src

USER sqlgate
WORKDIR /app

# Internal only: docker-compose.harden.yml publishes no host port.
EXPOSE 3000

# No HEALTHCHECK here: compose owns the interval/retries for this profile.
ENTRYPOINT ["bun", "/app/src/service.ts"]
