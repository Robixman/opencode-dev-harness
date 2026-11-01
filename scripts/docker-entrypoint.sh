#!/bin/sh
# Entry point for the AI harness container.
#
# Responsibilities:
#   1. match the runtime user to PUID/PGID and repair ownership of the data dir
#   2. drop root privileges
#   3. seed OpenCode/oh-my-opencode-slim config on first run (never overwrite)
#   4. create a git identity baseline and an SSH key if missing
#   5. start OpenChamber in the foreground (it manages the OpenCode server)

set -eu

APP_USER="harness"
APP_HOME="/home/harness"
PUID="${PUID:-1000}"
PGID="${PGID:-1000}"
WORKSPACE_DIR="${HARNESS_WORKSPACE_DIR:-/workspace}"
SEED_DIR="/opt/harness/seed/opencode"

log() { printf '[harness] %s\n' "$*"; }

# --- 1/2. ownership + privilege drop --------------------------------------
if [ "$(id -u)" = "0" ]; then
  if [ "$PUID" = "0" ]; then
    log "PUID=0 requested; continuing as root"
  else
    if [ "$(id -g "$APP_USER")" != "$PGID" ]; then
      groupmod --gid "$PGID" "$APP_USER"
    fi
    if [ "$(id -u "$APP_USER")" != "$PUID" ]; then
      usermod --uid "$PUID" --gid "$PGID" "$APP_USER"
    fi

    owner_marker="$APP_HOME/.harness-owner"
    wanted="$PUID:$PGID"
    if [ "$(stat -c '%u' "$APP_HOME" 2>/dev/null || echo 0)" != "$PUID" ] \
       || [ "$(cat "$owner_marker" 2>/dev/null || true)" != "$wanted" ]; then
      log "adjusting ownership of $APP_HOME to $wanted"
      chown -R "$PUID:$PGID" "$APP_HOME"
    fi
    printf '%s' "$wanted" >"$owner_marker"
    chown "$PUID:$PGID" "$owner_marker"

    if [ -d "$WORKSPACE_DIR" ] && [ "$(stat -c '%u' "$WORKSPACE_DIR")" = "0" ]; then
      log "taking ownership of root-owned workspace $WORKSPACE_DIR"
      chown "$PUID:$PGID" "$WORKSPACE_DIR"
    fi

    exec setpriv --reuid "$APP_USER" --regid "$APP_USER" --init-groups -- "$0" "$@"
  fi
fi

# Below this line the entrypoint runs as the unprivileged user.
export HOME="$APP_HOME"
# OpenCode uses ~/.config/opencode as its global config dir. Do not export
# OPENCODE_CONFIG_DIR: OpenCode treats that variable as an *additional* config
# directory, which would load the same files twice. It is only honored here as
# an install target if the operator sets it explicitly.
CONFIG_DIR="${OPENCODE_CONFIG_DIR:-$APP_HOME/.config/opencode}"
export OPENCHAMBER_DATA_DIR="${OPENCHAMBER_DATA_DIR:-$APP_HOME/.config/openchamber}"
export XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-$APP_HOME/.config}"
export XDG_DATA_HOME="${XDG_DATA_HOME:-$APP_HOME/.local/share}"
export XDG_STATE_HOME="${XDG_STATE_HOME:-$APP_HOME/.local/state}"
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-$APP_HOME/.cache}"
export PATH="$APP_HOME/.local/bin:$PATH"

mkdir -p \
  "$CONFIG_DIR" \
  "$OPENCHAMBER_DATA_DIR" \
  "$XDG_DATA_HOME/opencode" \
  "$XDG_STATE_HOME/opencode" \
  "$XDG_CACHE_HOME/opencode" \
  "$APP_HOME/.ssh"
chmod 700 "$APP_HOME/.ssh" 2>/dev/null || true

# --- 3. seed first-run configuration -------------------------------------
if [ -d "$SEED_DIR" ]; then
  log "seeding default configuration into $CONFIG_DIR"
  cp -a -n "$SEED_DIR"/. "$CONFIG_DIR"/ 2>/dev/null \
    || log "warning: some seed files could not be copied"
fi

# --- 4. git identity + SSH key -------------------------------------------
if [ ! -f "$APP_HOME/.gitconfig" ]; then
  cat >"$APP_HOME/.gitconfig" <<'GITCONFIG'
[init]
	defaultBranch = main
[core]
	editor = nano
[safe]
	directory = *
GITCONFIG
fi

# Optional commit identity, so agents can commit without failing on
# "Please tell me who you are". Set GIT_USER_NAME/GIT_USER_EMAIL in .env;
# anything configured in ~/.gitconfig already (or the UI) is left alone.
if [ -n "${GIT_USER_NAME:-}" ] && [ -n "${GIT_USER_EMAIL:-}" ]; then
  if [ -z "$(git config --global user.email 2>/dev/null || true)" ]; then
    git config --global user.name "$GIT_USER_NAME"
    git config --global user.email "$GIT_USER_EMAIL"
    log "configured git identity: $GIT_USER_NAME <$GIT_USER_EMAIL>"
  fi
fi

if [ ! -f "$APP_HOME/.ssh/id_ed25519" ]; then
  log "generating SSH key at $APP_HOME/.ssh/id_ed25519"
  ssh-keygen -t ed25519 -N '' -f "$APP_HOME/.ssh/id_ed25519" >/dev/null 2>&1 \
    || log "warning: ssh-keygen failed"
  chmod 600 "$APP_HOME/.ssh/id_ed25519" 2>/dev/null || true
fi
if [ -f "$APP_HOME/.ssh/id_ed25519.pub" ]; then
  log "SSH public key: $(cat "$APP_HOME/.ssh/id_ed25519.pub")"
fi

# --- 5. start -------------------------------------------------------------
if [ "$#" -gt 0 ]; then
  log "starting command: $*"
  exec "$@"
fi

OPENCHAMBER_HOST="${OPENCHAMBER_HOST:-0.0.0.0}"
OPENCHAMBER_PORT="${OPENCHAMBER_PORT:-3000}"
export OPENCHAMBER_HOST OPENCHAMBER_PORT

if [ -n "${OPENCHAMBER_UI_PASSWORD:-}" ]; then
  log "UI password authentication is enabled"
else
  log "warning: OPENCHAMBER_UI_PASSWORD is not set; anyone who can reach the port can use this container"
fi
log "starting OpenChamber on http://${OPENCHAMBER_HOST}:${OPENCHAMBER_PORT}"

exec openchamber serve --host "$OPENCHAMBER_HOST" --port "$OPENCHAMBER_PORT" --foreground
