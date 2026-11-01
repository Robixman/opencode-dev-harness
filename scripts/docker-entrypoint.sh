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

# --- 3b. small model default (session titles + background tasks) -----------
# HARNESS_SMALL_MODEL/HARNESS_SMALL_MODEL_VARIANT (compose/.env) pin the model
# OpenChamber + OpenCode use for session titles. Without them OpenChamber falls
# back to a tier scan of the session provider (flash-lite > flash > luna >
# haiku), which is where `gpt-6-luna` came from. Enforced on every start, so
# editing .env + `docker compose up -d` applies without a rebuild. To manage
# the small model from the UI instead, leave HARNESS_SMALL_MODEL empty.
if [ -n "${HARNESS_SMALL_MODEL:-}" ]; then
  case "$HARNESS_SMALL_MODEL" in
    */*)
      SMALL_PROVIDER="${HARNESS_SMALL_MODEL%%/*}"
      SMALL_NAME="${HARNESS_SMALL_MODEL#*/}"
      SMALL_VARIANT="${HARNESS_SMALL_MODEL_VARIANT:-low}"
      if [ -f "$CONFIG_DIR/opencode.json" ] && command -v jq >/dev/null 2>&1; then
        if jq --arg provider "$SMALL_PROVIDER" --arg model "$SMALL_NAME" \
             --arg variant "$SMALL_VARIANT" \
             '.agents.title.model = {providerID: $provider, model: $model, variant: $variant}' \
             "$CONFIG_DIR/opencode.json" >"$CONFIG_DIR/.opencode.json.tmp" 2>/dev/null; then
          mv "$CONFIG_DIR/.opencode.json.tmp" "$CONFIG_DIR/opencode.json"
          log "small model: OpenCode title agent -> $HARNESS_SMALL_MODEL ($SMALL_VARIANT)"
        else
          log "warning: could not pin title model in opencode.json; leaving it alone"
          rm -f "$CONFIG_DIR/.opencode.json.tmp"
        fi
      fi
      if command -v jq >/dev/null 2>&1; then
        SMALL_SETTINGS="$OPENCHAMBER_DATA_DIR/settings.json"
        if [ ! -f "$SMALL_SETTINGS" ]; then
          if jq -n --arg m "$HARNESS_SMALL_MODEL" --arg v "$SMALL_VARIANT" \
               '{smallModelUseDefault: false, smallModelOverride: $m, smallModelVariant: $v}' \
               >"$SMALL_SETTINGS" 2>/dev/null; then
            chmod 600 "$SMALL_SETTINGS" 2>/dev/null || true
            log "small model: created OpenChamber settings override -> $HARNESS_SMALL_MODEL ($SMALL_VARIANT)"
          else
            log "warning: could not create OpenChamber small-model settings"
          fi
        elif jq --arg m "$HARNESS_SMALL_MODEL" --arg v "$SMALL_VARIANT" \
               '.smallModelUseDefault = false | .smallModelOverride = $m | .smallModelVariant = $v' \
               "$SMALL_SETTINGS" >"$SMALL_SETTINGS.tmp" 2>/dev/null; then
          mv "$SMALL_SETTINGS.tmp" "$SMALL_SETTINGS"
          log "small model: OpenChamber override -> $HARNESS_SMALL_MODEL ($SMALL_VARIANT)"
        else
          log "warning: could not update OpenChamber small-model settings; leaving them alone"
          rm -f "$SMALL_SETTINGS.tmp"
        fi
        unset SMALL_SETTINGS
      fi
      unset SMALL_PROVIDER SMALL_NAME SMALL_VARIANT
      ;;
    *)
      log "warning: HARNESS_SMALL_MODEL='$HARNESS_SMALL_MODEL' has no provider prefix; leaving small-model defaults alone"
      ;;
  esac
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

# --- 4b. background GitHub HTTPS credential auto-bind ---------------------
# Fail-open helper: the OpenChamber server writes the per-repo credential
# helper into .git/config only through its transport-binding API, so after
# startup this job asks the local server to bind the workspace repos once the
# user has connected GitHub in the UI. It never blocks the main flow.
git_autobind_log() { printf '[harness][git-autobind] %s\n' "$*"; }

git_autobind_main() {
  if [ -z "${OPENCHAMBER_UI_PASSWORD:-}" ]; then
    git_autobind_log "OPENCHAMBER_UI_PASSWORD is empty; skipping GitHub auto-bind"
    return 0
  fi
  if [ ! -d "$WORKSPACE_DIR" ]; then
    git_autobind_log "workspace $WORKSPACE_DIR is missing; skipping GitHub auto-bind"
    return 0
  fi
  if ! command -v curl >/dev/null 2>&1 \
     || ! command -v jq >/dev/null 2>&1 \
     || ! command -v git >/dev/null 2>&1; then
    git_autobind_log "curl/jq/git unavailable; skipping GitHub auto-bind"
    return 0
  fi

  base="http://127.0.0.1:${OPENCHAMBER_PORT:-3000}"

  healthy=0
  tries=0
  while [ "$tries" -lt 60 ]; do
    if curl -fsS --max-time 2 "$base/health" 2>/dev/null | grep -qi 'ok'; then
      healthy=1
      break
    fi
    tries=$((tries + 1))
    sleep 2
  done
  if [ "$healthy" != "1" ]; then
    git_autobind_log "server not healthy after 120s; skipping GitHub auto-bind"
    return 0
  fi

  cookie_jar=$(mktemp "${TMPDIR:-/tmp}/oc-git-autobind.XXXXXX") || {
    git_autobind_log "could not create cookie jar; skipping GitHub auto-bind"
    return 0
  }
  chmod 600 "$cookie_jar" 2>/dev/null || true
  trap 'rm -f "$cookie_jar"' 0 1 2 15

  login_json=$(jq -n --arg password "$OPENCHAMBER_UI_PASSWORD" '{password:$password}' 2>/dev/null) || login_json=""
  if [ -z "$login_json" ] \
     || ! printf '%s' "$login_json" | curl -fsS --max-time 10 -c "$cookie_jar" \
          -H 'Content-Type: application/json' --data-binary @- \
          "$base/auth/session" >/dev/null 2>&1; then
    git_autobind_log "UI login failed; assign the GitHub identity in the Git panel"
    return 0
  fi

  for dir in "$WORKSPACE_DIR" "$WORKSPACE_DIR"/*; do
    [ -d "$dir" ] || continue
    git -C "$dir" rev-parse --git-dir >/dev/null 2>&1 || continue
    origin_url=$(git -C "$dir" remote get-url origin 2>/dev/null || true)
    printf '%s' "$origin_url" | grep -qi 'github\.com' || continue
    if git -C "$dir" config --local --get-all credential.helper 2>/dev/null \
       | grep -q 'git-credential-openchamber'; then
      continue
    fi

    binding_json=$(curl -fsS --max-time 10 -b "$cookie_jar" --get \
      --data-urlencode "directory=$dir" \
      "$base/api/source-control/binding" 2>/dev/null) || binding_json=""
    if [ -z "$binding_json" ]; then
      git_autobind_log "$dir: binding lookup failed; assign the GitHub identity in the Git panel"
      continue
    fi

    if printf '%s' "$binding_json" | jq -e \
      '(.binding.remotes // [])[]? | select(.name == "origin") | select(.mode == "managed" and .readiness == "ready")' \
      >/dev/null 2>&1; then
      continue
    fi

    accounts_json=$(curl -fsS --max-time 10 -b "$cookie_jar" \
      "$base/api/source-control/github/auth/accounts?instance=github.com" 2>/dev/null) || accounts_json=""
    account_id=$(printf '%s' "$accounts_json" | jq -r \
      '(.accounts // []) as $a | (($a | map(select(.status == "valid")) | .[0]) // $a[0] // {}) | (.credentialId // .accountId // empty)' \
      2>/dev/null || true)
    if [ -z "$account_id" ]; then
      git_autobind_log "no connected GitHub account yet; assign the GitHub identity in the Git panel"
      return 0
    fi
    account_label=$(printf '%s' "$accounts_json" | jq -r \
      '(.accounts // []) as $a | (($a | map(select(.status == "valid")) | .[0]) // $a[0] // {}) | (.login // .username // .accountId // "github")' \
      2>/dev/null || true)
    [ -n "$account_label" ] || account_label="$account_id"

    bound=0
    code=""
    attempt=1
    while [ "$attempt" -le 2 ]; do
      payload=$(printf '%s' "$binding_json" | jq -c \
        --arg directory "$dir" --arg accountId "$account_id" '
          .repository as $r
          | (($r.remotes // []) | map(select(.name == "origin")) | .[0]) as $o
          | if $o == null then empty else {
              directory: $directory,
              expectedRepositoryId: $r.repositoryId,
              expectedRevision: .revision,
              expectedConfigRevision: $r.configRevision,
              expectedFetchFingerprint: $o.fetch.fingerprint,
              expectedPushFingerprint: $o.push.fingerprint,
              remote: "origin",
              transport: "https",
              credentialAccount: {provider: "github", instance: "github.com", accountId: $accountId}
            } end' 2>/dev/null || true)
      if [ -z "$payload" ]; then
        break
      fi
      code=$(printf '%s' "$payload" | curl -sS --max-time 15 -o /dev/null \
        -w '%{http_code}' -b "$cookie_jar" -H 'Content-Type: application/json' \
        --data-binary @- "$base/api/source-control/binding/transport" \
        2>/dev/null) || code="000"
      case "$code" in
        2*)
          bound=1
          break
          ;;
        409)
          if [ "$attempt" -eq 1 ]; then
            binding_json=$(curl -fsS --max-time 10 -b "$cookie_jar" --get \
              --data-urlencode "directory=$dir" \
              "$base/api/source-control/binding" 2>/dev/null) || binding_json=""
            [ -n "$binding_json" ] || break
            attempt=$((attempt + 1))
            continue
          fi
          break
          ;;
        *)
          break
          ;;
      esac
    done

    if [ "$bound" = "1" ]; then
      git_autobind_log "$dir bound to $account_label"
    else
      git_autobind_log "$dir: bind failed (HTTP ${code:-none}); assign the GitHub identity in the Git panel"
    fi
  done

  return 0
}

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

# Fail-open: bind HTTPS GitHub remotes in the background so `git push` works
# from any shell once the user connects GitHub in the UI.
( git_autobind_main ) &

exec openchamber serve --host "$OPENCHAMBER_HOST" --port "$OPENCHAMBER_PORT" --foreground
