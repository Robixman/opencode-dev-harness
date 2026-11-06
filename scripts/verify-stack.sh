#!/bin/sh
# Post-build acceptance check for the harness.
#
# Verifies that the pinned tools run inside the container, that the starter
# config was seeded, and that state in the persisted home survives container
# recreation (docker compose down + up, bind mounts untouched).
#
# Runs against an ISOLATED stack by default (scratch state under
# ./data/verify, no published ports), so the running harness is never
# touched. Pass --live to verify the primary stack instead.
#
# NOTE: --live restarts the primary container. Run it when no session is in
# progress. The isolated mode is safe to run anytime.

set -eu
cd "$(dirname "$0")/.."

SERVICE="harness"
MARKER="/home/harness/.harness-verify"
VERIFY_PROJECT="harness-verify"
# Scratch state defaults to a fresh mktemp dir under $TMPDIR (/tmp), so a run
# never depends on ./data ownership and concurrent runs cannot collide.
# HARNESS_VERIFY_DATA_DIR / HARNESS_VERIFY_WORKSPACE override it (kept after
# the run when customized; the bare ./data/verify fallbacks below only apply
# when exactly one of them is set).
if [ -z "${HARNESS_VERIFY_DATA_DIR:-}" ] && [ -z "${HARNESS_VERIFY_WORKSPACE:-}" ]; then
  VERIFY_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/harness-verify.XXXXXX")"
  export HARNESS_VERIFY_DATA_DIR="$VERIFY_ROOT/home"
  export HARNESS_VERIFY_WORKSPACE="$VERIFY_ROOT/workspace"
  VERIFY_AUTO=1
else
  VERIFY_ROOT=""
  VERIFY_AUTO=0
fi
VERIFY_HOME="${HARNESS_VERIFY_DATA_DIR:-./data/verify/home}"
VERIFY_WORKSPACE="${HARNESS_VERIFY_WORKSPACE:-./data/verify/workspace}"
# The primary stack's project name (ai-harness unless the operator overrode
# it). Captured before the isolated branch exports its own value below.
LIVE_NAME="${HARNESS_PROJECT_NAME:-ai-harness}"

usage() {
  echo "Usage: ./scripts/verify-stack.sh [--live] [--yes]"
  echo "  (no flags)  verify an isolated stack (default; primary harness untouched)"
  echo "  --live      verify the primary stack (restarts it: sessions are interrupted)"
  echo "  --yes       skip the --live confirmation prompt (for CI)"
}

MODE="isolated"
YES=0
for arg in "$@"; do
  case "$arg" in
    -h|--help) usage; exit 0;;
    --live) MODE="live";;
    --yes) YES=1;;
    *) echo "unknown argument: $arg" >&2; usage >&2; exit 1;;
  esac
done

if [ "$MODE" = "live" ]; then
  compose() { docker compose "$@"; }
  echo "WARNING: --live verifies the PRIMARY stack; running sessions will be restarted." >&2
  if [ "$YES" -eq 0 ]; then
    printf 'Verify the live stack? [y/N] '
    read -r answer || answer=""
    case "$answer" in [yY]|[yY][eE][sS]) ;; *) echo "aborted"; exit 1;; esac
  fi
else
  # Separate project (name + container) and scratch mounts via the overlay,
  # so this can run beside the primary harness. HARNESS_PROJECT_NAME and -p
  # carry the same value: belt and suspenders against the top-level `name:`
  # in docker-compose.yml.
  export HARNESS_PROJECT_NAME="$VERIFY_PROJECT"
  compose() {
    docker compose -p "$VERIFY_PROJECT" \
      -f docker-compose.yml -f docker-compose.verify.yml "$@"
  }
fi

down_isolated() {
  compose down >/dev/null 2>&1 || true
}

if [ ! -f .env ]; then
  echo "missing .env; run: cp .env.example .env and set OPENCHAMBER_UI_PASSWORD" >&2
  exit 1
fi

compose config -q

if [ "$MODE" = "isolated" ]; then
  # Safety invariant: never operate on the live project from this mode.
  resolved="$(compose config 2>/dev/null | sed -n 's/^name: //p' | head -n 1)"
  if [ -z "$resolved" ] || [ "$resolved" = "$LIVE_NAME" ]; then
    echo "isolated stack resolved to the live project (name: ${resolved:-unknown}); aborting" >&2
    exit 1
  fi
  # Merge-tag semantics differ across Compose versions (v5 `!reset` silently
  # drops the replacement list). Fail loudly if the scratch mount is missing
  # instead of verifying an ephemeral container weeks later.
  compose config 2>/dev/null | grep -qF "$VERIFY_HOME" || {
    echo "isolated stack config does not mount the scratch home ($VERIFY_HOME); volume overlay did not merge — aborting" >&2
    exit 1
  }
  echo "== isolated verify stack (project: $resolved, scratch: $VERIFY_HOME + $VERIFY_WORKSPACE)"
  mkdir -p "$VERIFY_HOME" "$VERIFY_WORKSPACE" 2>/dev/null || {
    echo "cannot create scratch dirs ($VERIFY_HOME, $VERIFY_WORKSPACE)" >&2
    echo "hint: check ownership/permissions, or point elsewhere:" >&2
    echo "  HARNESS_VERIFY_DATA_DIR=/tmp/vhome HARNESS_VERIFY_WORKSPACE=/tmp/vws $0" >&2
    exit 1
  }
  # Always remove the scratch container on exit; scratch dirs are removed
  # below only after a passing run (kept on failure for inspection).
  trap down_isolated EXIT
fi

wait_healthy() {
  cid="$(compose ps -q "$SERVICE" 2>/dev/null || true)"
  if [ -z "$cid" ]; then
    echo "container is not running" >&2
    return 1
  fi
  i=0
  while [ "$i" -lt 90 ]; do
    status="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$cid" 2>/dev/null || echo unknown)"
    if [ "$status" = "healthy" ]; then
      return 0
    fi
    i=$((i + 1))
    sleep 2
  done
  echo "container did not become healthy (last status: $status)" >&2
  compose logs --tail 60 "$SERVICE" >&2 || true
  return 1
}

echo "== stack version"
test -f VERSION || { echo "missing VERSION file" >&2; exit 1; }
STACK_VERSION="$(cat VERSION)"
echo "stack version: $STACK_VERSION"
grep -q "^ARG HARNESS_VERSION=${STACK_VERSION}$" Dockerfile || {
  echo "Dockerfile HARNESS_VERSION default drifted from VERSION ($STACK_VERSION)" >&2; exit 1; }
grep -q "HARNESS_VERSION:-\?${STACK_VERSION}" docker-compose.yml || {
  echo "docker-compose.yml HARNESS_VERSION default drifted from VERSION ($STACK_VERSION)" >&2; exit 1; }
grep -q "^HARNESS_VERSION=${STACK_VERSION}$" .env.example || {
  echo ".env.example HARNESS_VERSION drifted from VERSION ($STACK_VERSION)" >&2; exit 1; }
echo "version pins consistent"

echo "== starting stack"
compose up -d
wait_healthy

echo "== tool versions inside the container"
compose exec -T --user harness "$SERVICE" sh -c '
  printf "harness stack:       %s\n" "$(cat /opt/harness/VERSION 2>/dev/null || echo MISSING-rebuild-the-image)"
  printf "opencode:            %s\n" "$(opencode --version)"
  printf "openchamber:         %s\n" "$(openchamber --version)"
  printf "bun:                 %s\n" "$(bun --version)"
  printf "oh-my-opencode-slim: %s\n" "$(node -p "require(\"/usr/local/lib/node_modules/oh-my-opencode-slim/package.json\").version")"
'

container_version="$(compose exec -T --user harness "$SERVICE" cat /opt/harness/VERSION 2>/dev/null || echo MISSING)"
if [ "$container_version" != "$STACK_VERSION" ]; then
  echo "container stack version ($container_version) != VERSION ($STACK_VERSION); rebuild: docker compose build" >&2
  exit 1
fi

echo "== seeded configuration"
compose exec -T --user harness "$SERVICE" sh -c '
  test -f "$HOME/.config/opencode/opencode.json" -o -f "$HOME/.config/opencode/opencode.jsonc"
  test -f "$HOME/.config/opencode/oh-my-opencode-slim.json"
  test -d "$HOME/.config/openchamber"
'
echo "config seed present"

echo "== PII plugin"
if ! grep -q "seed/pii-plugin" Dockerfile; then
  echo "Dockerfile does not copy seed/pii-plugin into the image" >&2
  exit 1
fi
compose exec -T --user harness "$SERVICE" sh -c '
  set -e
  for f in index.js package.json detect.js vault.js restore.js; do
    test -r "/opt/harness/pii-plugin/$f"
  done
  jq -e --arg pkg "/opt/harness/pii-plugin" \
    "[.plugins[]? | if type == \"string\" then . else .package end] | index(\$pkg)" \
    "$HOME/.config/opencode/opencode.json" >/dev/null
  jq -e --arg pkg "/opt/harness/pii-plugin" \
    "(.plugins[]? | select((type == \"object\") and (.package == \$pkg))) as \$p
     | (\$p.options.failClosed == true)
       and ((\$p.options.mode == \"enforce\") or (\$p.options.mode == \"audit\"))
       and ((\$p.options.vault.path | type) == \"string\")
       and ((\$p.options.vault.keyId | type) == \"string\" and (\$p.options.vault.keyId | length) > 0)" \
    "$HOME/.config/opencode/opencode.json" >/dev/null
  test -f "${XDG_STATE_HOME:-$HOME/.local/state}/harness/pii-plugin.ready"
'
# OpenCode boots each directory's instance (and its plugins) lazily on the
# first request, so warm /workspace through the loopback UI and poll the
# plugin inventory until harness.pii reports active. A "failed" state prints
# the loader error and fails fast; absence past the deadline means the config
# source dropped the entry.
pii_pw="$(sed -n 's/^OPENCHAMBER_UI_PASSWORD=//p' .env | tail -n 1)"
if [ -z "$pii_pw" ]; then
  echo "OPENCHAMBER_UI_PASSWORD is empty in .env; cannot warm the plugin" >&2
  exit 1
fi
compose exec -T -e OPENCHAMBER_UI_PASSWORD="$pii_pw" --user harness "$SERVICE" sh -c '
  jar="$(mktemp "${TMPDIR:-/tmp}/oc-pii-warm.XXXXXX")"
  chmod 600 "$jar"
  trap "rm -f $jar" 0 1 2 15
  login_json="$(jq -n --arg password "$OPENCHAMBER_UI_PASSWORD" "{password:$password}")"
  printf "%s" "$login_json" \
    | curl -fsS --max-time 10 -c "$jar" -H "Content-Type: application/json" \
      --data-binary @- http://127.0.0.1:3000/auth/session >/dev/null
  curl -fsS --max-time 15 -b "$jar" --get --data-urlencode "location[directory]=/workspace" \
    http://127.0.0.1:3000/api/location >/dev/null
  i=0
  while [ "$i" -lt 12 ]; do
    entry="$(curl -fsS --max-time 10 -b "$jar" --get --data-urlencode "location[directory]=/workspace" \
      http://127.0.0.1:3000/api/plugin 2>/dev/null \
      | jq -c --arg want harness.pii ".data[] | select(.id == $want)" 2>/dev/null || true)"
    status="$(printf "%s" "$entry" | jq -r "select(type == \"object\") | .state.status" 2>/dev/null || true)"
    if [ "$status" = "active" ]; then
      echo "plugin harness.pii active"
      exit 0
    fi
    if [ "$status" = "failed" ]; then
      echo "plugin harness.pii failed to load: $entry" >&2
      exit 1
    fi
    i=$((i + 1))
    sleep 5
  done
  echo "plugin harness.pii did not activate: ${entry:-absent from inventory}" >&2
  exit 1
'
# The heartbeat is written once the OpenCode server loads the plugin; give it
# a short grace period after the healthcheck goes green.
pii_tries=0
while [ "$pii_tries" -lt 30 ]; do
  if compose exec -T --user harness "$SERVICE" sh -c \
    'test -f "${XDG_STATE_HOME:-$HOME/.local/state}/harness/pii-plugin.heartbeat"'; then
    break
  fi
  pii_tries=$((pii_tries + 1))
  sleep 2
done
compose exec -T --user harness "$SERVICE" sh -c \
  'test -f "${XDG_STATE_HOME:-$HOME/.local/state}/harness/pii-plugin.heartbeat"'
echo "PII plugin registered, ready marker and heartbeat present"

echo "== writing persistence marker"
compose exec -T --user harness "$SERVICE" sh -c "printf 'verify\n' > $MARKER"

echo "== recreating the container"
compose down
compose up -d
wait_healthy

echo "== checking state after recreation"
compose exec -T --user harness "$SERVICE" sh -c "test -f $MARKER"
compose exec -T --user harness "$SERVICE" sh -c '
  test -f "$HOME/.config/opencode/oh-my-opencode-slim.json"
  test -d "$HOME/.config/openchamber"
'
echo "marker survived: $MARKER"

echo "== git transport"
sh -n scripts/docker-entrypoint.sh
if ! grep -q 'git-credential-openchamber' scripts/docker-entrypoint.sh ||
  ! grep -q 'binding/transport' scripts/docker-entrypoint.sh; then
  echo "entrypoint is missing the git auto-bind hook" >&2
  exit 1
fi
echo "entrypoint git auto-bind hook present"

if ! grep -q 'HARNESS_SMALL_MODEL' scripts/docker-entrypoint.sh ||
  ! grep -q 'agents.title.model' scripts/docker-entrypoint.sh; then
  echo "entrypoint is missing the small-model default hook" >&2
  exit 1
fi
echo "entrypoint small-model hook present"

auth_rc=0
compose exec -T --user harness "$SERVICE" sh -c 'test -f "$HOME/.config/openchamber/github-auth.json"' || auth_rc=$?
if [ "$auth_rc" -gt 1 ]; then
  echo "git transport: could not inspect the container (exit $auth_rc)" >&2
  exit 1
fi
if [ "$auth_rc" -eq 1 ]; then
  echo "git transport: no GitHub account connected, skipping"
else
  if ! compose exec -T --user harness "$SERVICE" sh -c '
    rc=0
    for dir in /workspace /workspace/*/; do
      [ -d "$dir/.git" ] || continue
      helper="$(git -C "$dir" config --local --get-all credential.helper 2>/dev/null || true)"
      case "$helper" in
        *git-credential-openchamber*)
          echo "bound: $dir"
          ;;
        *)
          echo "UNBOUND: $dir — open the Git panel and assign the GitHub identity (or restart the container for auto-bind)"
          rc=1
          ;;
      esac
    done
    exit "$rc"
  '; then
    echo "git transport: bind the repos above to the GitHub identity" >&2
    exit 1
  fi
fi

if [ "$MODE" = "isolated" ]; then
  echo "== removing isolated stack"
  # Explicit down before dropping the EXIT trap; the trap is a backstop only.
  down_isolated
  trap - EXIT
  if [ "$VERIFY_AUTO" -eq 1 ]; then
    rm -rf "$VERIFY_ROOT"
    echo "scratch state removed: $VERIFY_ROOT"
  else
    echo "custom scratch state kept: $VERIFY_HOME $VERIFY_WORKSPACE"
  fi
  echo
  echo "ALL CHECKS PASSED (primary harness untouched)"
else
  echo
  echo "ALL CHECKS PASSED"
  echo "Open the UI on the port from HARNESS_PORT in .env and sign in with OPENCHAMBER_UI_PASSWORD."
fi
