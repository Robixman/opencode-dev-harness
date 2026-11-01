#!/bin/sh
# Post-build acceptance check for the harness.
#
# Verifies that the pinned tools run inside the container, that the starter
# config was seeded, and that state in the persisted home survives container
# recreation (docker compose down + up, bind mounts untouched).
#
# NOTE: this restarts the container. Run it when no session is in progress.

set -eu
cd "$(dirname "$0")/.."

SERVICE="harness"
MARKER="/home/harness/.harness-verify"

compose() { docker compose "$@"; }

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

if [ ! -f .env ]; then
  echo "missing .env; run: cp .env.example .env and set OPENCHAMBER_UI_PASSWORD" >&2
  exit 1
fi

compose config -q

echo "== starting stack"
compose up -d
wait_healthy

echo "== tool versions inside the container"
compose exec -T --user harness "$SERVICE" sh -c '
  printf "opencode:            %s\n" "$(opencode --version)"
  printf "openchamber:         %s\n" "$(openchamber --version)"
  printf "bun:                 %s\n" "$(bun --version)"
  printf "oh-my-opencode-slim: %s\n" "$(node -p "require(\"/usr/local/lib/node_modules/oh-my-opencode-slim/package.json\").version")"
'

echo "== seeded configuration"
compose exec -T --user harness "$SERVICE" sh -c '
  test -f "$HOME/.config/opencode/opencode.json" -o -f "$HOME/.config/opencode/opencode.jsonc"
  test -f "$HOME/.config/opencode/oh-my-opencode-slim.json"
  test -d "$HOME/.config/openchamber"
'
echo "config seed present"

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

echo
echo "ALL CHECKS PASSED"
echo "Open the UI on the port from HARNESS_PORT in .env and sign in with OPENCHAMBER_UI_PASSWORD."
