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
  echo "container stack version ($container_version) != VERSION ($STACK_VERSION); rebuild: docker compose up -d --build" >&2
  exit 1
fi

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

echo
echo "ALL CHECKS PASSED"
echo "Open the UI on the port from HARNESS_PORT in .env and sign in with OPENCHAMBER_UI_PASSWORD."
