#!/bin/sh
# Cut a stack release: bump VERSION and every default pinned to it, rebuild,
# verify, commit and tag.
#
# Usage: ./scripts/release.sh <version> [--yes] [--skip-verify] [--push]
#   <version>      new stack version as X.Y.Z (a leading "v" is stripped)
#   --yes          skip the confirmation prompt before committing
#   --skip-verify  skip the rebuild + verify-stack.sh run
#   --push         push the release commit and tag to origin
#
# VERSION is the single source of truth; this script rewrites the defaults in
# Dockerfile, docker-compose.pii.yml (the tracked compose example), .env.example
# and README.md to match, then checks them the same way verify-stack.sh does
# before committing. The gitignored local docker-compose.yml is never touched.
#
# NOTE: like verify-stack.sh, the verify step restarts the stack. Run it when
# no session is in progress.

set -eu
cd "$(dirname "$0")/.."

PINNED="VERSION Dockerfile docker-compose.pii.yml .env.example README.md"

usage() {
  sed -n '2,/^$/p' "$0" | sed 's/^# \?//'
}

fail() {
  echo "release.sh: $1" >&2
  exit 1
}

NEW=""
YES=0
SKIP_VERIFY=0
PUSH=0
for arg in "$@"; do
  case "$arg" in
    -h|--help) usage; exit 0;;
    --yes) YES=1;;
    --skip-verify) SKIP_VERIFY=1;;
    --push) PUSH=1;;
    -*) fail "unknown flag: $arg";;
    *)
      [ -z "$NEW" ] || fail "only one version expected, got: $arg"
      NEW="$arg"
      ;;
  esac
done
[ -n "$NEW" ] || { usage >&2; fail "missing version (try 0.0.2)"; }
NEW="${NEW#v}"

case "$NEW" in
  ""|*[!0-9.]*|.*|*.|*..*) fail "not an X.Y.Z version: $NEW";;
esac
OLD_IFS="$IFS"; IFS=.
# shellcheck disable=2086
set -- $NEW
IFS="$OLD_IFS"
[ "$#" -eq 3 ] || fail "not an X.Y.Z version: $NEW"
for part in "$@"; do
  case "$part" in ''|*[!0-9]*) fail "not an X.Y.Z version: $NEW";; esac
done

CUR="$(cat VERSION 2>/dev/null || true)"
[ -n "$CUR" ] || fail "VERSION file is missing"
[ "$NEW" != "$CUR" ] || fail "VERSION is already $CUR"
lowest="$(printf '%s\n%s\n' "$CUR" "$NEW" | sort -V | head -n 1)"
[ "$lowest" = "$CUR" ] || fail "$NEW is not newer than current $CUR"

git rev-parse -q --verify "refs/tags/v$NEW" >/dev/null &&
  fail "tag v$NEW already exists"

# shellcheck disable=2086
git diff --quiet -- $PINNED || fail "uncommitted changes in the pinned files; commit or stash first"
# shellcheck disable=2086
git diff --cached --quiet -- $PINNED || fail "staged changes in the pinned files; commit or unstage first"

echo "== bumping $CUR -> $NEW"
printf '%s\n' "$NEW" > VERSION
sed -i "s/^ARG BUILD_HARNESS_VERSION=.*/ARG BUILD_HARNESS_VERSION=${NEW}/" Dockerfile
sed -i 's#^\( *BUILD_HARNESS_VERSION: \).*#\1${BUILD_HARNESS_VERSION:-${HARNESS_VERSION:-'"$NEW"'}}#' docker-compose.pii.yml
sed -i 's/\(ai-harness:\${HARNESS_IMAGE_TAG:-\)[^}]*}/\1'"$NEW"'}/' docker-compose.pii.yml
sed -i 's/\(ai-harness-pii-analyzer:\${HARNESS_IMAGE_TAG:-\)[^}]*}/\1'"$NEW"'}/' docker-compose.pii.yml
sed -i "s/^BUILD_HARNESS_VERSION=.*/BUILD_HARNESS_VERSION=${NEW}/" .env.example
sed -i "s/^HARNESS_IMAGE_TAG=.*/HARNESS_IMAGE_TAG=${NEW}/" .env.example
sed -i 's/^Stack version: `[^`]*`/Stack version: `'"$NEW"'`/' README.md

echo "== checking pins"
grep -q "^ARG BUILD_HARNESS_VERSION=${NEW}$" Dockerfile
grep -qF "BUILD_HARNESS_VERSION: \${BUILD_HARNESS_VERSION:-\${HARNESS_VERSION:-${NEW}}}" docker-compose.pii.yml
grep -q "HARNESS_IMAGE_TAG:-${NEW}" docker-compose.pii.yml
grep -q "ai-harness-pii-analyzer:\${HARNESS_IMAGE_TAG:-${NEW}}" docker-compose.pii.yml
grep -q "^BUILD_HARNESS_VERSION=${NEW}$" .env.example
grep -q "^HARNESS_IMAGE_TAG=${NEW}$" .env.example
grep -q "^Stack version: \`${NEW}\`" README.md
sh -n scripts/release.sh
echo "pins consistent"

# shellcheck disable=2086
git diff -- $PINNED

if [ "$SKIP_VERIFY" -eq 0 ]; then
  command -v docker >/dev/null || fail "docker not found; rebuild manually or retry with --skip-verify"
  echo "== rebuilding (image only; the running stack is not restarted)"
  docker compose build
  echo "== verifying (isolated stack)"
  ./scripts/verify-stack.sh
fi

if [ "$YES" -eq 0 ]; then
  printf 'Commit and tag v%s? [y/N] ' "$NEW"
  read -r answer
  case "$answer" in [yY]|[yY][eE][sS]) ;; *) echo "aborted"; exit 1;; esac
fi

echo "== committing and tagging"
# shellcheck disable=2086
git add $PINNED
# shellcheck disable=2086
git commit -m "chore: release v$NEW" -- $PINNED
git tag -a "v$NEW" -m "v$NEW"

if [ "$PUSH" -eq 1 ]; then
  branch="$(git branch --show-current)"
  [ -n "$branch" ] || fail "detached HEAD; push manually"
  git push origin "$branch" "v$NEW"
fi

echo
echo "RELEASED v$NEW"
