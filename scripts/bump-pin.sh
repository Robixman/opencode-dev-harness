#!/bin/sh
# Bump one pinned tool version across every pin surface, then check consistency.
#
# Usage: ./scripts/bump-pin.sh <tool> <version>
#   <tool>      opencode | openchamber | omo-slim | chisle | bun | yq | presidio
#               (or the full build-arg name, e.g. BUILD_OPENCODE_VERSION)
#   <version>   new version or ref
#
# Rewrites the current default (read from the Dockerfile ARG, or
# docker/pii-analyzer.Dockerfile for presidio) in: the Dockerfile,
# docker-compose.pii.yml (compose fallback default), .env.example, the local
# gitignored .env when present, and the README version-table row. Prose
# mentions of the old version (README paragraphs, codemap.md) are listed for
# manual review, never edited. The checks mirror verify-stack.sh's build-arg
# naming contract; it does not rebuild or commit.

set -eu
cd "$(dirname "$0")/.."

PINNED_FILES="Dockerfile docker-compose.pii.yml .env.example README.md"

usage() {
  sed -n '2,/^$/p' "$0" | sed 's/^# \?//'
}

fail() {
  echo "bump-pin.sh: $1" >&2
  exit 1
}

TOOL="${1:-}"
NEW="${2:-}"
[ -n "$TOOL" ] || { usage >&2; fail "missing tool (try: opencode 2.5.0)"; }
[ -n "$NEW" ] || { usage >&2; fail "missing version"; }
case "$NEW" in
  -*|*[!0-9A-Za-z._+/-]*) fail "not a version or ref: $NEW";;
esac

case "$TOOL" in
  opencode|BUILD_OPENCODE_VERSION)        ARG=BUILD_OPENCODE_VERSION; LABEL="OpenCode";;
  openchamber|BUILD_OPENCHAMBER_VERSION)  ARG=BUILD_OPENCHAMBER_VERSION; LABEL="OpenChamber";;
  omo-slim|BUILD_OMO_SLIM_VERSION)        ARG=BUILD_OMO_SLIM_VERSION; LABEL="oh-my-opencode-slim";;
  chisle|BUILD_CHISLE_VERSION)            ARG=BUILD_CHISLE_VERSION; LABEL="Chisle";;
  bun|BUILD_BUN_VERSION)                  ARG=BUILD_BUN_VERSION; LABEL="Bun";;
  yq|BUILD_YQ_VERSION)                    ARG=BUILD_YQ_VERSION; LABEL="";;
  presidio|BUILD_PRESIDIO_REF)            ARG=BUILD_PRESIDIO_REF; LABEL="";;
  *) fail "unknown tool: $TOOL (try: opencode openchamber omo-slim chisle bun yq presidio)";;
esac

DF="Dockerfile"
grep -q "^ARG $ARG=" Dockerfile || DF="docker/pii-analyzer.Dockerfile"
OLD="$(sed -n "s/^ARG $ARG=//p" "$DF")"
[ -n "$OLD" ] || fail "no ARG $ARG default found in Dockerfile or $DF"
[ "$OLD" != "$NEW" ] || fail "$ARG is already $NEW"

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  # shellcheck disable=2086
  git diff --quiet -- $PINNED_FILES || fail "uncommitted changes in the pinned files; commit or stash first"
  # shellcheck disable=2086
  git diff --cached --quiet -- $PINNED_FILES || fail "staged changes in the pinned files; commit or unstage first"
fi

echo "== bumping $ARG $OLD -> $NEW"
sed -i "s#^ARG $ARG=.*#ARG $ARG=$NEW#" "$DF"
sed -i "s#^$ARG=.*#$ARG=$NEW#" .env.example
sed -i "s#^\( *$ARG: .*:-\)[^}]*#\1$NEW#" docker-compose.pii.yml
if [ -f .env ] && grep -q "^$ARG=" .env; then
  sed -i "s#^$ARG=.*#$ARG=$NEW#" .env
  echo ".env updated"
fi
if [ -n "$LABEL" ]; then
  # First backticked value in the tool's README table row is the version.
  sed -i "\#^| \[$LABEL\]#s/\`[^\`]*\`/\`$NEW\`/" README.md
fi

echo "== checking pins"
grep -q "^ARG $ARG=$NEW$" "$DF" || fail "Dockerfile update failed"
grep -q "^$ARG=$NEW$" .env.example || fail ".env.example update failed"
COMPOSE_DEFAULT="$(sed -n "s/^ *$ARG: \(.*\)$/\1/p" docker-compose.pii.yml | tail -n 1 | sed 's/.*:-//; s/}*$//')"
[ "$COMPOSE_DEFAULT" = "$NEW" ] || fail "compose default for $ARG is '$COMPOSE_DEFAULT', expected '$NEW'"
if [ -n "$LABEL" ]; then
  grep -q "^| \[$LABEL\][^|]*| \`$NEW\`" README.md || fail "README table row update failed"
fi
sh -n "$0"
echo "pins consistent"

LEFT="$(grep -n -- "$OLD" README.md codemap.md "$DF" 2>/dev/null || true)"
if [ -n "$LEFT" ]; then
  echo "note: '$OLD' still appears in prose (not auto-edited) — review:"
  printf '%s\n' "$LEFT"
fi

case "$ARG" in
  BUILD_OPENCODE_VERSION|BUILD_OPENCHAMBER_VERSION)
    echo "note: README pins OpenCode and OpenChamber together — bump the other when either moves.";;
esac

echo "next: docker compose build && ./scripts/verify-stack.sh (a pin change ships only with a rebuild)"
