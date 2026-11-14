#!/bin/sh
# Build the three production images (harness + Presidio sidecar + SQL gate)
# and optionally push them to a registry.
#
# Usage: ./scripts/build-images.sh [version] [--push] [--platforms LIST]
#   version            image tag, default: contents of VERSION
#   --push             push all images after building
#   --platforms LIST   buildx platforms, e.g. linux/amd64,linux/arm64
#                      (default: the build host's platform; --push requires
#                      a registry prefix, see REGISTRY below)
#   --no-cache         build without the Docker layer cache
#
# Registry prefix comes from REGISTRY (e.g. ghcr.io/you), so images become
#   ${REGISTRY:-}/ai-harness:<version>
#   ${REGISTRY:-}/ai-harness-pii-analyzer:<version>
#   ${REGISTRY:-}/ai-harness-sql-gate:<version>
# Use the same references in deploy/.env (HARNESS_IMAGE / HARNESS_PII_IMAGE)
# and in .env.harden (HARNESS_IMAGE_TAG).
#
# Build args are read from the environment, or from .env in the repo root
# (sourced below if present), exactly like Compose:
# BUILD_OPENCODE_VERSION, BUILD_OPENCHAMBER_VERSION, BUILD_OMO_SLIM_VERSION,
# OMO_SLIM_PRESET, BUILD_BUN_VERSION, BUILD_YQ_VERSION, HARNESS_SMALL_MODEL,
# HARNESS_SMALL_MODEL_VARIANT, BUILD_PRESIDIO_REF.
# BUILD_* values are build-only (a change requires a rebuild); the unprefixed
# names are also runtime env vars. An unset value falls through to the
# Dockerfile default, so version pins live in one place only.

set -eu
cd "$(dirname "$0")/.."

# Every name the script may read from .env. The pre-rename names are included
# for one release so an existing .env keeps working (with a warning below).
_PIN_NAMES="BUILD_OPENCODE_VERSION OPENCODE_VERSION
BUILD_OPENCHAMBER_VERSION OPENCHAMBER_VERSION
BUILD_OMO_SLIM_VERSION OMO_SLIM_VERSION
OMO_SLIM_PRESET
BUILD_BUN_VERSION BUN_VERSION
BUILD_YQ_VERSION YQ_VERSION
HARNESS_SMALL_MODEL HARNESS_SMALL_MODEL_VARIANT
BUILD_PRESIDIO_REF PRESIDIO_REF
REGISTRY"

# Load repo-root .env if present so build pins can live there, like Compose.
# Explicit environment variables still win, as they do for Compose: values
# already set here are saved and restored after sourcing, so the caller's
# value wins over .env's.
if [ -f .env ]; then
  for _v in $_PIN_NAMES; do
    eval "_saved_${_v}=\${${_v}-}"
    eval "_had_${_v}=\${${_v}+1}"
  done
  set -a
  . ./.env
  set +a
  for _v in $_PIN_NAMES; do
    eval "_had=\${_had_${_v}:-}"
    if [ -n "$_had" ]; then
      eval "${_v}=\${_saved_${_v}}"
    fi
    unset "_saved_${_v}" "_had_${_v}"
  done
  unset _v _had
fi
unset _PIN_NAMES

# Accept the pre-rename name for one release. The new name wins when both are
# set, and the old one produces a warning rather than silently doing nothing.
_deprecate() {
  # _deprecate NEW OLD
  _new_name=$1
  _old_name=$2
  eval "_new_val=\${${_new_name}-}"
  eval "_old_val=\${${_old_name}-}"
  if [ -n "$_old_val" ]; then
    if [ -z "$_new_val" ]; then
      echo "build-images.sh: $_old_name is deprecated; rename it to $_new_name" >&2
      eval "${_new_name}=\${_old_val}"
    elif [ "$_new_val" != "$_old_val" ]; then
      echo "build-images.sh: using $_new_name; ignoring deprecated $_old_name" >&2
    fi
  fi
  unset _new_name _old_name _new_val _old_val
}

_deprecate BUILD_OPENCODE_VERSION OPENCODE_VERSION
_deprecate BUILD_OPENCHAMBER_VERSION OPENCHAMBER_VERSION
_deprecate BUILD_OMO_SLIM_VERSION OMO_SLIM_VERSION
_deprecate BUILD_BUN_VERSION BUN_VERSION
_deprecate BUILD_YQ_VERSION YQ_VERSION
_deprecate BUILD_PRESIDIO_REF PRESIDIO_REF

TAG=""
PUSH=0
PLATFORMS=""
NO_CACHE=""

usage() {
  sed -n '2,/^$/p' "$0" | sed 's/^# \?//'
}

for arg in "$@"; do
  case "$arg" in
    -h|--help) usage; exit 0;;
    --push) PUSH=1;;
    --no-cache) NO_CACHE="--no-cache";;
    --platforms)
      PLATFORMS="$2"
      shift
      ;;
    -*) echo "build-images.sh: unknown flag $arg" >&2; exit 2;;
    *) TAG="$arg";;
  esac
done

if [ -z "$TAG" ]; then
  TAG="$(cat VERSION)"
fi

REGISTRY="${REGISTRY:-}"
prefix=""
if [ -n "$REGISTRY" ]; then
  prefix="${REGISTRY%/}/"
fi

HARNESS_REF="${prefix}ai-harness:${TAG}"
ANALYZER_REF="${prefix}ai-harness-pii-analyzer:${TAG}"
SQLGATE_REF="${prefix}ai-harness-sql-gate:${TAG}"

if [ "$PUSH" = "1" ] && [ -z "$REGISTRY" ]; then
  echo "build-images.sh: --push requires REGISTRY (e.g. REGISTRY=ghcr.io/you)" >&2
  exit 1
fi
if [ "$PUSH" = "1" ] && [ -z "$PLATFORMS" ]; then
  echo "build-images.sh: --push needs --platforms for a portable manifest, e.g. --platforms linux/amd64,linux/arm64" >&2
  exit 1
fi

builder="docker"
if [ -n "$PLATFORMS" ]; then
  builder="docker buildx"
fi

# Pass only the args that are actually set: the Dockerfile defaults are the
# single source of truth, so this script cannot drift from them (the old
# hardcoded copies were stale, and YQ_VERSION was never forwarded at all).
build_args=""
for _arg in BUILD_OPENCODE_VERSION BUILD_OPENCHAMBER_VERSION BUILD_OMO_SLIM_VERSION \
            OMO_SLIM_PRESET BUILD_BUN_VERSION BUILD_YQ_VERSION \
            HARNESS_SMALL_MODEL HARNESS_SMALL_MODEL_VARIANT; do
  eval "_arg_val=\${${_arg}-}"
  if [ -n "$_arg_val" ]; then
    build_args="$build_args --build-arg ${_arg}=${_arg_val}"
  fi
done
unset _arg _arg_val
build_args="$build_args --build-arg BUILD_HARNESS_VERSION=${TAG}"

analyzer_args=""
if [ -n "${BUILD_PRESIDIO_REF:-}" ]; then
  analyzer_args="--build-arg BUILD_PRESIDIO_REF=${BUILD_PRESIDIO_REF}"
fi

# Only the pins the sql-gate Dockerfile declares; passing the harness pins
# would only produce "invalid build-arg" warnings there.
sqlgate_args=""
if [ -n "${BUILD_BUN_VERSION:-}" ]; then
  sqlgate_args="--build-arg BUILD_BUN_VERSION=${BUILD_BUN_VERSION}"
fi

push_flag=""
if [ "$PUSH" = "1" ]; then
  push_flag="--push"
else
  push_flag="--load"
fi

platform_flag=""
if [ -n "$PLATFORMS" ]; then
  platform_flag="--platform ${PLATFORMS}"
fi

echo "== building ${HARNESS_REF}"
# shellcheck disable=SC2086
$builder build $NO_CACHE $platform_flag $push_flag \
  $build_args \
  -t "$HARNESS_REF" \
  -f Dockerfile .

echo "== building ${ANALYZER_REF}"
# shellcheck disable=SC2086
$builder build $NO_CACHE $platform_flag $push_flag \
  $analyzer_args \
  -t "$ANALYZER_REF" \
  -f docker/pii-analyzer.Dockerfile .

echo "== building ${SQLGATE_REF}"
# shellcheck disable=SC2086
$builder build $NO_CACHE $platform_flag $push_flag \
  $sqlgate_args \
  -t "$SQLGATE_REF" \
  -f docker/sql-gate/Dockerfile .

echo ""
echo "images:"
echo "  $HARNESS_REF"
echo "  $ANALYZER_REF"
echo "  $SQLGATE_REF"
if [ "$PUSH" = "0" ]; then
  echo ""
  echo "Deploy from deploy/: set in .env"
  echo "  HARNESS_IMAGE=$HARNESS_REF"
  echo "  HARNESS_PII_IMAGE=$ANALYZER_REF"
  echo "For the hardened profile set in .env.harden (the gate image name is"
  echo "fixed in docker-compose.harden.yml, only the tag is configurable):"
  echo "  HARNESS_IMAGE_TAG=$TAG"
  echo "and copy the images to the target host (docker save | docker load) if it"
  echo "has no registry access."
fi
