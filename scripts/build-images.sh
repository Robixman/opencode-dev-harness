#!/bin/sh
# Build the two production images (harness + Presidio sidecar) and optionally
# push them to a registry.
#
# Usage: ./scripts/build-images.sh [version] [--push] [--platforms LIST]
#   version            image tag, default: contents of VERSION
#   --push             push both images after building
#   --platforms LIST   buildx platforms, e.g. linux/amd64,linux/arm64
#                      (default: the build host's platform; --push requires
#                      a registry prefix, see REGISTRY below)
#   --no-cache         build without the Docker layer cache
#
# Registry prefix comes from REGISTRY (e.g. ghcr.io/you), so images become
#   ${REGISTRY:-}/ai-harness:<version>
#   ${REGISTRY:-}/ai-harness-pii-analyzer:<version>
# Use the same references in deploy/.env (HARNESS_IMAGE / HARNESS_PII_IMAGE).
#
# Build args are read from the environment, or from .env in the repo root
# (sourced below if present), exactly like Compose:
# OPENCODE_VERSION, OPENCHAMBER_VERSION, OMO_SLIM_VERSION, OMO_SLIM_PRESET,
# BUN_VERSION, HARNESS_SMALL_MODEL, HARNESS_SMALL_MODEL_VARIANT, PRESIDIO_REF.

set -eu
cd "$(dirname "$0")/.."

# Load repo-root .env if present so build pins can live there, like Compose.
# Explicit environment variables still win, as they do for Compose: values
# already set here are saved and restored after sourcing, so `${VAR:-default}`
# below sees the caller's value rather than .env's.
if [ -f .env ]; then
  _pins="OPENCODE_VERSION OPENCHAMBER_VERSION OMO_SLIM_VERSION OMO_SLIM_PRESET
BUN_VERSION HARNESS_SMALL_MODEL HARNESS_SMALL_MODEL_VARIANT PRESIDIO_REF REGISTRY"
  for _v in $_pins; do
    eval "_saved_${_v}=\${${_v}-}"
    eval "_had_${_v}=\${${_v}+1}"
  done
  set -a
  . ./.env
  set +a
  for _v in $_pins; do
    eval "_had=\${_had_${_v}:-}"
    if [ -n "$_had" ]; then
      eval "${_v}=\${_saved_${_v}}"
    fi
    unset "_saved_${_v}" "_had_${_v}"
  done
  unset _pins _v _had
fi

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

build_args="
--build-arg OPENCODE_VERSION=${OPENCODE_VERSION:-2.2.5}
--build-arg OPENCHAMBER_VERSION=${OPENCHAMBER_VERSION:-2.6.1}
--build-arg OMO_SLIM_VERSION=${OMO_SLIM_VERSION:-3.0.6}
--build-arg OMO_SLIM_PRESET=${OMO_SLIM_PRESET:-my-preset-glm-skills}
--build-arg BUN_VERSION=${BUN_VERSION:-1.4.4}
--build-arg HARNESS_VERSION=${TAG}
--build-arg HARNESS_SMALL_MODEL=${HARNESS_SMALL_MODEL:-opencode-go/muse-spark-1.3-contributor}
--build-arg HARNESS_SMALL_MODEL_VARIANT=${HARNESS_SMALL_MODEL_VARIANT:-low}
"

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
  --build-arg PRESIDIO_REF=${PRESIDIO_REF:-2.2.366} \
  -t "$ANALYZER_REF" \
  -f docker/pii-analyzer.Dockerfile .

echo ""
echo "images:"
echo "  $HARNESS_REF"
echo "  $ANALYZER_REF"
if [ "$PUSH" = "0" ]; then
  echo ""
  echo "Deploy from deploy/: set in .env"
  echo "  HARNESS_IMAGE=$HARNESS_REF"
  echo "  HARNESS_PII_IMAGE=$ANALYZER_REF"
  echo "and copy the images to the target host (docker save | docker load) if it"
  echo "has no registry access."
fi
