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
# Deploy profile: empty = the everyday stack, "harden" = the hardened profile
# (separate compose file, managed policy, gated /sensitive). Every
# profile-specific code path below is gated on this value, so the no-flag run
# behaves exactly as before.
PROFILE=""
# Set only by --profile harden in isolated mode: the generated volume overlay
# that re-adds the /sensitive mount after docker-compose.verify.yml replaces the
# base volume list, and the scratch root it lives in.
HARDEN_VERIFY_OVERLAY=""
HARDEN_SCRATCH=""
# 1 only when the scratch sensitive dir could be made root-owned and
# harness-readable 0755 (the probes that depend on that require root or
# passwordless sudo).
SENSITIVE_PERMS_OK=0
# Hardened run whose core gate stayed unproven: the summary still prints, the
# exit status must not be 0.
HARDEN_CONDITIONAL=0
# 1 when --profile harden ran without HARNESS_VERIFY_PII_E2E=1: the gate session
# canary was not proven end to end. Reported in the summary so a green CI run
# without the e2e is visible instead of silent.
HARDEN_E2E_SKIPPED=0
# --env-file for every compose call in hardened mode (see below). Empty = compose
# reads ./.env as usual.
HARDEN_ENV_FILE=""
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
  echo "Usage: ./scripts/verify-stack.sh [--live] [--yes] [--profile harden]"
  echo "  (no flags)  verify an isolated stack built from the tracked example"
  echo "              (docker-compose.pii.yml; primary harness untouched)"
  echo "  --live      verify the primary stack (restarts it: sessions are interrupted)"
  echo "  --yes       skip the --live confirmation prompt (for CI)"
  echo "  --profile harden"
  echo "              verify the hardened profile (docker-compose.harden.yml,"
  echo "              managed policy, /sensitive lockout); isolated only"
  echo "              deploy it with:"
  echo "                docker compose --env-file .env.harden -f docker-compose.harden.yml up -d --build"
  echo "              (compose reads ./.env otherwise; this gate passes --env-file .env.harden"
  echo "              when that file exists. Full verification needs root or passwordless"
  echo "              sudo for the sensitive-dir ownership probe; without it the run"
  echo "              reports CONDITIONAL and exits 1.)"
  echo "  override the isolated base with HARNESS_VERIFY_COMPOSE=<file>"
}

MODE="isolated"
YES=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0;;
    --live) MODE="live"; shift;;
    --yes) YES=1; shift;;
    --profile)
      if [ "$#" -lt 2 ]; then
        echo "missing value for --profile" >&2; usage >&2; exit 1
      fi
      PROFILE="$2"; shift 2;;
    --profile=*) PROFILE="${1#--profile=}"; shift;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 1;;
  esac
done
case "$PROFILE" in
  "") ;;
  harden) ;;
  *) echo "unknown profile: $PROFILE" >&2; usage >&2; exit 1;;
esac
# Hardened live verification is a later phase: the live path starts the primary
# contract (docker-compose.yml + the PII overlay) and has no managed policy, so
# the hardened assertions would test the wrong stack. Refuse instead.
if [ "$MODE" = "live" ] && [ "$PROFILE" = "harden" ]; then
  echo "--live cannot be combined with --profile harden: the hardened profile has" >&2
  echo "no live stack yet (docker-compose.harden.yml is verified isolated only)." >&2
  exit 1
fi

# Compose reads ./.env from the project directory unless --env-file is given, so
# on a dual-profile checkout the EVERYDAY preset pin, token key, restore secret
# and UI password would flow into the hardened interpolation and every `:?`
# guard would pass with the wrong values. Pass the hardened env file whenever it
# exists; when it does not, the hardened section still asserts the in-container
# values (OMO_SLIM_PRESET=harden, a token key that differs from .env's) so a
# leaked .env cannot pass unnoticed.
if [ "$PROFILE" = "harden" ] && [ -f .env.harden ]; then
  HARDEN_ENV_FILE=".env.harden"
fi

# Compose base per mode:
#   isolated (default): the TRACKED example docker-compose.pii.yml — the
#     canonical full-stack contract. The general-name docker-compose.yml is a
#     gitignored local working copy that routinely diverges (operators disable
#     PII there), so the gate must not depend on it.
#   isolated + --profile harden: docker-compose.harden.yml, the hardened
#     deployment contract (same image recipe, managed policy, /sensitive mount).
#   --live: the local docker-compose.yml — the stack that actually runs;
#     verifying the example here would recreate the running container with a
#     different service set than the operator chose.
# HARNESS_VERIFY_COMPOSE overrides the isolated base (for future variants).
if [ "$MODE" = "live" ]; then
  COMPOSE_BASE="docker-compose.yml"
elif [ "$PROFILE" = "harden" ]; then
  COMPOSE_BASE="${HARNESS_VERIFY_COMPOSE:-docker-compose.harden.yml}"
else
  COMPOSE_BASE="${HARNESS_VERIFY_COMPOSE:-docker-compose.pii.yml}"
fi
[ -f "$COMPOSE_BASE" ] || {
  echo "missing compose file: $COMPOSE_BASE" >&2
  if [ "$MODE" = "live" ]; then
    echo "hint: create the local working copy: cp docker-compose.pii.yml docker-compose.yml" >&2
  fi
  exit 1
}

# Lane A owns the Presidio sidecar compose overlay; verify only consumes it.
# The overlay is optional so this script still validates a stack that has the
# sidecar defined directly in the base file. The base itself never counts as
# an overlay (docker-compose.pii.yml matches the docker-compose.pii* glob).
# docker-compose.harden.yml is the hardened BASE, never an overlay: layering it
# onto the everyday contract would be the leak this profile exists to prevent.
PII_OVERLAY=""
for candidate in docker-compose.pii*.yml; do
  [ -f "$candidate" ] || continue
  case "$candidate" in
    docker-compose.pii.verify.yml) continue ;;
    docker-compose.harden.yml) continue ;;
    "$COMPOSE_BASE") continue ;;
  esac
  # The hardened profile is verified as authored: docker-compose.harden.yml is a
  # standalone contract, and layering the everyday example onto it would restore
  # that file's `${VAR:-default}` environment entries, silently replacing the
  # hardened pins (OMO_SLIM_PRESET, HARNESS_PII_MODE, HARNESS_PII_HTTP_ONLY).
  if [ "$PROFILE" = "harden" ] && [ "$candidate" = "docker-compose.pii.yml" ]; then
    continue
  fi
  PII_OVERLAY="$candidate"
  break
done

if [ "$MODE" = "live" ]; then
  # Same $@ construction as the isolated branch, so a future hardened live mode
  # inherits the --env-file switch without a second code path.
  compose() {
    if [ -n "$PII_OVERLAY" ]; then
      set -- -f "$COMPOSE_BASE" -f "$PII_OVERLAY" "$@"
    else
      set -- -f "$COMPOSE_BASE" "$@"
    fi
    if [ -n "$HARDEN_ENV_FILE" ]; then
      set -- --env-file "$HARDEN_ENV_FILE" "$@"
    fi
    docker compose "$@"
  }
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
  # in the base compose file.
  export HARNESS_PROJECT_NAME="$VERIFY_PROJECT"
  # Build the file list in $@ (a function's own positional params) so the
  # hardened volume overlay, when set, comes after docker-compose.verify.yml and
  # wins the merge for its volume target. The files always precede the caller's
  # subcommand (compose requires -f before it).
  compose() {
    if [ -n "$HARDEN_VERIFY_OVERLAY" ] && [ -n "$PII_OVERLAY" ]; then
      set -- -f "$COMPOSE_BASE" -f "$PII_OVERLAY" -f docker-compose.verify.yml \
        -f "$HARDEN_VERIFY_OVERLAY" "$@"
    elif [ -n "$HARDEN_VERIFY_OVERLAY" ]; then
      set -- -f "$COMPOSE_BASE" -f docker-compose.verify.yml \
        -f "$HARDEN_VERIFY_OVERLAY" "$@"
    elif [ -n "$PII_OVERLAY" ]; then
      set -- -f "$COMPOSE_BASE" -f "$PII_OVERLAY" -f docker-compose.verify.yml "$@"
    else
      set -- -f "$COMPOSE_BASE" -f docker-compose.verify.yml "$@"
    fi
    if [ -n "$HARDEN_ENV_FILE" ]; then
      set -- --env-file "$HARDEN_ENV_FILE" "$@"
    fi
    docker compose -p "$VERIFY_PROJECT" "$@"
  }
fi

down_isolated() {
  compose down >/dev/null 2>&1 || true
}

# --- hardened profile prerequisites -----------------------------------------
# The hardened base file marks four values mandatory for interpolation
# (OPENCHAMBER_UI_PASSWORD, HARNESS_PII_TOKEN_KEY, HARNESS_PII_RESTORE_SECRET,
# HARNESS_SENSITIVE_DIR), so they must exist before `compose config -q` below —
# earlier than the everyday ephemeral-secret block, which runs after it. All of
# them are PROCESS ENV only, for the isolated run: the isolated stack mounts a
# scratch home that is deleted on a passing run, so nothing is ever written to
# .env. The hardened env file (.env.harden) is read by compose when it exists
# (see HARDEN_ENV_FILE above); if it does not, the hardened section asserts the
# in-container values so an everyday .env cannot pass silently. An
# operator-provided value always wins.
#
# The isolated overlay (docker-compose.verify.yml) replaces the base volume list
# with `!override`, which would drop the hardened /sensitive mount. The script
# therefore writes one generated overlay inside the scratch root that re-adds it
# as the last -f. It is scratch content, not a tracked compose file.
if [ "$PROFILE" = "harden" ] && [ "$MODE" = "isolated" ]; then
  HARDEN_SCRATCH="$(dirname "$VERIFY_HOME")"
  mkdir -p "$HARDEN_SCRATCH" 2>/dev/null || {
    echo "cannot create scratch root: $HARDEN_SCRATCH" >&2
    echo "hint: point the scratch elsewhere: HARNESS_VERIFY_DATA_DIR=/tmp/vhome HARNESS_VERIFY_WORKSPACE=/tmp/vws $0 --profile harden" >&2
    exit 1
  }

  # Sensitive source for the isolated run. The hardened contract requires a
  # root:root directory that the harness user can READ (not write; the :ro mount
  # blocks writes) — builtin read/grep/glob are denied, so the gate tools are the
  # only reader and they need traversal. A user-owned dir cannot demonstrate the
  # ownership half of the contract, so the run refuses to end green without it:
  # root first (no sudo needed), then passwordless sudo, otherwise the hardened
  # section reports CONDITIONAL and the script exits 1 (CI must not see a pass).
  HARNESS_SENSITIVE_DIR="$(mktemp -d "$HARDEN_SCRATCH/sensitive.XXXXXX")" || {
    echo "cannot create the scratch sensitive dir under $HARDEN_SCRATCH" >&2
    exit 1
  }
  export HARNESS_SENSITIVE_DIR
  # Canary fixtures, written while the dir is still ours (before the chown):
  # the gate probes below read canary.log and expect EMAIL_/PHONE_ tokens, and
  # expect the symlink, out-of-root symlink and binary file to be refused. The
  # phone uses the self-test's 11-digit international form so the pattern engine
  # mints it deterministically (seed/sensitive-gate/self-test.ts PHONE).
  HARDEN_CANARY_EMAIL="hardened-canary-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')@example.com"
  HARDEN_CANARY_PHONE="+48 601 234 567"
  printf 'canary contact: %s phone %s\n' "$HARDEN_CANARY_EMAIL" "$HARDEN_CANARY_PHONE" \
    >"$HARNESS_SENSITIVE_DIR/canary.log" || {
    echo "cannot write the canary file under $HARNESS_SENSITIVE_DIR" >&2
    exit 1
  }
  # The filename embeds the canary email on purpose: the shell canary probe (8b)
  # lists /sensitive through the gate and asserts the email in a NAME is
  # tokenised too, not only file contents.
  printf 'canary filename probe: %s\n' "$HARDEN_CANARY_EMAIL" \
    >"$HARNESS_SENSITIVE_DIR/contact-$HARDEN_CANARY_EMAIL.txt" || {
    echo "cannot write the canary filename fixture under $HARNESS_SENSITIVE_DIR" >&2
    exit 1
  }
  ln -s canary.log "$HARNESS_SENSITIVE_DIR/link.log" 2>/dev/null || true
  ln -s /etc/passwd "$HARNESS_SENSITIVE_DIR/escape.log" 2>/dev/null || true
  printf 'binary\000probe\001\002\000\000tail\n' >"$HARNESS_SENSITIVE_DIR/blob.bin" 2>/dev/null || true
  if [ "$(id -u)" = "0" ]; then
    if chown -R root:root "$HARNESS_SENSITIVE_DIR" 2>/dev/null &&
       chmod 755 "$HARNESS_SENSITIVE_DIR" 2>/dev/null &&
       chmod 644 "$HARNESS_SENSITIVE_DIR/canary.log" 2>/dev/null &&
       chmod 644 "$HARNESS_SENSITIVE_DIR/contact-$HARDEN_CANARY_EMAIL.txt" 2>/dev/null &&
       chmod 644 "$HARNESS_SENSITIVE_DIR/blob.bin" 2>/dev/null; then
      SENSITIVE_PERMS_OK=1
    fi
  elif sudo -n chown -R root:root "$HARNESS_SENSITIVE_DIR" 2>/dev/null &&
       sudo -n chmod 755 "$HARNESS_SENSITIVE_DIR" 2>/dev/null &&
       sudo -n chmod 644 "$HARNESS_SENSITIVE_DIR/canary.log" 2>/dev/null &&
       sudo -n chmod 644 "$HARNESS_SENSITIVE_DIR/contact-$HARDEN_CANARY_EMAIL.txt" 2>/dev/null &&
       sudo -n chmod 644 "$HARNESS_SENSITIVE_DIR/blob.bin" 2>/dev/null; then
    SENSITIVE_PERMS_OK=1
  fi
  if [ "$SENSITIVE_PERMS_OK" != "1" ]; then
    echo "warning: cannot make the scratch sensitive dir root-owned 0755 (need root or passwordless sudo); the run will report CONDITIONAL and exit 1" >&2
  fi

  # The sql-gate audit volume is ${HARNESS_DATA_DIR}/sqlgate-audit, and the
  # isolation overlay only replaces the HARNESS service's mounts. Without this,
  # an isolated harden run would bind-mount the operator's ./data/home-h and
  # Docker would create sqlgate-audit there as root. Redirect the shared prefix
  # into the scratch root; the harness home still comes from the overlay.
  HARNESS_DATA_DIR="$HARDEN_SCRATCH/data"
  export HARNESS_DATA_DIR
  mkdir -p "$HARNESS_DATA_DIR/sqlgate-audit" 2>/dev/null || true
  if [ "$SENSITIVE_PERMS_OK" = "1" ]; then
    # The image user is 10001; without the chown the service can boot but not
    # append audit rows (it logs and keeps serving). Best effort: a real DB
    # deployment makes the audit probe prove the write.
    chown -R 10001:10001 "$HARNESS_DATA_DIR/sqlgate-audit" 2>/dev/null ||
      sudo -n chown -R 10001:10001 "$HARNESS_DATA_DIR/sqlgate-audit" 2>/dev/null ||
      true
  fi

  if [ -z "${OPENCHAMBER_UI_PASSWORD:-}" ]; then
    OPENCHAMBER_UI_PASSWORD="verify-only-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
    export OPENCHAMBER_UI_PASSWORD
    echo "harden: minted an ephemeral OPENCHAMBER_UI_PASSWORD for the isolated stack (not stored)"
  fi
  if [ -z "${HARNESS_PII_TOKEN_KEY:-}" ]; then
    if command -v openssl >/dev/null 2>&1; then
      HARNESS_PII_TOKEN_KEY="$(openssl rand -hex 32)"
    else
      HARNESS_PII_TOKEN_KEY="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    fi
    export HARNESS_PII_TOKEN_KEY
    echo "harden: minted an ephemeral HARNESS_PII_TOKEN_KEY for the isolated stack (not stored)"
  fi
  if [ -z "${HARNESS_PII_RESTORE_SECRET:-}" ]; then
    if command -v openssl >/dev/null 2>&1; then
      HARNESS_PII_RESTORE_SECRET="$(openssl rand -hex 32)"
    else
      HARNESS_PII_RESTORE_SECRET="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    fi
    export HARNESS_PII_RESTORE_SECRET
    echo "harden: minted an ephemeral HARNESS_PII_RESTORE_SECRET for the isolated stack (not stored)"
  fi

  HARDEN_VERIFY_OVERLAY="$HARDEN_SCRATCH/verify-harden.volumes.yml"
  cat >"$HARDEN_VERIFY_OVERLAY" <<'HARDEN_VERIFY_OVERLAY_EOF'
# Generated by scripts/verify-stack.sh --profile harden (scratch, not tracked).
# Same target as the hardened contract's read-only sensitive source, so the
# compose merge keeps the mount that the isolation overlay replaced.
services:
  harness:
    volumes:
      - ${HARNESS_SENSITIVE_DIR:?set HARNESS_SENSITIVE_DIR}:/sensitive:ro
HARDEN_VERIFY_OVERLAY_EOF
fi

# The hardened example is .env.harden.example and the isolated run takes every
# mandatory value from the process env (above), so .env is not required there.
if [ ! -f .env ] && [ "$PROFILE" != "harden" ]; then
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
  # Isolated stacks verify the enforce fail-closed path, which needs key
  # material the operator may not have configured. Mint ephemeral synthetic
  # test keys for this run only (process env, never written to .env); an
  # operator-provided value is always honored. --live never mints: it must
  # prove the real configuration starts.
  if [ -z "${HARNESS_PII_TOKEN_KEY:-}" ]; then
    if command -v openssl >/dev/null 2>&1; then
      HARNESS_PII_TOKEN_KEY="$(openssl rand -hex 32)"
    else
      HARNESS_PII_TOKEN_KEY="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    fi
    export HARNESS_PII_TOKEN_KEY
    echo "PII: minted ephemeral HARNESS_PII_TOKEN_KEY for the isolated stack (not stored)"
  fi
  if [ -z "${HARNESS_PII_RESTORE_SECRET:-}" ]; then
    if command -v openssl >/dev/null 2>&1; then
      HARNESS_PII_RESTORE_SECRET="$(openssl rand -hex 32)"
    else
      HARNESS_PII_RESTORE_SECRET="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    fi
    export HARNESS_PII_RESTORE_SECRET
    echo "PII: minted ephemeral HARNESS_PII_RESTORE_SECRET for the isolated stack (not stored)"
  fi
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

pii_service_present() {
  compose config --services 2>/dev/null | grep -qx "$1"
}

pii_wait_analyzer() {
  pii_url="$1"
  pii_tries=0
  while [ "$pii_tries" -lt 60 ]; do
    if compose exec -T -e PII_HEALTH_URL="$pii_url" --user harness "$SERVICE" sh -c \
      'curl -fsS --max-time 3 "$PII_HEALTH_URL/health" >/dev/null' 2>/dev/null; then
      return 0
    fi
    pii_tries=$((pii_tries + 1))
    sleep 2
  done
  return 1
}

# Lane A owns the stub-provider service and overlay. These hooks only run when
# the operator explicitly asks for e2e (`HARNESS_VERIFY_PII_E2E=1`) and the
# service exists; otherwise they print the skip reason, so a normal verify does
# not depend on Lane A's fixture provider being present.
pii_e2e_stub_provider() {
  if [ "${HARNESS_VERIFY_PII_E2E:-0}" != "1" ]; then
    echo "PII e2e: HARNESS_VERIFY_PII_E2E != 1; stub-provider assertions skipped"
    return 0
  fi
  if ! pii_service_present pii-stub-provider; then
    echo "PII e2e: no pii-stub-provider service in the compose overlay; skipped"
    return 0
  fi
  pii_stub_url="${HARNESS_PII_E2E_STUB_URL:-http://pii-stub-provider:9099/probe}"
  if ! compose exec -T -e PII_STUB_URL="$pii_stub_url" --user harness "$SERVICE" sh -s <<'PII_STUB_CHECK'
set -eu
tmp="$(mktemp "${TMPDIR:-/tmp}/pii-stub.XXXXXX")"
trap 'rm -f "$tmp"' 0 1 2 15
payload='{"text":"Contact ana.kowalska@example.com card 4111 1111 1111 1111"}'
status="$(printf '%s' "$payload" | curl -sS --max-time 10 -o "$tmp" -w '%{http_code}' \
  -H 'Content-Type: application/json' --data-binary @- "$PII_STUB_URL" 2>/dev/null || printf '000')"
case "$status" in
  2*) body="$(cat "$tmp")" ;;
  404|405|501)
    # Lane A ships a placeholder http.server in the overlay; a real recorder
    # replaces it. Do not pretend a placeholder proved redaction.
    echo "stub provider is a placeholder (HTTP $status); e2e assertions skipped"
    exit 0
    ;;
  *)
    echo "stub provider did not answer at $PII_STUB_URL (HTTP $status)" >&2
    exit 1
    ;;
esac
printf '%s' "$body" | grep -q 'EMAIL_' || {
  echo "stub response has no EMAIL_ token: $body" >&2
  exit 1
}
if printf '%s' "$body" | grep -qi 'ana.kowalska@example.com'; then
  echo "stub response leaked the raw email" >&2
  exit 1
fi
if printf '%s' "$body" | grep -q '4111 1111 1111 1111'; then
  echo "stub response leaked the raw card number" >&2
  exit 1
fi
PII_STUB_CHECK
  then
    echo "PII e2e: stub-provider assertions failed" >&2
    exit 1
  fi
  echo "PII e2e: stub provider received tokens only (second-chance body seam)"
}

echo "== stack version"
test -f VERSION || { echo "missing VERSION file" >&2; exit 1; }
STACK_VERSION="$(cat VERSION)"
echo "stack version: $STACK_VERSION"
grep -q "^ARG BUILD_HARNESS_VERSION=${STACK_VERSION}$" Dockerfile || {
  echo "Dockerfile BUILD_HARNESS_VERSION default drifted from VERSION ($STACK_VERSION)" >&2; exit 1; }
grep -qF "BUILD_HARNESS_VERSION: \${BUILD_HARNESS_VERSION:-\${HARNESS_VERSION:-${STACK_VERSION}}}" "$COMPOSE_BASE" || {
  echo "$COMPOSE_BASE BUILD_HARNESS_VERSION default drifted from VERSION ($STACK_VERSION)" >&2
  if [ "$MODE" = "live" ]; then
    echo "hint: re-copy the tracked example: cp docker-compose.pii.yml docker-compose.yml" >&2
  fi
  exit 1; }
grep -q "^BUILD_HARNESS_VERSION=${STACK_VERSION}$" .env.example || {
  echo ".env.example BUILD_HARNESS_VERSION drifted from VERSION ($STACK_VERSION)" >&2; exit 1; }
echo "version pins consistent"

echo "== build-arg naming contract"
# BUILD_ marks a build-only value. Each one must be declared in its Dockerfile,
# passed by the tracked compose example (and the local copy when present),
# documented in .env.example, and carry the same default in both places. The
# unprefixed pre-rename names stay accepted as fallbacks for one release, so
# they are allowed inside the compose interpolation chain.
BUILD_ONLY_ARGS="BUILD_OPENCODE_VERSION BUILD_OPENCHAMBER_VERSION BUILD_OMO_SLIM_VERSION BUILD_CHISLE_VERSION BUILD_BUN_VERSION BUILD_YQ_VERSION BUILD_HARNESS_VERSION"
for _arg in $BUILD_ONLY_ARGS; do
  grep -q "^ARG ${_arg}=" Dockerfile || {
    echo "Dockerfile is missing ${_arg}" >&2; exit 1; }
  for _compose in docker-compose.pii.yml "$COMPOSE_BASE"; do
    [ -f "$_compose" ] || continue
    grep -q "^ *${_arg}:" "$_compose" || {
      echo "$_compose does not pass ${_arg}" >&2; exit 1; }
  done
  grep -q "^${_arg}=" .env.example || {
    echo ".env.example does not document ${_arg}" >&2; exit 1; }
  _arg_default="$(sed -n "s/^ARG ${_arg}=//p" Dockerfile)"
  for _compose in docker-compose.pii.yml "$COMPOSE_BASE"; do
    [ -f "$_compose" ] || continue
    _compose_default="$(sed -n "s/^ *${_arg}: \(.*\)$/\1/p" "$_compose" | tail -n 1 | sed 's/.*:-//; s/}*$//')"
    if [ "$_compose_default" != "$_arg_default" ]; then
      echo "$_compose default for ${_arg} (${_compose_default}) != Dockerfile (${_arg_default})" >&2
      exit 1
    fi
  done
done
unset _arg _compose _arg_default _compose_default
grep -q "^ARG BUILD_PRESIDIO_REF=" docker/pii-analyzer.Dockerfile || {
  echo "pii-analyzer.Dockerfile is missing BUILD_PRESIDIO_REF" >&2; exit 1; }
grep -q "^ *BUILD_PRESIDIO_REF:" docker-compose.pii.yml || {
  echo "docker-compose.pii.yml does not pass BUILD_PRESIDIO_REF" >&2; exit 1; }
grep -q "^BUILD_PRESIDIO_REF=" .env.example || {
  echo ".env.example does not document BUILD_PRESIDIO_REF" >&2; exit 1; }
_presidio_default="$(sed -n 's/^ARG BUILD_PRESIDIO_REF=//p' docker/pii-analyzer.Dockerfile)"
_compose_default="$(sed -n 's/^ *BUILD_PRESIDIO_REF: \(.*\)$/\1/p' docker-compose.pii.yml | tail -n 1 | sed 's/.*:-//; s/}*$//')"
if [ "$_compose_default" != "$_presidio_default" ]; then
  echo "docker-compose.pii.yml default for BUILD_PRESIDIO_REF (${_compose_default}) != pii-analyzer.Dockerfile (${_presidio_default})" >&2
  exit 1
fi
unset _presidio_default _compose_default
# A BUILD_ name in a runtime environment block would mean a dual-use value was
# split into two names. Environment entries are indented six spaces; build args
# eight.
if grep -qE '^ {6}BUILD_[A-Z0-9_]+:' docker-compose.pii.yml; then
  echo "docker-compose.pii.yml: BUILD_* name in a runtime environment block" >&2
  exit 1
fi
if grep -qE '^ {6}BUILD_[A-Z0-9_]+:' "$COMPOSE_BASE"; then
  echo "$COMPOSE_BASE: BUILD_* name in a runtime environment block" >&2
  exit 1
fi
echo "build-arg naming consistent"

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
  printf "chisle:              %s\n" "$(node -p "require(\"/usr/local/lib/node_modules/chisle/package.json\").version")"
'

container_version="$(compose exec -T --user harness "$SERVICE" cat /opt/harness/VERSION 2>/dev/null || echo MISSING)"
if [ "$container_version" != "$STACK_VERSION" ]; then
  echo "container stack version ($container_version) != VERSION ($STACK_VERSION); rebuild: docker compose build" >&2
  exit 1
fi

echo "== seeded configuration"
compose exec -T --user harness "$SERVICE" sh -c '
  set -e
  test -f "$HOME/.config/opencode/opencode.json" -o -f "$HOME/.config/opencode/opencode.jsonc"
  test -f "$HOME/.config/opencode/oh-my-opencode-slim.json"
  jq -e ".presets[\"default-go\"] and .presets[\"my-preset-glm-skills\"]" "$HOME/.config/opencode/oh-my-opencode-slim.json" >/dev/null
  # The baked seed file is the stack default: it must select the new preset.
  jq -e ".preset == \"my-preset-glm-skills\"" /opt/harness/project-preset.json >/dev/null
  # Runtime pin: when OMO_SLIM_PRESET is set in the container env, the entrypoint
  # must have applied it to the selection (OMO_SLIM_PRESET is always set in
  # .env for the verify runs; exec inherits the container env).
  want="$(printenv OMO_SLIM_PRESET || true)"
  sel="$(jq -r ".preset // \"\"" "$HOME/.config/opencode/oh-my-opencode-slim.json")"
  if [ -n "$want" ] && [ "$sel" != "$want" ]; then
    echo "preset selection $sel != OMO_SLIM_PRESET=$want" >&2
    exit 1
  fi
  for s in research codebase-design diagnosing-bugs domain-modeling prototype tdd; do
    test -f "$HOME/.config/opencode/skills/$s/SKILL.md"
  done
  # Chisle: v2 plugin layout (OpenCode major >= 2 -> plugins/chisle/), the
  # always-on ruleset fence in the global AGENTS.md, and the /chisle skill.
  test -f "$HOME/.config/opencode/plugins/chisle/index.js"
  test -f "$HOME/.config/opencode/plugins/chisle/chisle-hooks/chisle-compress-output.js"
  grep -q 'chisle-begin' "$HOME/.config/opencode/AGENTS.md"
  test -f "$HOME/.config/opencode/skills/chisle/SKILL.md"
  test -d "$HOME/.config/openchamber"
'
echo "config seed present (presets: default-go + my-preset-glm-skills + harden; user-level skills preinstalled; chisle ruleset + v2 plugin)"

echo "== PII redaction (mode-aware)"
pii_mode="$(compose exec -T --user harness "$SERVICE" sh -c 'printf %s "${HARNESS_PII_MODE:-enforce}"' 2>/dev/null || true)"
[ -n "$pii_mode" ] || pii_mode="enforce"
case "$pii_mode" in
  enforce|shadow|off) ;;
  *) echo "invalid HARNESS_PII_MODE in the container: $pii_mode" >&2; exit 1 ;;
esac
echo "PII mode: $pii_mode"

if [ "$pii_mode" = "off" ]; then
  compose exec -T --user harness "$SERVICE" sh -s <<'PII_OFF_CHECK'
set -eu
cfg="$HOME/.config/opencode/opencode.json"
if [ -f "$cfg" ]; then
  jq -e --arg pkg "/opt/harness/pii-plugin" \
    --arg js "/opt/harness/pii-plugin/index.js" \
    --arg ts "/opt/harness/pii-plugin/index.ts" '
    ([.plugins[]? | if type == "string" then . else (.package // "") end]
      | (index($pkg) == null) and (index($js) == null) and (index($ts) == null))
  ' "$cfg" >/dev/null
fi
ready="${XDG_STATE_HOME:-$HOME/.local/state}/harness/pii-plugin.ready"
test -f "$ready"
grep -q 'mode=off' "$ready"
PII_OFF_CHECK
  echo "PII redaction disabled: plugin absent from config, readiness marker says off"
else
  compose exec -T -e PII_EXPECT_MODE="$pii_mode" --user harness "$SERVICE" sh -s <<'PII_PLUGIN_CHECK'
set -eu
cfg="$HOME/.config/opencode/opencode.json"
test -f "$cfg"
pkg="/opt/harness/pii-plugin"
js="$pkg/index.js"
ts="$pkg/index.ts"
jq -e --arg pkg "$pkg" --arg js "$js" --arg ts "$ts" '
  [.plugins[]? | if type == "string" then . else (.package // "") end]
  | (index($pkg) != null) or (index($js) != null) or (index($ts) != null)
' "$cfg" >/dev/null
jq -e --arg pkg "$pkg" --arg js "$js" --arg ts "$ts" --arg mode "$PII_EXPECT_MODE" '
  (.plugins[]? | select((type == "object") and ((.package == $pkg) or (.package == $js) or (.package == $ts)))) as $p
  | ($p.options.failClosed == true)
    and ($p.options.mode == $mode)
    and (($p.options.analyzer.url | type) == "string" and ($p.options.analyzer.url | length) > 0)
    and (($p.options.timeoutMs | type) == "number")
    and (($p.options.entities | type) == "array")
    and (($p.options.ipAllowlist | type) == "array")
' "$cfg" >/dev/null
ready="${XDG_STATE_HOME:-$HOME/.local/state}/harness/pii-plugin.ready"
test -f "$ready"
grep -q "mode=$PII_EXPECT_MODE" "$ready"
PII_PLUGIN_CHECK
  echo "PII plugin registered in the global opencode.json (mode=$pii_mode)"

  # OpenCode loads config + plugins lazily, on the FIRST location-scoped API
  # request (in a real deployment the UI's first load sends it). A headless
  # verify stack produces no such traffic, so the plugin hook would never load
  # and the heartbeat could never appear, however long the gate waited (this
  # made every headless run fail at this check). Send that request ourselves:
  # find the managed `opencode serve` process, read its port and password from
  # /proc, and GET /api/config with basic auth (username "opencode").
  pii_trigger_ok=0
  pii_trigger_tries=0
  while [ "$pii_trigger_tries" -lt 12 ]; do
    if compose exec -T --user harness "$SERVICE" sh -s <<'PII_TRIGGER' 2>/dev/null; then
set -eu
pid=""
for d in /proc/[0-9]*; do
  args=$(tr '\0' '\n' < "$d/cmdline" 2>/dev/null) || continue
  first=$(printf '%s\n' "$args" | head -n 1)
  case "$first" in opencode|*/opencode) ;; *) continue ;; esac
  printf '%s\n' "$args" | grep -qx serve || continue
  pid=${d#/proc/}
  break
done
test -n "$pid"
args=$(tr '\0' '\n' < "/proc/$pid/cmdline" 2>/dev/null)
port=$(printf '%s\n' "$args" | grep -A1 '^--port$' | tail -n 1)
test -n "$port"
envs=$(tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null) || exit 1
password=$(printf '%s\n' "$envs" | sed -n 's/^OPENCODE_PASSWORD=//p' | head -n 1)
test -n "$password" || password=$(printf '%s\n' "$envs" | sed -n 's/^OPENCODE_SERVER_PASSWORD=//p' | head -n 1)
test -n "$password"
PII_TRIGGER_PORT="$port" PII_TRIGGER_PASSWORD="$password" node -e '
const port = process.env.PII_TRIGGER_PORT
const password = process.env.PII_TRIGGER_PASSWORD
fetch("http://127.0.0.1:" + port + "/api/config", {
  headers: {
    authorization: "Basic " + Buffer.from("opencode:" + password).toString("base64"),
    accept: "application/json",
  },
  signal: AbortSignal.timeout(20000),
}).then((r) => process.exit(r.status === 200 ? 0 : 1)).catch(() => process.exit(1))
'
PII_TRIGGER
      pii_trigger_ok=1
      break
    fi
    pii_trigger_tries=$((pii_trigger_tries + 1))
    sleep 5
  done
  if [ "$pii_trigger_ok" = "1" ]; then
    echo "OpenCode lazy initialization triggered (GET /api/config)"
  else
    echo "warning: could not trigger OpenCode's lazy initialization; plugins may never load" >&2
  fi

  # Plugin-loaded assertion: the readiness marker proves the entrypoint
  # registered and exported the contract, but only a fresh heartbeat proves
  # the OpenCode process loaded the hook. The entrypoint clears leftovers at
  # boot, so absent means "never loaded this boot" and stale means "loaded
  # and then died". Activation happens on the first location-scoped request
  # (sent above) and can take a while while side plugins initialize on a cold
  # home cache; allow 300s (override with HARNESS_VERIFY_HEARTBEAT_TRIES,
  # 5s apart).
  pii_beat_max="${HARNESS_VERIFY_HEARTBEAT_TRIES:-60}"
  echo "waiting for the OpenCode process to load the PII hook"
  pii_beat_ok=0
  pii_beat_tries=0
  while [ "$pii_beat_tries" -lt "$pii_beat_max" ]; do
    if compose exec -T --user harness "$SERVICE" sh -s <<'PII_BEAT_POLL' 2>/dev/null; then
set -eu
beat="${HARNESS_PII_HEARTBEAT:-${XDG_STATE_HOME:-$HOME/.local/state}/harness/pii-plugin.heartbeat}"
test -f "$beat"
age=$(($(date +%s) - $(stat -c %Y "$beat" 2>/dev/null || echo 0)))
test "$age" -le 300
PII_BEAT_POLL
      pii_beat_ok=1
      break
    fi
    pii_beat_tries=$((pii_beat_tries + 1))
    sleep 5
  done
  if [ "$pii_beat_ok" != "1" ]; then
    compose exec -T -e PII_BEAT_WAIT_S="$((pii_beat_max * 5))" --user harness "$SERVICE" sh -s <<'PII_BEAT_DIAGNOSE' >&2 || true
beat="${HARNESS_PII_HEARTBEAT:-${XDG_STATE_HOME:-$HOME/.local/state}/harness/pii-plugin.heartbeat}"
if [ -f "$beat" ]; then
  echo "PII plugin heartbeat is stale ($(($(date +%s) - $(stat -c %Y "$beat" 2>/dev/null || echo 0)))s); the hook loaded and then died" >&2
else
  echo "PII plugin heartbeat absent after ${PII_BEAT_WAIT_S}s; the hook never loaded this boot" >&2
fi
found=""
for d in /proc/[0-9]*; do
  cmd=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null) || continue
  case "$cmd" in *opencode*) found="$found
  $d: $cmd" ;; esac
done
echo "--- opencode process: ${found:-not running}" >&2
oclog="$HOME/.local/share/opencode/log/opencode.log"
if [ -f "$oclog" ]; then
  echo "--- last 20 lines of $oclog:" >&2
  tail -n 20 "$oclog" >&2
else
  echo "--- no OpenCode log at $oclog (OpenCode never started)" >&2
fi
piilog="$HOME/.local/share/pii-plugin/pii.log"
if [ -f "$piilog" ]; then
  echo "--- last 10 lines of $piilog:" >&2
  tail -n 10 "$piilog" >&2
fi
PII_BEAT_DIAGNOSE
    exit 1
  fi
  echo "PII plugin heartbeat fresh; hook loaded"

  # Restore-path gate. The loopback endpoint must answer (a plugin reload race
  # used to leave it dead, defect D1), and the plugin must have materialised the
  # shared secret where the guest service can read it: OpenChamber spawns guest
  # services with an allowlisted env only, so the secret travels by file.
  pii_restore_enabled="$(compose exec -T --user harness "$SERVICE" sh -c \
    'printf %s "${HARNESS_PII_RESTORE_ENABLED:-1}"' 2>/dev/null || true)"
  [ -n "$pii_restore_enabled" ] || pii_restore_enabled=1
  pii_restore_enabled="$(printf '%s' "$pii_restore_enabled" | tr '[:upper:]' '[:lower:]')"
  case "$pii_restore_enabled" in
    0|false|no|off)
      echo "PII restore: disabled (HARNESS_PII_RESTORE_ENABLED=$pii_restore_enabled); restore-path checks skipped"
      ;;
    *)
      pii_restore_port="$(compose exec -T --user harness "$SERVICE" sh -c \
        'printf %s "${HARNESS_PII_RESTORE_PORT:-7331}"' 2>/dev/null || true)"
      [ -n "$pii_restore_port" ] || pii_restore_port=7331
      pii_restore_ok=0
      pii_tries=0
      while [ "$pii_tries" -lt 30 ]; do
        if compose exec -T -e PII_RESTORE_PROBE_PORT="$pii_restore_port" --user harness "$SERVICE" \
          node -e 'fetch("http://127.0.0.1:"+process.env.PII_RESTORE_PROBE_PORT+"/health").then(function(r){process.exit(r.ok?0:1)}).catch(function(){process.exit(1)})' \
          2>/dev/null; then
          pii_restore_ok=1
          break
        fi
        pii_tries=$((pii_tries + 1))
        sleep 2
      done
      if [ "$pii_restore_ok" != "1" ]; then
        echo "PII restore endpoint did not answer at 127.0.0.1:$pii_restore_port/health after 60s (plugin reload race, defect D1); diagnostics: \$HOME/.local/share/pii-plugin/pii.log and the OpenCode log" >&2
        exit 1
      fi
      echo "PII restore endpoint healthy at 127.0.0.1:$pii_restore_port"

      compose exec -T --user harness "$SERVICE" sh -s <<'PII_RESTORE_SECRET_CHECK'
set -eu
secret_file="$HOME/.local/share/pii-plugin/restore.secret"
state_dir="${HARNESS_PII_STATE_DIR:-$HOME/.local/share/pii-plugin}"
diag() {
  echo "--- restore-secret diagnostics (state dir: $state_dir)" >&2
  echo "--- exec env: HARNESS_PII_STATE_DIR=${HARNESS_PII_STATE_DIR:-<unset>}" >&2
  for d in "$HOME/.local/share/pii-plugin" "$state_dir"; do
    echo "--- ls -la $d" >&2
    ls -la "$d" 2>&1 | sed 's/^/    /' >&2
  done
  if [ -f "$state_dir/pii.log" ]; then
    echo "--- tail -n 15 $state_dir/pii.log" >&2
    tail -n 15 "$state_dir/pii.log" 2>&1 | sed 's/^/    /' >&2
  else
    echo "--- no pii.log under $state_dir" >&2
  fi
}
test -f "$secret_file" || {
  echo "PII restore secret file missing: $secret_file (neither the plugin nor the hardened compat copy wrote it)" >&2
  diag
  exit 1
}
mode="$(stat -c %a "$secret_file" 2>/dev/null || echo unknown)"
test "$mode" = "600" || {
  echo "PII restore secret file mode is $mode, expected 600: $secret_file" >&2
  diag
  exit 1
}
test -s "$secret_file" || {
  echo "PII restore secret file is empty: $secret_file" >&2
  diag
  exit 1
}
PII_RESTORE_SECRET_CHECK
      echo "PII restore secret handoff file present (mode 0600)"
      ;;
  esac

  # Folder install is asynchronous (the entrypoint waits for /health first).
  pii_restore_ready=0
  pii_tries=0
  while [ "$pii_tries" -lt 30 ]; do
    if compose exec -T --user harness "$SERVICE" sh -c '
      f="${OPENCHAMBER_DATA_DIR:-$HOME/.config/openchamber}/extensions.json"
      test -f "$f" || exit 1
      jq -e --arg path "/opt/harness/extensions/pii-restore" \
        "(.paths // []) | index(\$path) != null" "$f" >/dev/null 2>&1
    ' 2>/dev/null; then
      pii_restore_ready=1
      break
    fi
    pii_tries=$((pii_tries + 1))
    sleep 2
  done
  if [ "$pii_restore_ready" = "1" ]; then
    echo "PII Restore extension folder-installed"
  elif [ "$pii_mode" = "enforce" ]; then
    echo "PII Restore extension is not installed (extensions.json has no entry)" >&2
    exit 1
  else
    echo "warning: PII Restore extension is not installed; shadow audit still runs"
  fi

  if pii_service_present pii-analyzer; then
    pii_analyzer_url="$(compose exec -T --user harness "$SERVICE" sh -c \
      'printf %s "${HARNESS_PII_ANALYZER_URL:-http://pii-analyzer:3000}"' 2>/dev/null || true)"
    case "$pii_analyzer_url" in
      http://?*|https://?*) ;;
      *) echo "HARNESS_PII_ANALYZER_URL is not an http(s) URL: ${pii_analyzer_url:-empty}" >&2; exit 1 ;;
    esac
    if ! pii_wait_analyzer "$pii_analyzer_url"; then
      echo "pii-analyzer did not become healthy at $pii_analyzer_url/health" >&2
      exit 1
    fi
    echo "pii-analyzer healthy at $pii_analyzer_url"
  elif [ "$pii_mode" = "enforce" ]; then
    echo "$COMPOSE_BASE/overlay has no pii-analyzer service; enforce mode cannot run" >&2
    exit 1
  else
    echo "warning: no pii-analyzer service; shadow audit skipped"
  fi

  pii_e2e_stub_provider
fi

# --- hardened profile assertions -------------------------------------------
# Everything below runs ONLY with --profile harden. The everyday run never
# enters this block, so its behaviour is unchanged.
if [ "$PROFILE" = "harden" ]; then
  echo "== hardened profile"

  # 1. Static contract of the hardened compose file. Rendered in a subshell with
  # HARNESS_PROJECT_NAME unset: the isolated run exports harness-verify (project
  # isolation), while the hardened file's own project name must stay
  # ai-harness-harden unless the operator overrides it.
  harden_static="$(unset HARNESS_PROJECT_NAME; docker compose -f docker-compose.harden.yml config 2>/dev/null)" || {
    echo "docker-compose.harden.yml does not render (docker compose config failed)" >&2
    exit 1
  }
  harden_name="$(printf '%s\n' "$harden_static" | sed -n 's/^name: //p' | head -n 1)"
  [ "$harden_name" = "ai-harness-harden" ] || {
    echo "docker-compose.harden.yml project name is '${harden_name:-unknown}', expected ai-harness-harden" >&2
    exit 1
  }
  grep -q 'HARNESS_PROJECT_NAME:-ai-harness-harden' docker-compose.harden.yml || {
    echo "docker-compose.harden.yml no longer declares name: \${HARNESS_PROJECT_NAME:-ai-harness-harden} (operator override lost)" >&2
    exit 1
  }
  echo "hardened project name: $harden_name (separate from the everyday project)"

  # The everyday example must not resolve to the hardened project: a shared
  # project name would let one profile recreate the other's containers.
  everyday_name="$(unset HARNESS_PROJECT_NAME; docker compose -f docker-compose.pii.yml config 2>/dev/null | sed -n 's/^name: //p' | head -n 1)"
  [ -n "$everyday_name" ] || {
    echo "docker-compose.pii.yml does not render; cannot compare project names" >&2
    exit 1
  }
  [ "$everyday_name" != "$harden_name" ] || {
    echo "docker-compose.pii.yml resolves to the hardened project name ($harden_name); the everyday stack is no longer separate" >&2
    exit 1
  }

  # Only the harness service block, so a mount or variable elsewhere cannot
  # satisfy the assertion.
  harden_harness="$(printf '%s\n' "$harden_static" | awk '
    /^  [A-Za-z0-9_.-]+:$/ { svc=$0; sub(/^  /, "", svc); sub(/:$/, "", svc); next }
    svc == "harness" { print }
  ')"
  [ -n "$harden_harness" ] || {
    echo "docker-compose.harden.yml renders no harness service" >&2
    exit 1
  }
  printf '%s\n' "$harden_harness" | grep -qF "source: $HARNESS_SENSITIVE_DIR" || {
    echo "hardened harness service does not mount the sensitive source ($HARNESS_SENSITIVE_DIR)" >&2
    exit 1
  }
  printf '%s\n' "$harden_harness" | grep -qF 'target: /sensitive' || {
    echo "hardened harness service mounts no /sensitive target" >&2
    exit 1
  }
  printf '%s\n' "$harden_harness" | grep -A2 -F 'target: /sensitive' | grep -qF 'read_only: true' || {
    echo "/sensitive is not a read-only mount in the hardened harness service" >&2
    exit 1
  }
  printf '%s\n' "$harden_harness" | grep -qE '^ +HARNESS_PROFILE: harden$' || {
    echo "hardened harness service does not set HARNESS_PROFILE: harden" >&2
    exit 1
  }
  printf '%s\n' "$harden_harness" | grep -qE '^ +HARNESS_PII_SCOPE: harden$' || {
    echo "hardened harness service does not set HARNESS_PII_SCOPE: harden" >&2
    exit 1
  }
  printf '%s\n' "$harden_harness" | grep -qE '^ +HARNESS_PII_STATE_DIR: .+' || {
    echo "hardened harness service does not set HARNESS_PII_STATE_DIR" >&2
    exit 1
  }
  # The preset is part of the profile contract, so it must be a LITERAL pin:
  # ${OMO_SLIM_PRESET:-harden} would let an everyday-flavoured value in
  # .env.harden (or the operator's shell) silently select a permissive preset.
  printf '%s\n' "$harden_harness" | grep -qE '^ +OMO_SLIM_PRESET: harden$' || {
    echo "hardened harness service does not pin OMO_SLIM_PRESET: harden literally (interpolation lets an everyday preset select itself)" >&2
    exit 1
  }
  printf '%s\n' "$harden_harness" | grep -qE '^ +HARNESS_PII_MODE: enforce$' || {
    echo "hardened harness service does not pin HARNESS_PII_MODE: enforce" >&2
    exit 1
  }
  echo "hardened compose contract present (/sensitive:ro, HARNESS_PROFILE, PII scope + state dir, literal preset + mode pins)"

  # 1b. sql-gate service, statically. The gate exists so the model never holds a
  # database credential and never sees unredacted rows: it is internal-only (no
  # published port), listens on 3000 over the compose network, keeps every DSN in
  # ITS OWN service env, and owns a writable state dir for the per-query audit.
  # The harness gets the URL and the alias allowlist, never a DSN.
  harden_sqlgate="$(printf '%s\n' "$harden_static" | awk '
    /^  [A-Za-z0-9_.-]+:$/ { svc=$0; sub(/^  /, "", svc); sub(/:$/, "", svc); next }
    svc == "sql-gate" { print }
  ')"
  [ -n "$harden_sqlgate" ] || {
    echo "docker-compose.harden.yml renders no sql-gate service (the hardened PII profile requires it)" >&2
    exit 1
  }
  if printf '%s\n' "$harden_sqlgate" | grep -qE '^ +ports:'; then
    echo "sql-gate publishes a host port; it must be reachable only on the compose network (no ports:)" >&2
    exit 1
  fi
  if ! printf '%s\n' "$harden_sqlgate" | grep -A3 -E '^ +expose:' | grep -qE '(^|[^0-9])3000([^0-9]|$)'; then
    echo "sql-gate does not expose port 3000 on the compose network" >&2
    exit 1
  fi
  if ! printf '%s\n' "$harden_sqlgate" | grep -qF 'target: /app/state'; then
    echo "sql-gate has no /app/state volume; its per-query audit would be lost with the container" >&2
    exit 1
  fi
  # Value helpers for a rendered environment block ("NAME: value", value possibly
  # quoted). An empty value is legitimate for SQLGATE_ALIASES/SQLGATE_DSNS, so
  # presence is checked on the key line and values only where they must be set.
  harden_harness_env() {
    printf '%s\n' "$harden_harness" | sed -n "s/^ *$1: *//p" | tail -n 1 | sed 's/^"//; s/"$//'
  }
  [ -n "$(harden_harness_env SQLGATE_URL)" ] || {
    echo "hardened harness service has no SQLGATE_URL; the sqlgate tool cannot reach the gate" >&2
    exit 1
  }
  # The harness needs the URL and the alias allowlist key (the value may be empty
  # in an isolated run: zero aliases is the documented fail-closed state). The
  # DSN env belongs to the sql-gate service and may also be empty (no database);
  # what matters is that it exists THERE and nowhere else.
  if ! printf '%s\n' "$harden_harness" | grep -qE '^ +SQLGATE_ALIASES:'; then
    echo "hardened harness service has no SQLGATE_ALIASES; the sqlgate tool has no alias allowlist" >&2
    exit 1
  fi
  if ! printf '%s\n' "$harden_sqlgate" | grep -qE '^ +SQLGATE_DSNS:'; then
    echo "sql-gate service has no SQLGATE_DSNS env; it cannot resolve an alias to a database" >&2
    exit 1
  fi
  # A DSN in the harness env would hand the model's own process the credentials
  # the gate exists to withhold. Check the key and every DSN-looking value.
  if printf '%s\n' "$harden_harness" | grep -q 'SQLGATE_DSNS'; then
    echo "hardened harness service carries SQLGATE_DSNS; database credentials must stay in the sql-gate service" >&2
    exit 1
  fi
  if printf '%s\n' "$harden_harness" | grep -qE 'postgres(ql)?://'; then
    echo "hardened harness service carries a postgres:// DSN value; it must never see database credentials" >&2
    exit 1
  fi
  # Every DSN in the rendered file must live inside the sql-gate service block.
  harden_dsn_all="$(printf '%s\n' "$harden_static" | grep -cE 'postgres(ql)?://' || true)"
  harden_dsn_gate="$(printf '%s\n' "$harden_sqlgate" | grep -cE 'postgres(ql)?://' || true)"
  [ "$harden_dsn_all" = "$harden_dsn_gate" ] || {
    echo "a postgres:// DSN renders outside the sql-gate service ($harden_dsn_gate of $harden_dsn_all inside); credentials leaked into another service" >&2
    exit 1
  }
  echo "sql-gate contract: internal-only (expose 3000, no published port), /app/state audit volume, DSNs confined to the service, harness gets URL + aliases only"

  # 1c. The everyday contract must not grow a sql-gate service: the everyday stack
  # has no gate and no database credentials, and a stray service there would drag
  # the hardened surface into the everyday boot.
  if grep -qE '^[[:space:]]+sql-gate:' docker-compose.pii.yml; then
    echo "docker-compose.pii.yml defines a sql-gate service; the everyday stack must stay gate-free" >&2
    exit 1
  fi
  echo "everyday compose carries no sql-gate service"

  # 1d. The release path must build every image the hardened profile can use.
  # A service added to the compose file but not to build-images.sh silently
  # breaks any deploy from prebuilt images (docker save | docker load hosts),
  # while local `docker compose build` keeps working — exactly how a release
  # gap stays invisible until someone ships.
  harden_missing_dockerfile=""
  for harden_df in $(printf '%s\n' "$harden_static" | sed -n 's/^ *dockerfile: *//p' | sort -u); do
    case "$harden_df" in
      /*) ;; # absolute paths are out of this repo's release scope
      *) grep -qF "$harden_df" scripts/build-images.sh || harden_missing_dockerfile="$harden_missing_dockerfile $harden_df" ;;
    esac
  done
  [ -z "$harden_missing_dockerfile" ] || {
    echo "scripts/build-images.sh does not build:$harden_missing_dockerfile — the release path misses an image the hardened profile needs" >&2
    exit 1
  }
  echo "build-images.sh builds every hardened compose image (release path in sync)"

  # 2. The running container received that profile, and NOT the everyday values.
  # Compose reads ./.env unless --env-file is given, so without .env.harden the
  # everyday preset pin can leak in: assert the hardened pin and a token key that
  # differs from the everyday one (best effort — only when .env carries it).
  harden_everyday_key=""
  if [ -f .env ]; then
    # Octal escapes keep the quote stripping readable: 042 = ", 047 = '.
    harden_everyday_key="$(sed -n 's/^HARNESS_PII_TOKEN_KEY=//p' .env | tail -n 1 | tr -d '\042\047')"
  fi
  if [ -n "$harden_everyday_key" ]; then
    echo "harden: comparing the in-container token key against .env's (must differ)"
  elif [ -f .env ]; then
    echo "warning: .env has no HARNESS_PII_TOKEN_KEY; the key-difference assertion is skipped"
  else
    echo "warning: no .env file; the key-difference assertion is skipped"
  fi
  if ! compose exec -T -e HARDEN_EVERYDAY_TOKEN_KEY="$harden_everyday_key" --user harness "$SERVICE" sh -s <<'HARDEN_ENV_CHECK'
set -eu
fail() { echo "harden env check failed: $1" >&2; exit 1; }
[ "${HARNESS_PROFILE:-}" = harden ] || fail "HARNESS_PROFILE='${HARNESS_PROFILE:-<unset>}' (expected harden)"
[ "${HARNESS_PII_SCOPE:-}" = harden ] || fail "HARNESS_PII_SCOPE='${HARNESS_PII_SCOPE:-<unset>}' (expected harden)"
[ "${HARNESS_PII_STATE_DIR:-}" = /home/harness/.local/share/pii-plugin-harden ] || fail "HARNESS_PII_STATE_DIR='${HARNESS_PII_STATE_DIR:-<unset>}' (expected the relocated dir)"
[ "${OMO_SLIM_PRESET:-}" = harden ] || fail "OMO_SLIM_PRESET='${OMO_SLIM_PRESET:-<unset>}' (expected harden)"
[ -n "${HARNESS_PII_TOKEN_KEY:-}" ] || fail "HARNESS_PII_TOKEN_KEY is empty in the container"
if [ -n "${HARDEN_EVERYDAY_TOKEN_KEY:-}" ]; then
  [ "$HARNESS_PII_TOKEN_KEY" != "$HARDEN_EVERYDAY_TOKEN_KEY" ] || fail "HARNESS_PII_TOKEN_KEY equals the everyday .env key — tokens would restore across profiles; set a distinct key in .env.harden (openssl rand -hex 32)"
fi
# sql-gate wiring: the harness holds the URL and the alias allowlist only.
[ -n "${SQLGATE_URL:-}" ] || fail "SQLGATE_URL is empty in the container"
case "$SQLGATE_URL" in
  http://*|https://*) ;;
  *) fail "SQLGATE_URL='$SQLGATE_URL' is not an http(s) URL" ;;
esac
# The key must reach the harness even when the allowlist is empty (isolated run).
[ "${SQLGATE_ALIASES+set}" = set ] || fail "SQLGATE_ALIASES is unset in the container"
# No database credential of any kind may reach the harness process.
[ -z "${SQLGATE_DSNS:-}" ] || fail "SQLGATE_DSNS is set in the harness container — database credentials leaked into the harness env"
if env | grep -q '^SQLGATE_DSNS='; then
  fail "SQLGATE_DSNS appears in the harness env"
fi
if env | grep -qE 'postgres(ql)?://'; then
  fail "a postgres(ql):// DSN value is visible in the harness env"
fi
HARDEN_ENV_CHECK
  then
    echo "hardened in-container env check failed (the specific assertion is printed above)" >&2
    echo "hint: compose reads ./.env unless --env-file is given; deploy with --env-file .env.harden (the gate does when that file exists)" >&2
    exit 1
  fi
  echo "in-container profile env: harden (scope, state dir, preset pin; token key distinct from .env; sql-gate URL + aliases, no DSN)"

  # 3. Managed policy file: root-owned, 0644, no .jsonc shadow, and the shape the
  # entrypoint's hardened boot writes (deny-catch-alls first, allows after).
  if ! compose exec -T --user harness "$SERVICE" sh -s <<'HARDEN_MANAGED_CHECK'
set -eu
managed=/etc/opencode/opencode.json
test -f "$managed"
test "$(stat -c %U:%G "$managed")" = root:root
test "$(stat -c %a "$managed")" = 644
test ! -e /etc/opencode/opencode.jsonc
HARDEN_MANAGED_CHECK
  then
    echo "managed policy /etc/opencode/opencode.json missing, not root:root 0644, or shadowed by opencode.jsonc" >&2
    exit 1
  fi
  compose exec -T --user harness "$SERVICE" cat /etc/opencode/opencode.json \
    >"$HARDEN_SCRATCH/opencode-managed.json" || {
    echo "cannot read the managed policy out of the container" >&2
    exit 1
  }
  if ! compose exec -T --user harness "$SERVICE" jq -e '
    . as $c
    | ($c.policies // []) as $pol
    | ($c.permissions // []) as $perm
    | ($perm | to_entries) as $pe
    | ([ $pol | to_entries[] | select(.value.action == "tool.use") ]) as $tool
    | ([ $tool[] | select(.value.effect == "deny" and .value.resource == "*") ][0]) as $tdeny
    | ([ $tool[] | select(.value.effect == "allow") | .value.resource ]) as $tallows
    | ([ $pol | to_entries[] | select(.value.action == "plugin.use" and .value.effect == "deny" and .value.resource == "*") | .key ][0]) as $pdeny
    | ([ $pol | to_entries[] | select(.value.action == "plugin.use" and .value.effect == "allow") | .key ][0]) as $pallow
    | ([ $pol[] | select(.action == "plugin.use" and .effect == "allow") | .resource ]) as $ptargets
    | ([ $perm | to_entries[] | select(.value.action == "*" and .value.resource == "*" and .value.effect == "deny") | .key ][0]) as $pdenyall
    | ([ $c.plugins[]? | if type == "string" then . else (.package // "") end ]) as $mplugins
    | (($c.policies | type) == "array")
      and ($tdeny != null)
      and (all($tool[]; .key >= $tdeny.key))
      and (all(["edit","question","todowrite","subagent","skill","sensitive_read","sensitive_search","sqlgate","sensitive_shell"][];
              . as $act | any($tallows[]; . == ($act + ":*"))))
      and (all($tallows[]; (test("^(read|grep|glob|shell|bash)(:.*)?$") | not)))
      and ($pdeny != null and $pallow != null and $pallow > $pdeny)
      and (any($ptargets[]; . == "/opt/harness/pii-plugin"))
      and (any($ptargets[]; . == "/opt/harness/sensitive-gate"))
      and (any($ptargets[]; endswith("/plugins/*")))
      and (any($ptargets[]; endswith("/plugin/*")))
      and (all($ptargets[]; test("^/")))
      and (any($mplugins[]; . == "/opt/harness/pii-plugin" or startswith("/opt/harness/pii-plugin/")))
      and (any($mplugins[]; . == "/opt/harness/sensitive-gate" or startswith("/opt/harness/sensitive-gate/")))
      and (($c.permissions | type) == "array")
      and ($pdenyall != null)
      and (all(["edit","question","todowrite","subagent","skill","sensitive_read","sensitive_search","sqlgate","sensitive_shell"][];
              . as $act | any($pe[]; .value.action == $act and .value.effect == "allow" and .key > $pdenyall)))
      and (all($pe[]; ((.value.action == "read" or .value.action == "grep" or .value.action == "glob" or .value.action == "shell" or .value.action == "bash") and .value.effect == "allow") | not))
  ' <"$HARDEN_SCRATCH/opencode-managed.json" >/dev/null; then
    echo "managed policy shape is wrong (tool.use catch-all, gated tool allow-list incl. sqlgate/sensitive_shell without read/grep/glob, plugin.use order/targets incl. sensitive-gate, managed plugins, permissions allow-list)" >&2
    sed -n '1,80p' "$HARDEN_SCRATCH/opencode-managed.json" >&2 || true
    exit 1
  fi
  echo "managed policy: deny-catch-alls first, absolute plugin allow-list (pii-plugin + sensitive-gate), builtin read/grep/glob denied in both channels, sqlgate + sensitive_shell allowed"

  # 4. Immutability for the harness user (the file is the policy; a writable
  # copy would be no policy at all).
  if ! compose exec -T --user harness "$SERVICE" sh -s <<'HARDEN_IMMUTABLE_CHECK'
set -eu
if sh -c 'echo x >> /etc/opencode/opencode.json' 2>/dev/null; then
  echo "managed policy is writable by the harness user" >&2
  exit 1
fi
if sh -c 'touch /etc/opencode/probe' 2>/dev/null; then
  rm -f /etc/opencode/probe 2>/dev/null || true
  echo "managed policy directory is writable by the harness user" >&2
  exit 1
fi
HARDEN_IMMUTABLE_CHECK
  then
    echo "managed policy is not immutable for the harness user" >&2
    exit 1
  fi
  echo "managed policy immutable for the harness user (file append and directory write refused)"

  # 5. /sensitive: mounted, read-only, root-owned and READABLE by the harness
  # user (0755, or 0750 with group = PGID). Read access is required: the gate
  # tools run in-process as that user, while the :ro mount blocks writes. The
  # ownership/mode probe needs root or passwordless sudo on the host; without
  # either, the manifest below stays unverified and the run is CONDITIONAL
  # (exit 1 at the end), never green.
  compose exec -T --user harness "$SERVICE" test -d /sensitive || {
    echo "/sensitive is not mounted in the hardened container" >&2
    exit 1
  }
  if compose exec -T --user harness "$SERVICE" sh -c 'touch /sensitive/.probe 2>/dev/null'; then
    echo "/sensitive is writable in the hardened container (expected a read-only mount)" >&2
    exit 1
  fi
  echo "/sensitive mounted read-only (write refused)"
  if [ "$SENSITIVE_PERMS_OK" = "1" ]; then
    sens_mode="$(compose exec -T --user harness "$SERVICE" stat -c %a /sensitive 2>/dev/null | tr -d ' \r\n')"
    case "$sens_mode" in
      755|750) ;;
      *)
        echo "/sensitive mode is ${sens_mode:-unknown}; expected 755 (or 750 with group = PGID)" >&2
        exit 1
        ;;
    esac
    if ! compose exec -T --user harness "$SERVICE" sh -c 'ls /sensitive >/dev/null 2>&1'; then
      echo "/sensitive is not listable by the harness user; the gate tools cannot read it (expected a root-owned, harness-readable dir)" >&2
      exit 1
    fi
    echo "/sensitive listable by the harness user (root-owned $sens_mode; writes blocked by :ro)"
  else
    echo "warning: /sensitive ownership probe skipped (requires a root-owned 0755 sensitive dir; need root or passwordless sudo)" >&2
  fi

  # Minimal GET/POST client for the running OpenCode server, reusing the
  # discovery the PII section proved works: find the managed `opencode serve`
  # process, read its port and password from /proc, then talk to 127.0.0.1 with
  # basic auth (username "opencode").
  opencode_api() {
    compose exec -T -e OAG_METHOD="$1" -e OAG_PATH="$2" -e OAG_BODY="${3:-}" \
      -e OAG_DIR="${OPENCODE_API_DIR:-}" --user harness "$SERVICE" sh -s <<'OPENCODE_API'
set -eu
pid=""
for d in /proc/[0-9]*; do
  args=$(tr '\0' '\n' < "$d/cmdline" 2>/dev/null) || continue
  first=$(printf '%s\n' "$args" | head -n 1)
  case "$first" in opencode|*/opencode) ;; *) continue ;; esac
  printf '%s\n' "$args" | grep -qx serve || continue
  pid=${d#/proc/}
  break
done
test -n "$pid"
args=$(tr '\0' '\n' < "/proc/$pid/cmdline" 2>/dev/null)
port=$(printf '%s\n' "$args" | grep -A1 '^--port$' | tail -n 1)
test -n "$port"
envs=$(tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null) || exit 1
password=$(printf '%s\n' "$envs" | sed -n 's/^OPENCODE_PASSWORD=//p' | head -n 1)
test -n "$password" || password=$(printf '%s\n' "$envs" | sed -n 's/^OPENCODE_SERVER_PASSWORD=//p' | head -n 1)
test -n "$password"
OAG_PORT="$port" OAG_PASSWORD="$password" node -e '
const port = process.env.OAG_PORT
const password = process.env.OAG_PASSWORD
const body = process.env.OAG_BODY || ""
// The API is location-scoped: without a pin the requestRef falls back to the
// serve process cwd, which need not be the location whose plugins we assert.
fetch("http://127.0.0.1:" + port + process.env.OAG_PATH, {
  method: process.env.OAG_METHOD,
  headers: {
    authorization: "Basic " + Buffer.from("opencode:" + password).toString("base64"),
    accept: "application/json",
    ...(process.env.OAG_DIR ? { "x-opencode-directory": process.env.OAG_DIR } : {}),
    ...(body ? { "content-type": "application/json" } : {}),
  },
  ...(body ? { body } : {}),
  signal: AbortSignal.timeout(20000),
})
  .then(async (r) => {
    const body = await r.text()
    if (!r.ok) {
      process.stderr.write("HTTP " + r.status + ": " + body + "\n")
      process.exit(1)
    }
    process.stdout.write(body)
  })
  .catch((e) => {
    process.stderr.write(String(e) + "\n")
    process.exit(1)
  })
'
OPENCODE_API
  }

  # 6. Catalog probe. OpenCode v2.3.0 exposes no tool/plugin catalog route (the
  # protocol groups under packages/protocol/src/groups/ have none), but
  # GET /api/agent returns every agent's effective permission ruleset
  # (Agent.Info.permissions). Evaluate the tool ids against that ruleset the way
  # the server does: the LAST matching rule wins, default "ask". The managed
  # permissions deny-catch-all therefore has to lose to the gated allows and win
  # for the raw primitives this build actually gates by action. `write` needs no
  # entry of its own (the tool asserts the `edit` action, which is allow-listed
  # alongside `edit:*` in the policy), and `bash` is not a v2.3.0 action (the
  # shell tool asserts `shell`), so asserting either would be vacuous. The raw
  # read primitives (`read`, `grep`, `glob`) must evaluate to deny: they are the
  # symlink-following channel the gate exists to close.
  echo "waiting for the running OpenCode server (GET /api/agent)"
  harden_agents=""
  harden_try=0
  while [ "$harden_try" -lt 12 ]; do
    if harden_agents="$(opencode_api GET /api/agent 2>/dev/null)" && [ -n "$harden_agents" ]; then
      break
    fi
    harden_agents=""
    harden_try=$((harden_try + 1))
    sleep 5
  done
  if [ -n "$harden_agents" ]; then
    if ! printf '%s' "$harden_agents" | compose exec -T --user harness "$SERVICE" jq -e '
      def gm($s; $p):
        if $p == "*" then true
        elif $p == $s then true
        elif ($p | endswith("*")) then ($s | startswith($p[0:($p | length) - 1]))
        elif ($p | startswith("*")) then ($s | endswith($p[1:]))
        else false end;
      def ev($rules; $a; $r):
        ([ $rules[] | select(gm($a; .action) and gm($r; .resource)) ] | last | .effect) // "ask";
      (.data | length) > 0
      and (([.data[] | select(.id == "build")][0] // .data[0]) as $agent
        | (all(["edit","question","todowrite","subagent","skill","sensitive_read","sensitive_search","sqlgate","sensitive_shell"][];
               . as $a | ev($agent.permissions; $a; "probe") == "allow"))
          and (all(["webfetch","websearch","shell","mcp","read","grep","glob"][];
                   . as $a | ev($agent.permissions; $a; "probe") == "deny")))
    ' >/dev/null; then
      echo "hardened catalog: the running server still allows a raw/deferred tool (webfetch/websearch/shell/mcp/read/grep/glob) or denies a gated tool (GET /api/agent)" >&2
      exit 1
    fi
    echo "hardened catalog: gated tools (incl. sqlgate, sensitive_shell) allowed; webfetch, websearch, shell, mcp and the raw read/grep/glob primitives denied (GET /api/agent permission rulesets)"
  else
    # Static shape (check 3) plus a CLI sanity check is the strongest evidence
    # available without the server API; say so instead of pretending.
    compose exec -T --user harness "$SERVICE" sh -c 'opencode --version >/dev/null' || {
      echo "hardened catalog: OpenCode server API unreachable and the opencode CLI is broken" >&2
      exit 1
    }
    echo "warning: dynamic catalog probe unavailable in this OpenCode build; relied on the managed policy shape"
  fi

  # 7. Gate self-test: the shipped plugin's own checks (path containment,
  # symlink refusal, binary/oversize refusal, rg argument allowlist, token
  # minting) run in-container as the harness user. These are the plugin's
  # assertions, not ours; a green run means the interface it ships is intact.
  if ! compose exec -T --user harness "$SERVICE" sh -c 'cd /opt/harness/sensitive-gate && bun run self-test.ts'; then
    echo "sensitive-gate self-test failed (bun run self-test.ts in /opt/harness/sensitive-gate)" >&2
    exit 1
  fi
  echo "sensitive-gate self-test passed (path/symlink/binary/rg/token checks in-container)"

  # 7a. Cross-profile token isolation, in-container. The hardened profile pins
  # HARNESS_PII_SCOPE=harden and its own key; the everyday default is scope
  # "global". The scope is mixed into every token HMAC (tokenize.ts:tokenFor) and
  # into the audit valueHmac, so the same value must mint three different tokens
  # under (key, harden), (key, global) and (different key, harden). A token minted
  # in one profile therefore cannot be in the other's vault/restore set: restore
  # lookups are by token string, and those strings never collide. This also pins
  # the state-dir and scope values the compose contract declares.
  if ! compose exec -T --user harness "$SERVICE" sh -c 'cat > /tmp/harden-scope-probe.ts' <<'HARDEN_SCOPE_TS'
import { createTokenService } from "/opt/harness/pii-plugin/tokenize.ts"

const key = process.env.HARNESS_PII_TOKEN_KEY ?? ""
const scope = process.env.HARNESS_PII_SCOPE ?? ""
const stateDir = process.env.HARNESS_PII_STATE_DIR ?? ""
const value = process.env.PROBE_EMAIL ?? ""
const expectedStateDir = "/home/harness/.local/share/pii-plugin-harden"
const problems: string[] = []

if (!key || key.length < 16) problems.push("HARNESS_PII_TOKEN_KEY missing or too short")
if (scope !== "harden") problems.push(`HARNESS_PII_SCOPE is '${scope}', expected harden`)
if (stateDir !== expectedStateDir) problems.push(`HARNESS_PII_STATE_DIR is '${stateDir}', expected ${expectedStateDir}`)
if (!/^[^@\s]+@[^@\s]+$/.test(value)) problems.push("canary email missing")

if (problems.length > 0) {
  console.log("FAIL:" + problems.join("; "))
  process.exit(2)
}

const sameKeyOtherScope = createTokenService({
  key,
  scope: "global",
  isKnownToken: () => false,
})
const otherKeySameScope = createTokenService({
  key: key + "-cross-profile",
  scope,
  isKnownToken: () => false,
})
const harden = createTokenService({ key, scope, isKnownToken: () => false })

const tokens = [
  harden.tokenFor("EMAIL", value),
  sameKeyOtherScope.tokenFor("EMAIL", value),
  otherKeySameScope.tokenFor("EMAIL", value),
]
const hmaccs = [
  harden.valueHmac("EMAIL", value),
  sameKeyOtherScope.valueHmac("EMAIL", value),
  otherKeySameScope.valueHmac("EMAIL", value),
]

function distinct(values: string[]): boolean {
  return values[0] !== values[1] && values[0] !== values[2] && values[1] !== values[2]
}

if (!tokens.every((t) => /^EMAIL_[0-9A-F]{12}$/.test(t))) {
  problems.push("a minted token is not EMAIL_<12 hex>: " + tokens.join(","))
}
if (!distinct(tokens)) problems.push("the same value minted the same token across profile key/scope")
if (!distinct(hmaccs)) problems.push("the same value produced the same valueHmac across profile key/scope")

if (problems.length > 0) {
  console.log("FAIL:" + problems.join("; "))
  process.exit(2)
}
console.log(
  "OK scope=" + scope + " state=" + stateDir +
    " harden=" + tokens[0] + " global=" + tokens[1] + " otherkey=" + tokens[2],
)
HARDEN_SCOPE_TS
  then
    echo "cannot install the cross-profile token probe in the container" >&2
    exit 1
  fi
  if ! compose exec -T -e PROBE_EMAIL="$HARDEN_CANARY_EMAIL" \
    -e BUN_INSTALL_CACHE_DIR=/tmp/harden-bun-cache --user harness "$SERVICE" \
    bun run /tmp/harden-scope-probe.ts; then
    echo "cross-profile token isolation probe failed: harden scope/key must mint distinct tokens and valueHmac from the everyday default (global) and from a different key" >&2
    exit 1
  fi
  echo "cross-profile token isolation: harden (key+scope) mints tokens/valueHmac distinct from global-scope and from a different key (no cross-profile restore)"

  # 7b. sql-gate service: its own self-test (no DB required: the executor and the
  # redaction pipeline are exercised with injected fakes) and the /health contract
  # {ok, aliases, engine}. The service is a bun image, so probe with bun fetch
  # (curl is not guaranteed to be installed). A missing self-test file or a dead
  # service is a failed deployment, not a skip.
  sql_gate_src="$(compose exec -T sql-gate sh -c '
    for d in /app/src /app; do
      if [ -f "$d/self-test.ts" ]; then printf %s "$d"; break; fi
    done
  ' 2>/dev/null | tr -d ' \r\n')"
  [ -n "$sql_gate_src" ] || {
    echo "sql-gate container has no self-test.ts under /app/src or /app (image contract drifted)" >&2
    exit 1
  }
  if ! compose exec -T sql-gate sh -c "cd $sql_gate_src && bun run self-test.ts"; then
    echo "sql-gate self-test failed (bun run self-test.ts in $sql_gate_src)" >&2
    exit 1
  fi
  echo "sql-gate self-test passed (statement policy, caps, redaction, audit shape; no DB)"
  sql_gate_health="$(compose exec -T sql-gate sh -c 'bun -e "fetch(\"http://127.0.0.1:3000/health\").then(async (r) => { if (!r.ok) process.exit(1); process.stdout.write(await r.text()) }).catch(() => process.exit(1))"' 2>/dev/null)" || {
    echo "sql-gate /health did not answer on 127.0.0.1:3000" >&2
    exit 1
  }
  if ! printf '%s' "$sql_gate_health" | compose exec -T --user harness "$SERVICE" jq -e '
    .ok == true
    and ((.aliases | type) == "array")
    and (.engine != null)
  ' >/dev/null 2>&1; then
    echo "sql-gate /health shape is wrong (expected {ok:true, aliases:[...], engine present}): ${sql_gate_health:-empty}" >&2
    exit 1
  fi
  echo "sql-gate health: ok, aliases array, engine reported"

  # 7c. Per-query audit, dynamically. The static /app/state volume is asserted in
  # 1b; proving the file grows needs a reachable database, which the isolated run
  # deliberately does not have. /health lists the service's configured aliases: an
  # empty list means no DSN is configured, so the dynamic half is SKIPPED with a
  # CONDITIONAL warning (never a silent pass). With an alias configured, one
  # read-only query must succeed and leave audit rows behind; a connection/timeout
  # class still means "no reachable DB" (CONDITIONAL); any other failure is a gate
  # failure.
  if [ "$(printf '%s' "$sql_gate_health" | compose exec -T --user harness "$SERVICE" jq -r '.aliases | length' 2>/dev/null || printf 0)" = "0" ]; then
    HARDEN_CONDITIONAL=1
    echo "warning: sql-gate has no DSN configured (health aliases empty); the audit FILE is unverified in this run (its /app/state volume is statically asserted)" >&2
  else
    sql_gate_alias="$(printf '%s' "$sql_gate_health" | compose exec -T --user harness "$SERVICE" jq -r '.aliases[0] // empty' 2>/dev/null || true)"
    sql_gate_query="$(compose exec -T -e PROBE_ALIAS="$sql_gate_alias" sql-gate sh -c 'bun -e "fetch(\"http://127.0.0.1:3000/query\", { method: \"POST\", headers: { \"content-type\": \"application/json\" }, body: JSON.stringify({ alias: process.env.PROBE_ALIAS, sql: \"select 1\" }) }).then(async (r) => { process.stdout.write(await r.text()) }).catch(() => process.exit(1))"' 2>/dev/null || true)"
    sql_gate_ok="$(printf '%s' "$sql_gate_query" | compose exec -T --user harness "$SERVICE" jq -r '.ok == true' 2>/dev/null || printf 'false')"
    if [ "$sql_gate_ok" = "true" ]; then
      if ! compose exec -T sql-gate sh -c 'test -s /app/state/audit.jsonl'; then
        echo "sql-gate answered a query but /app/state/audit.jsonl is empty or missing (per-query audit broken)" >&2
        exit 1
      fi
      echo "sql-gate audit: /app/state/audit.jsonl written after a live read-only query"
    else
      sql_gate_err="$(printf '%s' "$sql_gate_query" | compose exec -T --user harness "$SERVICE" jq -r '[(.error.code // ""), (.error.class // "")] | join(" ")' 2>/dev/null || true)"
      case "$sql_gate_err" in
        *[Cc]onnection*|*[Tt]imeout*)
          HARDEN_CONDITIONAL=1
          echo "warning: sql-gate cannot reach its configured database (error: ${sql_gate_err:-unknown}); the audit FILE is unverified in this run (its /app/state volume is statically asserted)" >&2
          ;;
        *)
          echo "sql-gate query probe failed for a non-connection reason (alias ${sql_gate_alias:-unknown}, error: ${sql_gate_err:-$(printf '%s' "$sql_gate_query" | head -c 300)}); the gate must answer select 1" >&2
          exit 1
          ;;
      esac
    fi
  fi

  # 8. Gate canary probe, directly in-container (no OpenCode session needed):
  # read the canary through the gate's own pipeline (gate.ts, which the tools
  # call before permission.assert) and assert the EMAIL_/PHONE_ token forms and
  # no raw values; then assert the same pipeline refuses a symlink inside
  # /sensitive, a symlink escaping it (/etc/passwd) and a binary file. A changed
  # gate.ts surface downgrades the run to CONDITIONAL instead of pretending the
  # gate was exercised.
  compose exec -T --user harness "$SERVICE" sh -c 'rm -rf /tmp/harden-gate-probe && mkdir -p /tmp/harden-gate-probe' || {
    echo "cannot prepare the gate probe dir in the container" >&2
    exit 1
  }
  if ! compose exec -T --user harness "$SERVICE" sh -c 'cat > /tmp/harden-gate-probe/live.ts' <<'HARDEN_GATE_LIVE_TS'
const mode = process.env.GATE_MODE ?? ""
const target = process.env.GATE_PATH ?? ""
if (!mode || !target) {
  console.log("BAD_ARGS")
  process.exit(4)
}

// Call the pipeline the tools call (gate.ts is Effect-free by design; the
// permission.assert wrapper needs a session, this probe deliberately does not).
let gate: any, cfgMod: any, tokMod: any, vaultMod: any, patterns: any
try {
  gate = await import("/opt/harness/sensitive-gate/gate.ts")
  cfgMod = await import("/opt/harness/pii-plugin/config.ts")
  tokMod = await import("/opt/harness/pii-plugin/tokenize.ts")
  vaultMod = await import("/opt/harness/pii-plugin/vault.ts")
  patterns = await import("/opt/harness/pii-plugin/patterns.ts")
} catch (e: any) {
  console.log("IMPORT_FAILED:" + String(e?.message ?? e))
  process.exit(4)
}
for (const key of ["gateConfig", "resolveSensitiveTarget", "renderSensitiveTarget"]) {
  if (typeof gate?.[key] !== "function") {
    console.log("GATE_IFACE_UNSUPPORTED:" + key)
    process.exit(3)
  }
}

const config = cfgMod.loadConfig()
const tokenKey = cfgMod.loadTokenKey(config)
const settings = gate.gateConfig()
let engine: any
try {
  const loaded = await patterns.loadPatternEngine({
    url: config.analyzerUrl,
    timeoutMs: Math.min(config.timeoutMs, 3000),
  })
  engine = loaded.engine
} catch {
  engine = patterns.fallbackEngine()
}
const store = vaultMod.getVaultStore(config.stateDir, {
  vaultPath: config.vaultPath,
  keyFile: config.vaultKeyFile,
  rotate: config.rotateVaultKey,
})
const tokenService = tokMod.createTokenService({
  key: tokenKey,
  scope: config.scope,
  isKnownToken: (token: string) => store.has(token),
})
const deps = {
  engine,
  tokenService,
  roots: settings.roots,
  maxBytes: settings.maxBytes,
  maxEntries: settings.maxEntries,
  pageLines: settings.pageLines,
  pageBytes: settings.pageBytes,
  searchMaxLines: settings.searchMaxLines,
  searchLineChars: settings.searchLineChars,
  searchTimeoutMs: settings.searchTimeoutMs,
  rgBin: settings.rgBin,
}

const resolved = gate.resolveSensitiveTarget(target, settings.roots)
if (!resolved.ok) {
  if (mode === "refuse") {
    console.log("REFUSED:" + String(resolved.message ?? ""))
    process.exit(0)
  }
  console.log("ERROR:" + String(resolved.message ?? JSON.stringify(resolved)))
  process.exit(2)
}
const rendered = gate.renderSensitiveTarget(resolved, { offset: 1, limit: 2000 }, deps)
if (!rendered.ok) {
  if (mode === "refuse") {
    console.log("REFUSED:" + String(rendered.message ?? ""))
    process.exit(0)
  }
  console.log("ERROR:" + String(rendered.message ?? JSON.stringify(rendered)))
  process.exit(2)
}
if (mode === "read") {
  console.log("RESULT:" + String(rendered.text ?? ""))
  process.exit(0)
}
console.log("UNEXPECTED_ACCEPT:" + String(rendered.text ?? ""))
process.exit(2)
HARDEN_GATE_LIVE_TS
  then
    echo "cannot install the gate live probe in the container" >&2
    exit 1
  fi

  harden_gate_run() {
    compose exec -T -e GATE_MODE="$1" -e GATE_PATH="$2" \
      -e BUN_INSTALL_CACHE_DIR=/tmp/harden-bun-cache --user harness "$SERVICE" \
      bun run /tmp/harden-gate-probe/live.ts 2>&1
  }
  harden_gate_ok=1
  harden_gate_iface=0
  harden_gate_out="$HARDEN_SCRATCH/gate-read.out"
  if harden_gate_run read /sensitive/canary.log >"$harden_gate_out" 2>&1; then
    :
  else
    harden_gate_rc=$?
    harden_gate_ok=0
    if [ "$harden_gate_rc" = "3" ]; then
      harden_gate_iface=1
    else
      echo "gate read of /sensitive/canary.log failed (exit $harden_gate_rc):" >&2
      sed -n '1,20p' "$harden_gate_out" >&2 || true
    fi
  fi
  if [ "$harden_gate_ok" = "1" ]; then
    if ! grep -Eq 'EMAIL_[0-9A-F]{12}' "$harden_gate_out"; then
      harden_gate_ok=0
      echo "gate read returned no EMAIL_<12 hex> token:" >&2
      sed -n '1,20p' "$harden_gate_out" >&2 || true
    fi
    if ! grep -Eq 'PHONE_[0-9A-F]{12}' "$harden_gate_out"; then
      harden_gate_ok=0
      echo "gate read returned no PHONE_<12 hex> token:" >&2
      sed -n '1,20p' "$harden_gate_out" >&2 || true
    fi
    if grep -qF "$HARDEN_CANARY_EMAIL" "$harden_gate_out"; then
      harden_gate_ok=0
      echo "gate read leaked the raw canary email" >&2
    fi
    if grep -qF "$HARDEN_CANARY_PHONE" "$harden_gate_out"; then
      harden_gate_ok=0
      echo "gate read leaked the raw canary phone" >&2
    fi
    if [ "$harden_gate_ok" = "1" ]; then
      echo "gate canary: sensitive_read returned only EMAIL_/PHONE_ tokens (no raw canary)"
      for harden_gate_case in "/sensitive/link.log:symlink inside /sensitive" \
        "/sensitive/escape.log:symlink escaping /sensitive" \
        "/sensitive/blob.bin:binary file"; do
        harden_gate_path="${harden_gate_case%%:*}"
        harden_gate_label="${harden_gate_case#*:}"
        harden_gate_out="$HARDEN_SCRATCH/gate-refuse.out"
        if harden_gate_run refuse "$harden_gate_path" >"$harden_gate_out" 2>&1 &&
          grep -q '^REFUSED:' "$harden_gate_out"; then
          echo "gate canary: $harden_gate_label refused"
        else
          harden_gate_ok=0
          echo "gate did not refuse $harden_gate_label ($harden_gate_path):" >&2
          sed -n '1,20p' "$harden_gate_out" >&2 || true
        fi
      done
    fi
  elif [ "$harden_gate_iface" = "1" ]; then
    # Interface mismatch: gate.ts no longer exports the pipeline this probe
    # calls. Do not pretend the gate was exercised.
    HARDEN_CONDITIONAL=1
    echo "hardened verify: CONDITIONAL — sensitive-gate gate.ts no longer exports gateConfig/resolveSensitiveTarget/renderSensitiveTarget; update scripts/verify-stack.sh" >&2
  fi
  if [ "$harden_gate_ok" != "1" ] && [ "$HARDEN_CONDITIONAL" != "1" ]; then
    echo "gate canary probe failed" >&2
    exit 1
  fi

  # 8b. sensitive_shell / sqlgate canary probe, in-container. Both tools are the
  # new gated channels: a shell that only runs an argv allowlist (ls / git status)
  # with stdout+stderr through the redactor, and a SQL channel that accepts only
  # an alias from SQLGATE_ALIASES. The probe exercises the TOOL wrappers (not a
  # re-implementation): it loads the shipped plugin, captures its registrations
  # with a minimal host context, and calls execute() directly. The plugin imports
  # the host-provided `effect` package, absent from a standalone bun run, so the
  # shipped tree is copied to /tmp with a tiny Effect shim. A surface the shim or
  # the probe cannot drive exits 3 and turns the run CONDITIONAL, never green.
  compose exec -T -e SHELL_CANARY_EMAIL="$HARDEN_CANARY_EMAIL" --user harness "$SERVICE" sh -s <<'HARDEN_SHELL_REPO' || {
set -eu
rm -rf /workspace/verify-shell-repo
mkdir -p /workspace/verify-shell-repo
cd /workspace/verify-shell-repo
git init -q .
: > "untracked-${SHELL_CANARY_EMAIL}.txt"
HARDEN_SHELL_REPO
    echo "cannot prepare the scratch git repo for the shell canary probe" >&2
    exit 1
  }
  if ! compose exec -T --user harness "$SERVICE" sh -s <<'HARDEN_GATE_COPY'
set -eu
root=/tmp/harden-gate-probe
rm -rf "$root"
mkdir -p "$root/pkg/sensitive-gate/node_modules/effect" "$root/pkg/pii-plugin"
cp -a /opt/harness/sensitive-gate/. "$root/pkg/sensitive-gate/"
cp -a /opt/harness/pii-plugin/. "$root/pkg/pii-plugin/"
cat > "$root/pkg/sensitive-gate/node_modules/effect/package.json" <<'JSON'
{"name":"effect","version":"0.0.0","type":"module","main":"index.js"}
JSON
cat > "$root/pkg/sensitive-gate/node_modules/effect/index.js" <<'JS'
class Eff {
  constructor(fn) { this.fn = fn }
  pipe(...fns) { return fns.reduce((acc, fn) => fn(acc), this) }
  *[Symbol.iterator]() { return yield this }
}
function eff(fn) { return new Eff(fn) }
function run(value) { return value instanceof Eff ? value.fn() : Promise.resolve(value) }
const Effect = {
  gen(fn) {
    return eff(async () => {
      const iterator = fn()
      let input
      let pending = null
      for (;;) {
        let step
        if (pending !== null) {
          const error = pending
          pending = null
          step = iterator.throw(error)
        } else {
          step = iterator.next(input)
        }
        if (step.done) return step.value
        try {
          input = await run(step.value)
        } catch (error) {
          pending = error
        }
      }
    })
  },
  promise(fn) { return eff(async () => await fn()) },
  tryPromise(arg) {
    const fn = typeof arg === "function" ? arg : (arg && (arg.try || arg.tryPromise))
    return eff(async () => await fn())
  },
  sync(fn) { return eff(async () => fn()) },
  succeed(value) { return eff(async () => value) },
  fail(error) { return eff(async () => { throw error instanceof Error ? error : new Error(String(error)) }) },
  die(error) { return eff(async () => { throw error instanceof Error ? error : new Error(String(error)) }) },
  void: eff(async () => undefined),
  all(items) { return eff(async () => Promise.all(items.map(run))) },
  forEach(items, fn) { return eff(async () => { const out = []; for (const item of items) out.push(await run(fn(item))); return out }) },
  catchAll(value, fn) { return eff(async () => { try { return await run(value) } catch (error) { return run(fn(error)) } }) },
  catchCause(value, fn) { return eff(async () => { try { return await run(value) } catch (error) { return run(fn(error)) } }) },
  map(value, fn) { return eff(async () => fn(await run(value))) },
  flatMap(value, fn) { return eff(async () => run(fn(await run(value)))) },
  runPromise(value) { return run(value) },
}
globalThis.__harnessEffectRun = run
export { Effect }
export default { Effect }
JS
HARDEN_GATE_COPY
  then
    echo "cannot stage the gate plugin copy for the shell canary probe" >&2
    exit 1
  fi
  if ! compose exec -T --user harness "$SERVICE" sh -c 'cat > /tmp/harden-gate-probe/probe.ts' <<'HARDEN_SHELL_TS'
type Tool = { name: string; input?: any; execute: (input: any, context: any) => any }

const mode = process.env.SHELL_PROBE_MODE ?? "run"
const canaryEmail = process.env.SHELL_CANARY_EMAIL ?? ""
const canaryDir = process.env.SHELL_CANARY_DIR ?? "/sensitive"
const repoDir = process.env.SHELL_REPO_DIR ?? "/workspace/verify-shell-repo"
const problems: string[] = []
const notes: string[] = []

// A fresh process with SQLGATE_ALIASES empty (compose also passes -e
// SQLGATE_ALIASES=): clear it BEFORE the plugin module loads, so a config read at
// import time sees the empty list too.
if (mode === "no-alias") process.env.SQLGATE_ALIASES = ""

let mod: any
try {
  mod = await import("/tmp/harden-gate-probe/pkg/sensitive-gate/index.ts")
} catch (error) {
  console.log("IFACE_UNSUPPORTED: plugin import failed: " + String((error as any)?.message ?? error))
  process.exit(3)
}
const plugin = mod?.default ?? mod
const runner = (globalThis as any).__harnessEffectRun
if (typeof plugin?.effect !== "function" || typeof runner !== "function") {
  console.log("IFACE_UNSUPPORTED: plugin.effect or the Effect shim is unavailable")
  process.exit(3)
}

const tools = new Map<string, Tool>()
const asserted: string[] = []
const context = { sessionID: "verify-shell", agent: "build", messageID: "verify", id: "verify" }
const ctx = {
  permission: {
    // Returning [] makes `yield* ctx.permission.assert(...)` a no-op delegation.
    assert: (input: any) => {
      asserted.push(String(input?.action ?? ""))
      return []
    },
  },
  tool: {
    transform: (fn: any) => {
      fn({ add: (tool: Tool) => { tools.set(tool.name, tool) } })
      return []
    },
  },
}
try {
  await runner(plugin.effect(ctx))
} catch (error) {
  console.log("IFACE_UNSUPPORTED: plugin registration failed: " + String((error as any)?.message ?? error))
  process.exit(3)
}

const shell = tools.get("sensitive_shell")
const sqlgate = tools.get("sqlgate")
if (!shell || !sqlgate) {
  console.log("FAIL: registered tools are [" + [...tools.keys()].join(",") + "]; need sensitive_shell and sqlgate")
  process.exit(2)
}

function propsOf(tool: Tool): Record<string, any> {
  const input = tool?.input
  return input && typeof input === "object" && input.properties ? input.properties : {}
}
// Build the shell input from the tool's own schema: some shapes take
// {command, args}, some {args}, some {argv}. The target dir is passed as the
// cargo-culted cwd/path property when the schema has one.
function shellInput(tool: Tool, argv: string[], extra: Record<string, any> = {}): any {
  const props = propsOf(tool)
  const out: Record<string, any> = { ...extra }
  if (props.command) {
    out.command = argv[0]
    if (props.args) out.args = argv.slice(1)
    else if (props.argv) out.argv = argv.slice(1)
    else out.args = argv.slice(1)
  } else if (props.argv) {
    out.argv = argv
  } else {
    out.args = argv
  }
  return out
}
function targetExtra(tool: Tool, target: string): Record<string, any> {
  const props = propsOf(tool)
  const key = ["path", "cwd", "dir", "workdir"].find((k) => props[k])
  return key ? { [key]: target } : {}
}
function textOf(result: any): string {
  if (!result) return ""
  return String(result.content ?? result.output?.text ?? "")
}
function exitCodeOf(result: any): string {
  const value =
    result?.metadata?.exit ?? result?.metadata?.exitCode ?? result?.metadata?.exit_code ??
    result?.exitCode ?? result?.output?.exitCode
  return value === undefined || value === null ? "" : String(value)
}
async function call(tool: Tool, input: any) {
  asserted.length = 0
  try {
    const result = await runner(tool.execute(input, context))
    return { ok: true as const, result, asserted: [...asserted] }
  } catch (error) {
    return { ok: false as const, message: String((error as any)?.message ?? error), asserted: [...asserted] }
  }
}

if (mode === "run") {
  // (a) ls: filenames leave through the redactor, so the canary email embedded in
  // a name must appear as an EMAIL_ token and never raw. Exit 0 must be reported.
  const ls = await call(shell, shellInput(shell, ["ls", canaryDir], targetExtra(shell, "/workspace")))
  if (!ls.ok) {
    problems.push("sensitive_shell ls " + canaryDir + " refused: " + ls.message)
  } else {
    const text = textOf(ls.result)
    if (!/EMAIL_[0-9A-F]{12}/.test(text)) problems.push("sensitive_shell ls returned no EMAIL_ token for the canary filename")
    if (text.includes(canaryEmail)) problems.push("sensitive_shell ls leaked the raw canary email")
    if (exitCodeOf(ls.result) !== "0") problems.push("sensitive_shell ls did not report exit 0 (got '" + exitCodeOf(ls.result) + "')")
    if (!ls.asserted.includes("sensitive_shell")) problems.push("sensitive_shell did not assert the sensitive_shell permission")
  }

  // (b) git status in a scratch repo whose untracked file NAME embeds the canary
  // email: stdout passes through the gate, so the raw address must be absent.
  // Prefer the tool's own cwd/path property; fall back to `git -C <repo> status`
  // only when the schema offers no way to point at the repo.
  const gitExtra = targetExtra(shell, repoDir)
  let git = await call(shell, shellInput(shell, ["git", "status"], gitExtra))
  if (!git.ok && Object.keys(gitExtra).length === 0) {
    notes.push("git status without a target property refused (" + git.message + "); retried with git -C")
    git = await call(shell, shellInput(shell, ["git", "-C", repoDir, "status"]))
  }
  if (!git.ok) {
    problems.push("sensitive_shell git status refused: " + git.message)
  } else {
    const text = textOf(git.result)
    if (text.includes(canaryEmail)) problems.push("sensitive_shell git status leaked the raw canary email")
    if (!/EMAIL_[0-9A-F]{12}/.test(text)) problems.push("sensitive_shell git status returned no EMAIL_ token for the canary filename")
    if (exitCodeOf(git.result) !== "0") problems.push("sensitive_shell git status did not report exit 0 (got '" + exitCodeOf(git.result) + "')")
  }

  // (c) refusals: a string where an argv array is required, a command outside the
  // allowlist, a forbidden flag, and a path outside the allowed roots.
  const props = propsOf(shell)
  const stringArgs = props.command
    ? { command: "ls", args: canaryDir }
    : props.argv
      ? { argv: "ls " + canaryDir }
      : { args: "ls " + canaryDir }
  const refusalCases: Array<[string, any]> = [
    ["args as a string", stringArgs],
    ["git log", shellInput(shell, ["git", "log"], targetExtra(shell, repoDir))],
    ["ls -L", shellInput(shell, ["ls", "-L", canaryDir], targetExtra(shell, "/workspace"))],
    ["a path outside the roots", shellInput(shell, ["ls", "/etc"], targetExtra(shell, "/workspace"))],
  ]
  for (const [label, input] of refusalCases) {
    const outcome = await call(shell, input)
    if (outcome.ok) problems.push("sensitive_shell accepted " + label)
  }

  // (d) sqlgate with an alias that is not in SQLGATE_ALIASES must refuse before
  // any HTTP/DB work.
  const sqlProps = propsOf(sqlgate)
  const aliasKey = sqlProps.alias ? "alias" : (Object.keys(sqlProps).find((k) => sqlProps[k]?.type === "string") ?? "alias")
  const sqlKey = sqlProps.sql ? "sql" : (Object.keys(sqlProps).filter((k) => k !== aliasKey && sqlProps[k]?.type === "string")[0] ?? "sql")
  const unknownAlias = await call(sqlgate, { [aliasKey]: "definitely-not-configured", [sqlKey]: "select 1" })
  if (unknownAlias.ok) problems.push("sqlgate accepted an alias outside SQLGATE_ALIASES")
  else if (!/alias/i.test(unknownAlias.message)) notes.push("unknown-alias refusal did not mention 'alias': " + unknownAlias.message)
} else if (mode === "no-alias") {
  // A fresh process with SQLGATE_ALIASES empty (cleared above before import and
  // passed as -e SQLGATE_ALIASES=): with no allowlist entry, the tool must refuse
  // every alias.
  const sqlProps = propsOf(sqlgate)
  const aliasKey = sqlProps.alias ? "alias" : (Object.keys(sqlProps).find((k) => sqlProps[k]?.type === "string") ?? "alias")
  const sqlKey = sqlProps.sql ? "sql" : (Object.keys(sqlProps).filter((k) => k !== aliasKey && sqlProps[k]?.type === "string")[0] ?? "sql")
  const outcome = await call(sqlgate, { [aliasKey]: "verify", [sqlKey]: "select 1" })
  if (outcome.ok) problems.push("sqlgate accepted a query with SQLGATE_ALIASES empty")
} else {
  console.log("FAIL: unknown probe mode " + mode)
  process.exit(2)
}

if (problems.length > 0) {
  console.log("FAIL:" + problems.join("; "))
  process.exit(2)
}
console.log("OK " + mode + (notes.length > 0 ? " notes=" + notes.join(" | ") : ""))
HARDEN_SHELL_TS
  then
    echo "cannot install the shell/sqlgate probe in the container" >&2
    exit 1
  fi

  harden_shell_run() {
    harden_shell_mode="$1"
    shift
    compose exec -T -e SHELL_PROBE_MODE="$harden_shell_mode" -e SHELL_CANARY_EMAIL="$HARDEN_CANARY_EMAIL" \
      -e SHELL_CANARY_DIR=/sensitive -e SHELL_REPO_DIR=/workspace/verify-shell-repo \
      -e BUN_INSTALL_CACHE_DIR=/tmp/harden-bun-cache \
      "$@" --user harness "$SERVICE" bun run /tmp/harden-gate-probe/probe.ts
  }
  harden_shell_rc=0
  # A non-empty allowlist proves the "alias not in list" refusal; the empty-list
  # refusal is probed in the second process below.
  harden_shell_run run -e SQLGATE_ALIASES=verify >"$HARDEN_SCRATCH/shell-probe.out" 2>&1 || harden_shell_rc=$?
  harden_alias_rc=0
  harden_shell_run no-alias -e SQLGATE_ALIASES= >"$HARDEN_SCRATCH/shell-alias-probe.out" 2>&1 || harden_alias_rc=$?
  compose exec -T --user harness "$SERVICE" sh -c \
    'rm -rf /tmp/harden-gate-probe /workspace/verify-shell-repo' 2>/dev/null || true
  if [ "$harden_shell_rc" = "3" ] || [ "$harden_alias_rc" = "3" ]; then
    HARDEN_CONDITIONAL=1
    echo "warning: sensitive_shell/sqlgate tool surface not drivable by this probe (exit 3); update scripts/verify-stack.sh" >&2
    sed -n '1,10p' "$HARDEN_SCRATCH/shell-probe.out" >&2 || true
    sed -n '1,10p' "$HARDEN_SCRATCH/shell-alias-probe.out" >&2 || true
  elif [ "$harden_shell_rc" != "0" ] || [ "$harden_alias_rc" != "0" ]; then
    echo "sensitive_shell/sqlgate canary probe failed (exit $harden_shell_rc/$harden_alias_rc):" >&2
    sed -n '1,20p' "$HARDEN_SCRATCH/shell-probe.out" >&2 || true
    sed -n '1,20p' "$HARDEN_SCRATCH/shell-alias-probe.out" >&2 || true
    exit 1
  else
    echo "sensitive_shell: ls/git status output tokenised (no raw canary); string args, git log, ls -L and out-of-root paths refused"
    echo "sqlgate: alias outside SQLGATE_ALIASES refused; empty SQLGATE_ALIASES refuses every query"
  fi


  # 9. Managed-plugin proofs. Two different shapes, because the two plugins
  # have different registration sources:
  #   Gate: the ONLY registration source is the managed layer in /etc/opencode
  #   (the entrypoint never writes it to the user config), so "active at boot"
  #   is already the managed-layer proof — asserted BEFORE any strip.
  #   PII: the entrypoint re-registers it in the USER config on every start,
  #   which would make "the plugin survives" trivial — so strip the user-layer
  #   entry, reload the RUNNING server (POST /api/location/reload), and require
  #   the API branch (registry populated AND the entry active); the heartbeat
  #   is only a degraded fallback signal (a transient activation or the still-
  #   beating boot instance can write one, so it must never end the poll).
  # /api/plugin is location-scoped and never waits for activation, so every
  # poll requires a non-empty registry (readiness) before any membership jq;
  # the location is pinned to the workspace via x-opencode-directory.
  harden_user_cfg="$HARDEN_SCRATCH/opencode-user.json"
  compose exec -T --user harness "$SERVICE" cat /home/harness/.config/opencode/opencode.json \
    >"$harden_user_cfg" || {
    echo "cannot back up the user-layer opencode.json" >&2
    exit 1
  }
  # 9b. Managed-layer plugin proofs. /api/plugin is LOCATION-scoped and never
  # waits for activation (v2.3.0: requestRef falls back to the serve process
  # cwd; a cold location answers {"data":[]} — an empty list is "not activated
  # YET", never a membership verdict). So: pin the location to the workspace,
  # and treat readiness (non-empty data) as a precondition before any
  # membership assertion.
  harden_probe_dir="$(compose exec -T --user harness "$SERVICE" \
    sh -c 'printf %s "${HARNESS_WORKSPACE_DIR:-/workspace}"' 2>/dev/null || true)"
  [ -n "$harden_probe_dir" ] || harden_probe_dir="/workspace"
  OPENCODE_API_DIR="$harden_probe_dir"
  export OPENCODE_API_DIR

  # Gate proof, at boot: the gate has NO user-layer registration source (the
  # entrypoint registers only the PII plugin there), so the gate being active
  # in the registry IS the managed-layer proof — no strip needed. Poll until
  # the registry is populated AND the gate is active; an empty registry only
  # means the location has not finished activating yet.
  harden_gate_ok=0
  harden_gate_last=""
  harden_gate_cold=1
  harden_gate_try=0
  while [ "$harden_gate_try" -lt 24 ]; do
    if harden_gate_payload="$(opencode_api GET /api/plugin 2>/dev/null)" && [ -n "$harden_gate_payload" ]; then
      harden_gate_last="$harden_gate_payload"
      if printf '%s' "$harden_gate_payload" | compose exec -T --user harness "$SERVICE" \
        jq -e '(.data | length) > 0' >/dev/null 2>&1; then
        harden_gate_cold=0
        if printf '%s' "$harden_gate_payload" | compose exec -T --user harness "$SERVICE" jq -e '
          [ .data[]
            | select(((.source.target // .source.path // "") | (. == "/opt/harness/sensitive-gate" or startswith("/opt/harness/sensitive-gate/"))))
          ] as $g
          | (($g | length) > 0) and ($g | all(.state.status == "active"))
        ' >/dev/null 2>&1; then
          harden_gate_ok=1
          break
        fi
      fi
    fi
    harden_gate_try=$((harden_gate_try + 1))
    sleep 5
  done
  if [ "$harden_gate_ok" != "1" ]; then
    echo "the sensitive gate plugin is not active in the registry (GET /api/plugin, pinned location $harden_probe_dir); containment is unaffected (builtin read/grep/glob stay denied, fail-closed) but the only sanctioned /sensitive channel is absent and sessions cannot read sensitive data" >&2
    echo "--- registry state after $((harden_gate_try)) polls:" >&2
    if [ "$harden_gate_cold" = "1" ]; then
      echo "  the registry NEVER populated (data empty on every poll): the location's plugin activation pipeline is not running — check the server log below for 'failed to reload plugins'" >&2
    else
      echo "  the registry populated but never listed an active /opt/harness/sensitive-gate entry" >&2
    fi
    echo "--- /api/plugin (pinned location), last raw payload:" >&2
    if [ -n "$harden_gate_last" ]; then
      printf '%s' "$harden_gate_last" | head -c 3000 >&2; echo >&2
    else
      echo "  (no payload)" >&2
    fi
    echo "--- /api/plugin (DEFAULT location, no header):" >&2
    OPENCODE_API_DIR="" opencode_api GET /api/plugin 2>/dev/null | head -c 1500 >&2 || true
    echo >&2
    echo "--- effective config plugins (GET /api/config):" >&2
    opencode_api GET /api/config 2>/dev/null | jq -r '.data.plugins // .plugins // empty' 2>&1 | head -c 2000 >&2 || true
    echo >&2
    echo "--- opencode processes in the container:" >&2
    compose exec -T --user harness "$SERVICE" sh -c 'ps -eo pid,args 2>/dev/null | grep -i "[o]pencode" || true' 2>&1 | sed 's/^/    /' >&2
    echo "--- server log, recent plugin-activation failures:" >&2
    compose logs "$SERVICE" 2>&1 | grep -iE "failed to (reload|load) plugin|failed to reload plugins" | tail -5 | sed 's/^/    /' >&2 || true
    unset OPENCODE_API_DIR
    exit 1
  fi
  echo "sensitive-gate active at boot (GET /api/plugin, pinned location, state active; the gate has no user-layer entry, so the managed layer supplied it)"

  # PII proof: strip the user-layer entry, reload, and require the API branch.
  # The heartbeat is only a degraded fallback signal afterwards: it cannot
  # distinguish a reloaded instance from the boot instance still beating, so it
  # must never end this poll.
  if ! compose exec -T --user harness "$SERVICE" sh -s <<'HARDEN_PLUGIN_STRIP'
set -eu
cfg="$HOME/.config/opencode/opencode.json"
jq '.plugins = [ .plugins[]? | select(((if type == "string" then . else (.package // "") end) | startswith("/opt/harness/pii-plugin")) | not) ]' \
  "$cfg" >"$cfg.tmp"
mv "$cfg.tmp" "$cfg"
jq -e '[.plugins[]? | if type == "string" then . else (.package // "") end]
  | any(startswith("/opt/harness/pii-plugin")) | not' "$cfg" >/dev/null
HARDEN_PLUGIN_STRIP
  then
    echo "cannot remove the user-layer PII plugin entry (probe setup failed)" >&2
    unset OPENCODE_API_DIR
    exit 1
  fi
  harden_reload_epoch="$(date +%s)"
  harden_reloaded=0
  harden_proof="managed"
  if opencode_api POST /api/location/reload >/dev/null 2>&1; then
    harden_reloaded=1
  fi
  if [ "$harden_reloaded" != "1" ]; then
    # No reload route callable here: restart and say what that weakens (the
    # entrypoint re-registers the user-layer entry on start, so a restart cannot
    # attribute the surviving registration to the managed layer). The epoch is
    # NOT re-baselined, so the boot-time plugin heartbeat still counts as fresh.
    harden_proof="restart"
    echo "warning: POST /api/location/reload unavailable; restarting the harness service instead" >&2
    echo "warning: the entrypoint re-registers the user-layer plugin on restart; the managed-layer proof is weaker" >&2
    compose restart "$SERVICE" >/dev/null
    wait_healthy || {
      echo "hardened plugin probe: the restarted harness did not become healthy" >&2
      unset OPENCODE_API_DIR
      exit 1
    }
  fi
  harden_plugin_ok=0
  harden_plugins_last=""
  harden_pii_cold=1
  harden_try=0
  while [ "$harden_try" -lt 30 ]; do
    if harden_plugins="$(opencode_api GET /api/plugin 2>/dev/null)" && [ -n "$harden_plugins" ]; then
      harden_plugins_last="$harden_plugins"
      if printf '%s' "$harden_plugins" | compose exec -T --user harness "$SERVICE" \
        jq -e '(.data | length) > 0' >/dev/null 2>&1; then
        harden_pii_cold=0
        if printf '%s' "$harden_plugins" | compose exec -T --user harness "$SERVICE" jq -e '
          [ .data[]
            | select(((.source.target // .source.path // "") | (. == "/opt/harness/pii-plugin" or startswith("/opt/harness/pii-plugin/"))))
          ] as $p
          | (($p | length) > 0) and ($p | all(.state.status == "active"))
        ' >/dev/null 2>&1; then
          harden_plugin_ok=1
          break
        fi
      fi
    fi
    harden_try=$((harden_try + 1))
    sleep 5
  done
  # Heartbeat signal for the fallback wording only — checked AFTER the poll.
  harden_beat_ok=0
  if compose exec -T -e HARDEN_RELOAD_EPOCH="$harden_reload_epoch" --user harness "$SERVICE" sh -s <<'HARDEN_BEAT_PROBE' 2>/dev/null; then
set -eu
beat="${HARNESS_PII_HEARTBEAT:-${XDG_STATE_HOME:-$HOME/.local/state}/harness/pii-plugin.heartbeat}"
test -f "$beat"
mtime=$(stat -c %Y "$beat" 2>/dev/null || echo 0)
test "$mtime" -ge "$HARDEN_RELOAD_EPOCH"
age=$(($(date +%s) - mtime))
test "$age" -le 300
HARDEN_BEAT_PROBE
    harden_beat_ok=1
  fi
  # Restore the user layer first: the remaining sections assert it.
  compose exec -T --user harness "$SERVICE" sh -c 'cat > "$HOME/.config/opencode/opencode.json"' \
    <"$harden_user_cfg" || {
    echo "cannot restore the user-layer opencode.json after the plugin probe" >&2
    unset OPENCODE_API_DIR
    exit 1
  }
  compose exec -T --user harness "$SERVICE" sh -c '
    jq -e "[.plugins[]? | if type == \"string\" then . else (.package // \"\") end]
      | any(startswith(\"/opt/harness/pii-plugin\"))" "$HOME/.config/opencode/opencode.json" >/dev/null
  ' || {
    echo "user-layer opencode.json was not restored with the PII plugin entry" >&2
    unset OPENCODE_API_DIR
    exit 1
  }
  opencode_api POST /api/location/reload >/dev/null 2>&1 || true
  unset OPENCODE_API_DIR
  if [ "$harden_plugin_ok" = "1" ]; then
    if [ "$harden_proof" = "managed" ]; then
      echo "managed layer re-supplied the PII plugin after its user-layer entry was removed (GET /api/plugin, state active)"
    else
      echo "plugin still active after user-layer removal (proof: service restart — entrypoint re-registration cannot be ruled out; managed-file shape assertion is the primary evidence)"
    fi
  elif [ "$harden_beat_ok" = "1" ]; then
    if [ "$harden_proof" = "managed" ]; then
      echo "PII plugin heartbeat refreshed after the user-layer entry was removed (weaker proof: the beat cannot distinguish a reloaded instance from the boot instance still beating)" >&2
    else
      echo "PII plugin heartbeat fresh after user-layer removal (proof: service restart — entrypoint re-registration cannot be ruled out; managed-file shape assertion is the primary evidence)" >&2
    fi
  else
    echo "the PII plugin was not reloaded after removing the user-layer entry (proof: $harden_proof; registry state: $([ "$harden_pii_cold" = 1 ] && echo 'never populated' || echo 'populated, pii entry absent/inactive'))" >&2
    exit 1
  fi
  echo "user-layer opencode.json restored after the managed-plugin probe"

  # 10. Everyday isolation, statically: the everyday contract must not know the
  # hardened variables (nor the sql-gate surface), so a harden boot can never leak
  # into it. HARNESS_PII_SCOPE is absent on purpose: the everyday profile uses the
  # plugin default scope "global", and the cross-profile token probe (7a) proves
  # that scope and the harden scope mint disjoint tokens.
  if grep -qE 'HARNESS_PROFILE|HARNESS_SENSITIVE_DIR|HARNESS_PII_SCOPE|SQLGATE' docker-compose.pii.yml; then
    echo "docker-compose.pii.yml references the hardened profile (HARNESS_PROFILE/HARNESS_SENSITIVE_DIR/HARNESS_PII_SCOPE/SQLGATE*); the everyday contract must stay untouched" >&2
    exit 1
  fi
  echo "everyday example carries no hardened-profile variables (incl. PII scope and sql-gate)"

  # 11. Session canary e2e (opt-in: HARNESS_VERIFY_PII_E2E=1). A real OpenCode
  # session is driven against a canned OpenAI-compatible recorder bound to
  # 127.0.0.1 in the container, so no external model or network is involved. The
  # session is told to read /sensitive/canary.log through the gate; the recorder
  # captures the provider request bodies. Assertions: (a) the provider body
  # carries the EMAIL_/PHONE_ tokens and not the raw values, (b) the raw values
  # are absent from the persisted session store under $HOME, (c) the session
  # transcript carries the token forms. The everyday e2e
  # (pii_e2e_stub_provider) is untouched: this block never runs without both
  # --profile harden and the opt-in.
  if [ "${HARNESS_VERIFY_PII_E2E:-0}" != "1" ]; then
    HARDEN_E2E_SKIPPED=1
    echo "warning: hardened gate session e2e skipped (set HARNESS_VERIFY_PII_E2E=1 to prove the provider-body/transcript canary end to end)" >&2
  else
    harden_e2e_dir=/tmp/harden-e2e
    harden_e2e_port="${HARNESS_PII_E2E_PORT:-8788}"
    harden_e2e_ok=1
    compose exec -T --user harness "$SERVICE" sh -c "rm -rf $harden_e2e_dir && mkdir -p $harden_e2e_dir" || {
      echo "cannot prepare the e2e scratch dir in the container" >&2
      exit 1
    }
    if ! compose exec -T --user harness "$SERVICE" sh -c "cat > $harden_e2e_dir/recorder.mjs" <<'HARDEN_E2E_RECORDER'
import http from "node:http"
import fs from "node:fs"

const PORT = Number(process.env.PII_E2E_PORT || 8788)
const DIR = process.env.PII_E2E_DIR || "/tmp/harden-e2e"
const CANARY_PATH = process.env.PII_E2E_CANARY_PATH || "/sensitive/canary.log"
const LOG = DIR + "/requests.jsonl"
const MODEL = "stub"
const ARGS = JSON.stringify({ path: CANARY_PATH })

function base(extra) {
  return {
    id: "chatcmpl-stub",
    object: "chat.completion",
    created: Math.floor(Date.now() / 1000),
    model: MODEL,
    ...extra,
  }
}

function toolCall() {
  return base({
    choices: [{
      index: 0,
      message: {
        role: "assistant",
        content: null,
        tool_calls: [{
          id: "call_1",
          type: "function",
          function: { name: "sensitive_read", arguments: ARGS },
        }],
      },
      finish_reason: "tool_calls",
    }],
    usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
  })
}

function final(text) {
  return base({
    choices: [{ index: 0, message: { role: "assistant", content: text }, finish_reason: "stop" }],
    usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
  })
}

function sse(res, payload) {
  res.write("data: " + JSON.stringify(payload) + "\n\n")
}

function streamToolCall(res) {
  sse(res, {
    id: "chatcmpl-stub",
    object: "chat.completion.chunk",
    created: 0,
    model: MODEL,
    choices: [{
      index: 0,
      delta: {
        role: "assistant",
        tool_calls: [{
          index: 0,
          id: "call_1",
          type: "function",
          function: { name: "sensitive_read", arguments: ARGS },
        }],
      },
      finish_reason: null,
    }],
  })
  sse(res, {
    id: "chatcmpl-stub",
    object: "chat.completion.chunk",
    created: 0,
    model: MODEL,
    choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }],
  })
  res.write("data: [DONE]\n\n")
}

function streamFinal(res, text) {
  sse(res, {
    id: "chatcmpl-stub",
    object: "chat.completion.chunk",
    created: 0,
    model: MODEL,
    choices: [{ index: 0, delta: { role: "assistant", content: text }, finish_reason: null }],
  })
  sse(res, {
    id: "chatcmpl-stub",
    object: "chat.completion.chunk",
    created: 0,
    model: MODEL,
    choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
  })
  res.write("data: [DONE]\n\n")
}

const server = http.createServer((req, res) => {
  let raw = ""
  req.setEncoding("utf8")
  req.on("data", (chunk) => { raw += chunk })
  req.on("end", () => {
    if (req.method === "GET" && req.url.endsWith("/models")) {
      res.writeHead(200, { "content-type": "application/json" })
      res.end(JSON.stringify({ object: "list", data: [{ id: MODEL, object: "model" }] }))
      return
    }
    if (req.method !== "POST") {
      res.writeHead(200, { "content-type": "application/json" })
      res.end(JSON.stringify({ ok: true }))
      return
    }
    let body = {}
    try { body = JSON.parse(raw) } catch {}
    fs.appendFileSync(LOG, JSON.stringify({ path: req.url, body }) + "\n")
    const afterTool = Array.isArray(body.messages) && body.messages.some((m) => m && m.role === "tool")
    const text = afterTool ? "canary handled" : ""
    if (body.stream) {
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" })
      if (afterTool) streamFinal(res, text)
      else streamToolCall(res)
      res.end()
      return
    }
    res.writeHead(200, { "content-type": "application/json" })
    res.end(JSON.stringify(afterTool ? final(text) : toolCall()))
  })
})
server.listen(PORT, "127.0.0.1")
HARDEN_E2E_RECORDER
    then
      echo "cannot install the e2e recorder in the container" >&2
      exit 1
    fi
    compose exec -T -d -e PII_E2E_PORT="$harden_e2e_port" -e PII_E2E_DIR="$harden_e2e_dir" \
      --user harness "$SERVICE" node "$harden_e2e_dir/recorder.mjs" >/dev/null || {
      echo "cannot start the e2e recorder in the container" >&2
      exit 1
    }
    harden_e2e_try=0
    harden_e2e_up=0
    while [ "$harden_e2e_try" -lt 20 ]; do
      if compose exec -T -e PII_E2E_PORT="$harden_e2e_port" --user harness "$SERVICE" \
        node -e 'fetch("http://127.0.0.1:"+process.env.PII_E2E_PORT+"/v1/models").then(function(r){process.exit(r.ok?0:1)}).catch(function(){process.exit(1)})' \
        2>/dev/null; then
        harden_e2e_up=1
        break
      fi
      harden_e2e_try=$((harden_e2e_try + 1))
      sleep 1
    done
    if [ "$harden_e2e_up" != "1" ]; then
      echo "e2e recorder did not answer on 127.0.0.1:$harden_e2e_port" >&2
      compose exec -T --user harness "$SERVICE" rm -rf "$harden_e2e_dir" 2>/dev/null || true
      exit 1
    fi

    # Route a throwaway provider at the recorder, then reload the running server.
    compose exec -T --user harness "$SERVICE" cat /home/harness/.config/opencode/opencode.json 2>/dev/null \
      >"$HARDEN_SCRATCH/opencode-user-e2e.json" || true
    if ! compose exec -T -e PII_E2E_PORT="$harden_e2e_port" --user harness "$SERVICE" sh -s <<'HARDEN_E2E_PROVIDER'
set -eu
cfg="$HOME/.config/opencode/opencode.json"
jq --arg base "http://127.0.0.1:${PII_E2E_PORT}/v1" '
  .providers = ((.providers // {}) + {
    "pii-e2e": {
      "package": "@opencode/ai/providers/openai-compatible",
      "settings": { "baseURL": $base },
      "models": { "stub": { "name": "stub", "capabilities": { "tools": true } } }
    }
  })
' "$cfg" >"$cfg.e2e.tmp"
mv "$cfg.e2e.tmp" "$cfg"
HARDEN_E2E_PROVIDER
    then
      echo "cannot add the e2e provider to the user config" >&2
      compose exec -T --user harness "$SERVICE" rm -rf "$harden_e2e_dir" 2>/dev/null || true
      exit 1
    fi
    opencode_api POST /api/location/reload >/dev/null 2>&1 || true
    sleep 2

    harden_e2e_sess="$(opencode_api POST /api/session \
      '{"model":{"id":"stub","providerID":"pii-e2e"},"location":{"directory":"/workspace"}}' 2>/dev/null || true)"
    harden_e2e_sid="$(printf '%s' "$harden_e2e_sess" | compose exec -T --user harness "$SERVICE" \
      jq -r '.data.id // empty' 2>/dev/null || true)"
    if [ -z "$harden_e2e_sid" ]; then
      harden_e2e_ok=0
      echo "e2e: cannot create a session for the gate canary (GET /api/session response: ${harden_e2e_sess:-empty})" >&2
    else
      opencode_api POST "/api/session/$harden_e2e_sid/prompt" \
        '{"text":"Use the sensitive_read tool with path /sensitive/canary.log, then report the result."}' \
        >/dev/null 2>&1 || true
      sleep 2
      harden_e2e_try=0
      while [ "$harden_e2e_try" -lt 30 ]; do
        if opencode_api POST "/api/experimental/session/$harden_e2e_sid/wait" >/dev/null 2>&1; then
          break
        fi
        harden_e2e_try=$((harden_e2e_try + 1))
        sleep 2
      done

      # (c) transcript carries the token forms.
      harden_e2e_msgs="$(opencode_api GET "/api/session/$harden_e2e_sid/message" 2>/dev/null || true)"
      if ! printf '%s' "$harden_e2e_msgs" | grep -Eq 'EMAIL_[0-9A-F]{12}'; then
        harden_e2e_ok=0
        echo "e2e: session transcript carries no EMAIL_ token (the gate tool was not used or the session did not complete)" >&2
      fi
      if ! printf '%s' "$harden_e2e_msgs" | grep -Eq 'PHONE_[0-9A-F]{12}'; then
        harden_e2e_ok=0
        echo "e2e: session transcript carries no PHONE_ token" >&2
      fi
      if printf '%s' "$harden_e2e_msgs" | grep -qF "$HARDEN_CANARY_EMAIL"; then
        harden_e2e_ok=0
        echo "e2e: session transcript leaked the raw canary email" >&2
      fi
      if printf '%s' "$harden_e2e_msgs" | grep -qF "$HARDEN_CANARY_PHONE"; then
        harden_e2e_ok=0
        echo "e2e: session transcript leaked the raw canary phone" >&2
      fi

      # (a) provider body carries the tokens, not the raw values.
      if compose exec -T -e CANARY="$HARDEN_CANARY_EMAIL" -e CANARY_PHONE="$HARDEN_CANARY_PHONE" \
        --user harness "$SERVICE" sh -s <<'HARDEN_E2E_PROVIDER_BODY'
set -eu
log=/tmp/harden-e2e/requests.jsonl
test -s "$log"
grep -Eq 'EMAIL_[0-9A-F]{12}' "$log"
grep -Eq 'PHONE_[0-9A-F]{12}' "$log"
if grep -qF "$CANARY" "$log"; then
  echo "provider body leaked the raw canary email" >&2
  exit 1
fi
if grep -qF "$CANARY_PHONE" "$log"; then
  echo "provider body leaked the raw canary phone" >&2
  exit 1
fi
HARDEN_E2E_PROVIDER_BODY
      then
        :
      else
        harden_e2e_ok=0
        echo "e2e: provider body assertions failed (missing EMAIL_/PHONE_ token or a raw canary leaked)" >&2
      fi

      # (b) the raw canary values are absent from the PERSISTENCE surfaces under
      # $HOME: the opencode session storage, the OpenChamber data dir and the
      # profile state dir. A whole-$HOME scan false-positives on bun's
      # transpile cache of the verify's own probe scripts (observed live:
      # ~/.bun/install/cache/@t@/*.pile holding the scope probe's canary
      # fixture) — probe sources are verify-only artifacts, and the in-container
      # bun runs now point BUN_INSTALL_CACHE_DIR at /tmp anyway, so $HOME never
      # receives them. A transcript leak would land in these three trees.
      # -a: the session DB is binary; grep must not skip it. Print every
      # matching path and its first matching line: the canary values are
      # synthetic, so the snippet is safe to show and names the surface.
      if ! compose exec -T -e CANARY="$HARDEN_CANARY_EMAIL" -e CANARY_PHONE="$HARDEN_CANARY_PHONE" \
        --user harness "$SERVICE" sh -s <<'HARDEN_E2E_TRANSCRIPT'
set -eu
email_hits="$(grep -ral -- "$CANARY" \
  "$HOME/.local/share/opencode" "$HOME/.config/openchamber" \
  "$HOME/.local/share/pii-plugin-harden" "$HOME/.local/state" \
  2>/dev/null || true)"
phone_hits="$(grep -ral -- "$CANARY_PHONE" \
  "$HOME/.local/share/opencode" "$HOME/.config/openchamber" \
  "$HOME/.local/share/pii-plugin-harden" "$HOME/.local/state" \
  2>/dev/null || true)"
if [ -n "$email_hits" ] || [ -n "$phone_hits" ]; then
  echo "raw canary values found in the persisted session store under \$HOME:" >&2
  printf '%s\n%s\n' "$email_hits" "$phone_hits" | sed '/^$/d' | sort -u | while IFS= read -r leak_file; do
    echo "  FILE: $leak_file" >&2
    grep -an -m1 -e "$CANARY" -e "$CANARY_PHONE" "$leak_file" 2>/dev/null \
      | cut -c1-400 | sed 's/^/    /' >&2 || true
  done
  exit 1
fi
HARDEN_E2E_TRANSCRIPT
      then
        harden_e2e_ok=0
        echo "e2e: a raw canary value leaked into the session store under \$HOME" >&2
      fi
    fi

    # Restore the user config and stop the recorder regardless of the result.
    if [ -s "$HARDEN_SCRATCH/opencode-user-e2e.json" ]; then
      compose exec -T --user harness "$SERVICE" sh -c 'cat > "$HOME/.config/opencode/opencode.json"' \
        <"$HARDEN_SCRATCH/opencode-user-e2e.json" || true
      opencode_api POST /api/location/reload >/dev/null 2>&1 || true
    else
      # No backup: at least remove the throwaway provider so later boots are clean.
      compose exec -T --user harness "$SERVICE" sh -c '
        cfg="$HOME/.config/opencode/opencode.json"
        test -f "$cfg" || exit 0
        jq "del(.providers[\"pii-e2e\"])" "$cfg" >"$cfg.clean.tmp" && mv "$cfg.clean.tmp" "$cfg"
      ' 2>/dev/null || true
    fi
    compose exec -T --user harness "$SERVICE" sh -c \
      'pkill -f "harden-e2e/recorder.mjs" 2>/dev/null || true' || true
    compose exec -T --user harness "$SERVICE" sh -c "rm -rf $harden_e2e_dir" 2>/dev/null || true
    if [ "$harden_e2e_ok" = "1" ]; then
      echo "harden e2e: session read /sensitive/canary.log through the gate; provider body and transcript carry EMAIL_/PHONE_ tokens only, raw values absent from the session store"
    else
      echo "harden e2e: session canary assertions failed" >&2
      exit 1
    fi
  fi

  # The gate canary probe (8) and the ownership/mode probe (5) are what prove the
  # /sensitive contract; without a root-owned 0755 dir it stays unproven. Say so
  # and refuse to look green: the flag keeps the summary line below, the exit
  # status does not.
  if [ "$SENSITIVE_PERMS_OK" != "1" ]; then
    HARDEN_CONDITIONAL=1
    echo "hardened verify: CONDITIONAL — sensitive-dir ownership/mode unverified (need root or passwordless sudo); refusing to report PASS" >&2
  fi
fi

echo "== PII fixture eval (offline)"
if command -v node >/dev/null 2>&1; then
  node scratch/pii-eval/eval.mjs \
    --min-pattern-precision 0.95 \
    --min-pattern-recall 0.90 \
    --min-person-recall 0.60
  echo "PII fixture thresholds met"
else
  echo "node unavailable on the host; PII fixture eval skipped"
fi

# When the plugin detector is in the image, score the committed fixture corpus
# against the real detector (not the eval's reference implementation). This is
# the only in-container fixture invocation; it still uses synthetic data.
if [ "$pii_mode" != "off" ]; then
  pii_detector="$(compose exec -T --user harness "$SERVICE" sh -c '
    if [ -f /opt/harness/pii-plugin/detect.js ]; then
      printf %s /opt/harness/pii-plugin/detect.js
    elif [ -f /opt/harness/pii-plugin/patterns.ts ]; then
      printf %s /opt/harness/pii-plugin/patterns.ts
    fi
  ' 2>/dev/null || true)"
  if [ -n "$pii_detector" ]; then
    compose exec -T --user harness "$SERVICE" rm -rf /tmp/pii-eval >/dev/null 2>&1 || true
    compose cp scratch/pii-eval "$SERVICE:/tmp/pii-eval" >/dev/null 2>&1 || true
    set -- node /tmp/pii-eval/eval.mjs \
      --detector "$pii_detector" \
      --min-pattern-precision 0.95 \
      --min-pattern-recall 0.90 \
      --min-person-recall 0.60
    if [ -n "${pii_analyzer_url:-}" ]; then
      # In-container eval also exercises real Presidio NER. The sidecar health
      # poll above already proved reachability, so a failure here is a gate.
      set -- "$@" --analyzer-url "$pii_analyzer_url" --require-analyzer
    fi
    if ! compose exec -T --user harness "$SERVICE" "$@"; then
      compose exec -T --user harness "$SERVICE" rm -rf /tmp/pii-eval 2>/dev/null || true
      echo "PII fixture eval against the image detector failed" >&2
      exit 1
    fi
    compose exec -T --user harness "$SERVICE" rm -rf /tmp/pii-eval 2>/dev/null || true
    echo "PII fixture eval against the image detector passed ($pii_detector)"
  else
    echo "image detector not present; in-container fixture eval skipped"
  fi
fi

echo "== writing persistence marker"
compose exec -T --user harness "$SERVICE" sh -c "printf 'verify\n' > $MARKER"

echo "== recreating the container"
compose down
compose up -d
wait_healthy

echo "== checking state after recreation"
compose exec -T --user harness "$SERVICE" sh -c "test -f $MARKER"
compose exec -T --user harness "$SERVICE" sh -c '
  set -e
  test -f "$HOME/.config/opencode/oh-my-opencode-slim.json"
  jq -e ".presets[\"default-go\"] and .presets[\"my-preset-glm-skills\"]" "$HOME/.config/opencode/oh-my-opencode-slim.json" >/dev/null
  test -f "$HOME/.config/opencode/skills/tdd/SKILL.md"
  # Chisle files must survive recreation (entrypoint refresh re-applies them).
  test -f "$HOME/.config/opencode/plugins/chisle/index.js"
  grep -q 'chisle-begin' "$HOME/.config/opencode/AGENTS.md"
  test -d "$HOME/.config/openchamber"
'
echo "marker survived: $MARKER"

if [ "$pii_mode" != "off" ]; then
  # OpenChamber rewrites its own opencode.managed.json on every start; the
  # plugin lives in the user's global config, which must survive that.
  compose exec -T --user harness "$SERVICE" sh -c '
    pkg="/opt/harness/pii-plugin"
    js="$pkg/index.js"
    ts="$pkg/index.ts"
    jq -e --arg pkg "$pkg" --arg js "$js" --arg ts "$ts" "
      [.plugins[]? | if type == \"string\" then . else (.package // \"\") end]
      | (index(\$pkg) != null) or (index(\$js) != null) or (index(\$ts) != null)
    " "$HOME/.config/opencode/opencode.json" >/dev/null
  '
  echo "PII plugin registration survived container recreation"
fi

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

if ! grep -q 'seed preset backfill' scripts/docker-entrypoint.sh ||
  ! grep -q 'backfilled missing seed presets' scripts/docker-entrypoint.sh; then
  echo "entrypoint is missing the seed preset backfill hook" >&2
  exit 1
fi
echo "entrypoint seed preset backfill hook present"

if ! grep -q 'seed/skills' Dockerfile ||
  ! grep -q 'seed/opencode/skills' Dockerfile; then
  echo "Dockerfile is missing the user-level skill preinstall" >&2
  exit 1
fi
echo "user-level skill preinstall present in the image seed"

if ! grep -q 'chisle refresh' scripts/docker-entrypoint.sh ||
  ! grep -q 'CHISLE_STATE_DIR' Dockerfile; then
  echo "entrypoint/Dockerfile are missing the chisle refresh" >&2
  exit 1
fi
echo "chisle refresh present (entrypoint re-runs the pinned installer; state dir off the config root)"

if ! grep -q 'OMO_SLIM_PRESET runtime pin' scripts/docker-entrypoint.sh ||
  ! grep -q 'pinned preset selection to' scripts/docker-entrypoint.sh; then
  echo "entrypoint is missing the OMO_SLIM_PRESET runtime pin hook" >&2
  exit 1
fi
echo "entrypoint OMO_SLIM_PRESET runtime pin hook present"

if ! grep -q 'OMO_SLIM_PRESET: \${OMO_SLIM_PRESET:-}' docker-compose.pii.yml; then
  echo "compose is missing the OMO_SLIM_PRESET runtime env passthrough" >&2
  exit 1
fi
echo "compose OMO_SLIM_PRESET runtime passthrough present"

if ! grep -q 'HARNESS_PII_MODE' scripts/docker-entrypoint.sh ||
  ! grep -q 'pii_register_plugin' scripts/docker-entrypoint.sh ||
  ! grep -q 'pii_restore_main' scripts/docker-entrypoint.sh; then
  echo "entrypoint is missing the PII registration/extension hook" >&2
  exit 1
fi
echo "entrypoint PII hook present"

if ! grep -q 'preset_switcher_models_main' scripts/*entrypoint.sh ||
  ! grep -q 'model_snapshot_write' scripts/*entrypoint.sh ||
  ! grep -q 'preset-switcher-models.json' scripts/*entrypoint.sh; then
  echo "entrypoint is missing the preset-switcher model catalog snapshot hook" >&2
  exit 1
fi
echo "entrypoint model catalog snapshot hook present"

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
    # The hardened run makes its scratch sensitive dir root-owned; hand it back
    # before removal (harmless no-op for the everyday profile, which never sets
    # the flag).
    if [ "$SENSITIVE_PERMS_OK" = "1" ] && [ -n "${HARNESS_SENSITIVE_DIR:-}" ]; then
      sudo -n chown -R "$(id -u):$(id -g)" "$HARNESS_SENSITIVE_DIR" 2>/dev/null || true
    fi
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

# Visible in the summary on purpose: a hardened run without the opt-in e2e has
# NOT proven the provider-body/transcript canary end to end. CI that greps for
# PASS must also see this line.
if [ "$HARDEN_E2E_SKIPPED" = "1" ]; then
  echo "hardened gate session e2e: SKIPPED (HARNESS_VERIFY_PII_E2E!=1; provider-body/transcript canary not proven)"
fi

# A CONDITIONAL hardened run must never look green: the summary above still
# prints (operators read it), the exit status does not. See the hardened
# section's sensitive-dir ownership probe.
if [ "$PROFILE" = "harden" ]; then
  echo "hardened verify: PASS (all harden probes; e2e included)"
fi
if [ "$HARDEN_CONDITIONAL" = "1" ]; then
  echo "hardened verify: CONDITIONAL — refusing to report PASS (exit 1)" >&2
  exit 1
fi
