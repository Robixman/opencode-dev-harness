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

# --- 0. hardened managed OpenCode policy ----------------------------------
# Runs ONLY for HARNESS_PROFILE=harden (compose passes it for the hardened
# profile). The guard is the first statement, so an everyday boot (unset,
# empty or any other value) creates no directory and writes no file: the
# everyday stack must never inherit the lockdown.
#
# /etc/opencode is OpenCode's hard-coded system config directory. It loads
# LAST, and OpenCode splits the `policies` key out of every document into a
# protected list that user/project config cannot lift
# (packages/core/src/managed-policy.ts).
#
# Statement precedence (verified against OpenCode v2.3.0,
# managed-policy.ts:10-39):
#   * documents load in entries order, the managed document LAST;
#     ManagedPolicy.statements reverses the documents, so the managed
#     document's statements sit at the END of the list;
#   * matching is findLast: within one document the LAST matching statement
#     wins, and the default when nothing matches is allow.
# Therefore every section below starts with its deny-catch-all and lists the
# specific allows AFTER it. Never move an allow before its deny: the deny
# would win and silently kill the allow (an allow-first plugin.use section
# would disable the PII plugin itself and the boot would lose redaction).
#
# Semantics:
#   * tool.use resources are matched as `${permission-action}:${resource}`.
#     The builtin read/grep/glob tools are DENIED (no allow follows the
#     catch-all): they are raw-read primitives whose lexical path resolution
#     cannot see symlinks, so a /workspace symlink -> /sensitive would be
#     followed once /sensitive is readable by the container user. The gate
#     tools `sensitive_read`/`sensitive_search` (seed/sensitive-gate) are the
#     only sanctioned channel: they assert their own action names and enforce
#     realpath + lstat symlink refusal in-process. `sqlgate` (HTTP to the
#     compose-network SQL service; rows are redacted service-side) and
#     `sensitive_shell` (argv-allowlisted `ls` / `git status`, output redacted
#     in-process) are allowed for the same reason: each is its own gate, not a
#     raw primitive. Builtin `shell` stays DENIED (no shell allow anywhere).
#     `edit:*` stays allowed:
#     edit also resolves lexically, but its writes fail on the :ro mount and it
#     returns only success/count to the model (accepted residuals are
#     documented in docker-compose.harden.yml).
#   * No `external_directory` statement anywhere, allow or deny. The gate
#     tools assert `sensitive_read`/`sensitive_search`; allowing
#     external_directory would auto-approve every allowed file tool directly
#     into /sensitive and bypass the gate.
#   * `permissions` is the catalog/UX channel (Tool.snapshot hides a tool when
#     its last matching rule is `*` + deny); the `policies` hook is the real
#     ceiling and can only deny.
#
# Fail closed: a writable shadow (opencode.jsonc), a missing or unparsable
# seed config, or a seed without a readable plugin list aborts the boot. A
# hardened boot without the complete plugin allow-list is unacceptable.
# Idempotent: the content is deterministic given the same image, so the file
# is rewritten on every hardened boot.
MANAGED_DIR="${MANAGED_DIR:-/etc/opencode}"
MANAGED_CONFIG="$MANAGED_DIR/opencode.json"
MANAGED_SEED_CONFIG="${MANAGED_SEED_CONFIG:-/opt/harness/seed/opencode/opencode.json}"
MANAGED_RUNTIME_CONFIG_DIR="${MANAGED_RUNTIME_CONFIG_DIR:-$APP_HOME/.config/opencode}"

# Print plugin targets for the allow-list. The first form keeps the literal
# absolute target (plugin.use matching compares the raw config string,
# packages/core/src/tool/plugin/module.ts:53); the second adds the realpath so
# a symlinked or trailing-slash target still matches. Only absolute strings.
managed_abs_plugin() {
  _map_raw="$1"
  case "$_map_raw" in
    /*) ;;
    *) _map_raw="$MANAGED_RUNTIME_CONFIG_DIR/$_map_raw" ;;
  esac
  printf '%s\n' "$_map_raw"
  unset _map_raw
  return 0
}

managed_real_plugin() {
  _map_real="$1"
  case "$_map_real" in
    /*) ;;
    *) _map_real="$MANAGED_RUNTIME_CONFIG_DIR/$_map_real" ;;
  esac
  if command -v realpath >/dev/null 2>&1; then
    _map_resolved="$(realpath -m -- "$_map_real" 2>/dev/null)" || _map_resolved=""
    [ -n "$_map_resolved" ] && _map_real="$_map_resolved"
    unset _map_resolved
  fi
  printf '%s\n' "$_map_real"
  unset _map_real
  return 0
}

# Hardened profile: refuse the root escape hatch. Root trivially reads the
# /sensitive tree and would run the gate tools with root reach, so PUID=0 would
# defeat the profile. Everyday boots keep the escape hatch untouched.
harden_guard_uid() {
  if [ "${HARNESS_PROFILE:-}" = "harden" ] && [ "${PUID:-1000}" = "0" ]; then
    log "hardened: PUID=0 is not allowed (root bypasses the /sensitive gate); refusing to start"
    exit 1
  fi
  return 0
}

managed_policy_main() {
  if [ "${HARNESS_PROFILE:-}" != "harden" ]; then
    return 0
  fi

  if ! command -v jq >/dev/null 2>&1; then
    log "hardened: jq is unavailable; cannot install the managed policy (refusing to start)"
    exit 1
  fi
  if [ -f "$MANAGED_DIR/opencode.jsonc" ]; then
    log "hardened: $MANAGED_DIR/opencode.jsonc exists and would shadow the managed policy; remove it (refusing to start)"
    exit 1
  fi
  if [ ! -f "$MANAGED_SEED_CONFIG" ]; then
    log "hardened: seed config $MANAGED_SEED_CONFIG is missing; cannot build the plugin allow-list (refusing to start)"
    exit 1
  fi
  if ! jq -e . "$MANAGED_SEED_CONFIG" >/dev/null 2>&1; then
    log "hardened: seed config $MANAGED_SEED_CONFIG does not parse; refusing to start"
    exit 1
  fi
  if ! mkdir -p "$MANAGED_DIR" 2>/dev/null || ! chmod 0755 "$MANAGED_DIR" 2>/dev/null; then
    log "hardened: cannot prepare $MANAGED_DIR (0755); refusing to start"
    exit 1
  fi

  # Every plugin target the baked seed registers (string or {package:...}
  # entries), plus the PII plugin and the sensitive gate, which the hardened
  # profile always loads. The gate is registered HERE, in the managed layer
  # only: a user-layer write would persist in the bind-mounted home and leak
  # the gate into a later everyday boot of the same home.
  _mp_targets="$(jq -r '
      [(.plugins // []), (.plugin // [])]
      | map(if type == "array" then . else [.] end)
      | add // []
      | .[]
      | if type == "string" then .
        elif type == "object" then (.package // empty)
        else empty end
    ' "$MANAGED_SEED_CONFIG" 2>/dev/null)" || {
    log "hardened: cannot read plugin targets from $MANAGED_SEED_CONFIG; refusing to start"
    exit 1
  }
  if [ -z "$_mp_targets" ]; then
    log "hardened: seed config $MANAGED_SEED_CONFIG lists no plugin targets; refusing to start"
    exit 1
  fi

  _mp_plugins_json=""
  _mp_match_json=""
  _mp_raw_list="$(printf '%s\n' "$_mp_targets" "/opt/harness/pii-plugin" \
    | while IFS= read -r _mp_target; do
        [ -n "$_mp_target" ] || continue
        managed_abs_plugin "$_mp_target"
      done)" || _mp_raw_list=""
  _mp_canon_list="$(printf '%s\n' "$_mp_raw_list" \
    | while IFS= read -r _mp_target; do
        [ -n "$_mp_target" ] || continue
        managed_real_plugin "$_mp_target"
      done \
    | awk 'NF && !seen[$0]++')" || _mp_canon_list=""
  # `plugins` loads the canonical targets only (no duplicate load from the
  # literal spellings); the policy allow-list carries both spellings.
  _mp_plugins_json="$(printf '%s\n' "$_mp_canon_list" \
    | awk 'NF' | jq -R . | jq -s 'map(select(length > 0))' 2>/dev/null)" || _mp_plugins_json=""
  _mp_match_json="$(printf '%s\n' "$_mp_raw_list" "$_mp_canon_list" \
    | awk 'NF && !seen[$0]++' | jq -R . | jq -s 'map(select(length > 0))' 2>/dev/null)" || _mp_match_json=""
  if [ -z "$_mp_plugins_json" ] || ! printf '%s' "$_mp_plugins_json" \
       | jq -e '(type == "array") and (length > 0)' >/dev/null 2>&1 \
     || [ -z "$_mp_match_json" ] || ! printf '%s' "$_mp_match_json" \
       | jq -e '(type == "array") and (length > 0)' >/dev/null 2>&1; then
    log "hardened: could not build the plugin allow-list from $MANAGED_SEED_CONFIG; refusing to start"
    exit 1
  fi

  # Directory-discovered plugins never appear in plugins[]/plugin[]: the seed
  # ships plugins/chisle as a directory source under the runtime config dir.
  # Allow exactly the two discovery roots (the plugin.use catch-all stays
  # first; every allow follows it).
  _mp_cfg_dir="$MANAGED_RUNTIME_CONFIG_DIR"
  if command -v realpath >/dev/null 2>&1; then
    _mp_cfg_dir="$(realpath -m -- "$MANAGED_RUNTIME_CONFIG_DIR" 2>/dev/null)" \
      || _mp_cfg_dir="$MANAGED_RUNTIME_CONFIG_DIR"
  fi

  # Deny-catch-alls first, specific allows last (see the precedence note above).
  if ! jq -n --argjson plugins "$_mp_plugins_json" --argjson match "$_mp_match_json" \
       --arg cfg "$_mp_cfg_dir" '{
        "$schema": "https://opencode.ai/config.json",
        plugins: (($plugins + ["/opt/harness/sensitive-gate"]) | unique),
        policies: [
          {"action": "tool.use", "resource": "*", "effect": "deny"},
          {"action": "tool.use", "resource": "edit:*", "effect": "allow"},
          {"action": "tool.use", "resource": "question:*", "effect": "allow"},
          {"action": "tool.use", "resource": "todowrite:*", "effect": "allow"},
          {"action": "tool.use", "resource": "subagent:*", "effect": "allow"},
          {"action": "tool.use", "resource": "skill:*", "effect": "allow"},
          {"action": "tool.use", "resource": "sensitive_read:*", "effect": "allow"},
          {"action": "tool.use", "resource": "sensitive_search:*", "effect": "allow"},
          {"action": "tool.use", "resource": "sqlgate:*", "effect": "allow"},
          {"action": "tool.use", "resource": "sensitive_shell:*", "effect": "allow"},
          {"action": "plugin.use", "resource": "*", "effect": "deny"},
          ($match[] | {"action": "plugin.use", "resource": ., "effect": "allow"}),
          {"action": "plugin.use", "resource": "/opt/harness/sensitive-gate", "effect": "allow"},
          {"action": "plugin.use", "resource": ($cfg + "/plugins/*"), "effect": "allow"},
          {"action": "plugin.use", "resource": ($cfg + "/plugin/*"), "effect": "allow"},
          {"action": "mcp.use", "resource": "*", "effect": "deny"},
          {"action": "websearch.use", "resource": "*", "effect": "deny"}
        ],
        permissions: [
          {"action": "*", "resource": "*", "effect": "deny"},
          {"action": "edit", "resource": "*", "effect": "allow"},
          {"action": "question", "resource": "*", "effect": "allow"},
          {"action": "todowrite", "resource": "*", "effect": "allow"},
          {"action": "subagent", "resource": "*", "effect": "allow"},
          {"action": "sensitive_read", "resource": "*", "effect": "allow"},
          {"action": "sensitive_search", "resource": "*", "effect": "allow"},
          {"action": "skill", "resource": "*", "effect": "allow"},
          {"action": "sqlgate", "resource": "*", "effect": "allow"},
          {"action": "sensitive_shell", "resource": "*", "effect": "allow"}
        ]
      }' >"$MANAGED_DIR/.opencode.json.managed.tmp" 2>/dev/null; then
    rm -f "$MANAGED_DIR/.opencode.json.managed.tmp" 2>/dev/null || true
    log "hardened: could not render the managed policy; refusing to start"
    unset _mp_targets _mp_plugins_json _mp_match_json _mp_raw_list _mp_canon_list _mp_cfg_dir
    exit 1
  fi
  if ! mv -f "$MANAGED_DIR/.opencode.json.managed.tmp" "$MANAGED_CONFIG"; then
    rm -f "$MANAGED_DIR/.opencode.json.managed.tmp" 2>/dev/null || true
    log "hardened: could not install $MANAGED_CONFIG; refusing to start"
    unset _mp_targets _mp_plugins_json _mp_match_json _mp_raw_list _mp_canon_list _mp_cfg_dir
    exit 1
  fi

  chmod 0644 "$MANAGED_CONFIG" 2>/dev/null || true
  # The root phase already runs as root; assert ownership explicitly so a
  # world-writable or foreign-owned file can never be the loaded policy.
  if [ "$(id -u)" = "0" ]; then
    if ! chown root:root "$MANAGED_DIR" "$MANAGED_CONFIG" 2>/dev/null; then
      log "hardened: cannot set root:root ownership on $MANAGED_DIR; refusing to start"
      unset _mp_targets _mp_plugins_json _mp_match_json _mp_raw_list _mp_canon_list _mp_cfg_dir
      exit 1
    fi
  fi
  if ! jq -e . "$MANAGED_CONFIG" >/dev/null 2>&1; then
    log "hardened: $MANAGED_CONFIG does not parse after writing; refusing to start"
    unset _mp_targets _mp_plugins_json _mp_match_json _mp_raw_list _mp_canon_list _mp_cfg_dir
    exit 1
  fi

  log "hardened managed policy installed at /etc/opencode/opencode.json (profile=harden)"
  unset _mp_targets _mp_plugins_json _mp_match_json _mp_raw_list _mp_canon_list _mp_cfg_dir
  return 0
}

# --- 1/2. ownership + privilege drop --------------------------------------
if [ "$(id -u)" = "0" ]; then
  harden_guard_uid
  managed_policy_main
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

# --- 3a. seed preset backfill ----------------------------------------------
# `cp -a -n` never overwrites, so a home seeded by an older image keeps its
# existing oh-my-opencode-slim.json and would never gain the seed presets
# (default-go, my-preset-glm-skills) on upgrade without a wipe. Add only the
# missing preset entries: existing (possibly customised) entries are left
# untouched, and the top-level .preset selection is never changed here.
# Fail-open: no jq, no source, or no target just leaves the file as is.
PRESET_SRC="/opt/harness/project-preset.json"
PRESET_TARGET="$CONFIG_DIR/oh-my-opencode-slim.json"
if [ -f "$PRESET_SRC" ] && [ -f "$PRESET_TARGET" ] \
   && command -v jq >/dev/null 2>&1; then
  PRESET_COUNT="$(jq -r '.presets | length' "$PRESET_SRC" 2>/dev/null || echo 0)"
  if [ "${PRESET_COUNT}" -gt 0 ]; then
    if jq --slurpfile p "$PRESET_SRC" '
        reduce ($p[0].presets | keys[]) as $k (.;
          if (.presets // {}) | has($k) then . else .presets[$k] = $p[0].presets[$k] end)
      ' "$PRESET_TARGET" >"$CONFIG_DIR/.oh-my-opencode-slim.json.preset.tmp" 2>/dev/null; then
      if cmp -s "$CONFIG_DIR/.oh-my-opencode-slim.json.preset.tmp" "$PRESET_TARGET"; then
        rm -f "$CONFIG_DIR/.oh-my-opencode-slim.json.preset.tmp"
      else
        mv "$CONFIG_DIR/.oh-my-opencode-slim.json.preset.tmp" "$PRESET_TARGET"
        log "backfilled missing seed presets"
      fi
    else
      rm -f "$CONFIG_DIR/.oh-my-opencode-slim.json.preset.tmp"
      log "warning: could not backfill the seed presets; leaving the config as is"
    fi
  fi
  unset PRESET_COUNT
fi
unset PRESET_SRC PRESET_TARGET

# --- 3a-2. OMO_SLIM_PRESET runtime pin --------------------------------------
# OMO_SLIM_PRESET is a build arg (it selects the seed's baked preset), and when
# also passed as a container env var it becomes a declarative runtime pin: the
# selection is re-applied on every start, like HARNESS_SMALL_MODEL. This is
# what makes the env var effective on homes seeded before the bake. Leave it
# unset/empty (comment it out in .env) to let the Preset Switcher panel or
# /preset own the selection across restarts. Fail-open: no jq, missing target,
# or an unknown preset name just leaves the config as is.
PIN_TARGET="$CONFIG_DIR/oh-my-opencode-slim.json"
if [ -n "${OMO_SLIM_PRESET:-}" ] && [ -f "$PIN_TARGET" ] \
   && command -v jq >/dev/null 2>&1; then
  if jq -e --arg n "$OMO_SLIM_PRESET" '(.presets // {}) | has($n)' \
       "$PIN_TARGET" >/dev/null 2>&1; then
    if [ "$(jq -r '.preset // ""' "$PIN_TARGET")" != "$OMO_SLIM_PRESET" ]; then
      if jq --arg n "$OMO_SLIM_PRESET" '.preset = $n' "$PIN_TARGET" \
           >"$CONFIG_DIR/.oh-my-opencode-slim.json.pin.tmp" 2>/dev/null; then
        mv "$CONFIG_DIR/.oh-my-opencode-slim.json.pin.tmp" "$PIN_TARGET"
        log "pinned preset selection to $OMO_SLIM_PRESET (OMO_SLIM_PRESET)"
      else
        rm -f "$CONFIG_DIR/.oh-my-opencode-slim.json.pin.tmp"
        log "warning: could not apply OMO_SLIM_PRESET=$OMO_SLIM_PRESET; selection left as is"
      fi
    fi
  else
    log "warning: OMO_SLIM_PRESET=$OMO_SLIM_PRESET is not a preset in the config; selection left as is"
  fi
fi
unset PIN_TARGET

# --- 3b. PII redaction: model-bound context only, raw UI ------------------
# The plugin redacts the *copy* of the transcript that is bound for the model
# and tokenises the outbound http.request body; the OpenChamber UI transcript
# is never mutated and /restore maps tokens back for the panel. Registration is
# re-applied on every start, like the preset switcher, so a config-volume reset
# or a UI edit cannot silently disable redaction.
#
# Runtime contract (compose forwards these; secrets never enter the config
# file or a log line):
#   HARNESS_PII_MODE                 enforce|shadow|off      (default enforce)
#   HARNESS_PII_ANALYZER_URL         Presidio sidecar base   (default http://pii-analyzer:3000)
#   HARNESS_PII_ENTITIES             comma-separated entity list
#   HARNESS_PII_TIMEOUT_MS           analyzer timeout        (default 8000)
#   HARNESS_PII_IP_ALLOWLIST         comma-separated IPs/CIDRs/hosts kept as-is
#   HARNESS_PII_DEGRADE_SECOND_CHANCE 0 keeps the body seam strict (default);
#                                    1 lets a degraded second chance pass
#   HARNESS_PII_TOKEN_KEY            HMAC key for TYPE_<12hex> tokens
#   HARNESS_PII_RESTORE_SECRET       per-install loopback restore secret
#   HARNESS_PII_STATE_DIR            vault/audit/key directory
#                                    (default ~/.local/share/pii-plugin; the
#                                    hardened profile pins a separate dir and
#                                    the entrypoint follows it)
# When either secret is absent it is generated once (openssl, od fallback)
# and persisted 0600 under the bind-mounted plugin state dir for reuse on
# later boots; explicit env always wins. A fresh token key over a non-empty
# vault still refuses to start (it would orphan existing tokens).
#
# Restore-secret handoff: the secret is exported to the OpenCode server env AND
# materialised by the plugin at ~/.local/share/pii-plugin/restore.secret (0600)
# whenever the restore server is enabled. OpenChamber spawns guest services with
# a strict env allowlist (PATH, HOME, USER, LOGNAME, SHELL, TMPDIR, TZ, LANG*,
# XDG dirs — nothing else), so the PII Restore service cannot inherit the
# secret; it reads that file (same user) instead. Do not add the secret to any
# guest manifest or log line.
#
# OpenChamber owns and rewrites its own opencode.managed.json on every start;
# the plugin therefore lives in the user's global opencode.json, a layer
# OpenChamber never rewrites. OpenCode unions plugins across layers, so the
# managed file's own plugin list cannot drop this entry.
PII_PLUGIN_DIR="/opt/harness/pii-plugin"
# OpenCode 2 loads configured local plugins as directories, resolved through
# package.json. Accept either emitted entry (the build ships index.ts for Bun;
# an older image may ship index.js).
PII_PLUGIN_ENTRY="$PII_PLUGIN_DIR/index.js"
if [ -f "$PII_PLUGIN_DIR/index.ts" ]; then
  PII_PLUGIN_ENTRY="$PII_PLUGIN_DIR/index.ts"
fi
PII_CONFIG="$CONFIG_DIR/opencode.json"
PII_MODE="${HARNESS_PII_MODE:-enforce}"
PII_ANALYZER_URL="${HARNESS_PII_ANALYZER_URL:-http://pii-analyzer:3000}"
PII_ENTITIES="${HARNESS_PII_ENTITIES:-EMAIL_ADDRESS,PHONE_NUMBER,CREDIT_CARD,IBAN_CODE,IP_ADDRESS,PERSON,LOCATION,ORGANIZATION,EMP,OP,SKU,ORDER,BIN}"
PII_TIMEOUT_MS="${HARNESS_PII_TIMEOUT_MS:-8000}"
PII_IP_ALLOWLIST="${HARNESS_PII_IP_ALLOWLIST:-127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,fc00::/7,host.docker.internal}"
PII_DEGRADE_SECOND_CHANCE="${HARNESS_PII_DEGRADE_SECOND_CHANCE:-0}"
PII_RESTORE_PORT="${HARNESS_PII_RESTORE_PORT:-7331}"
PII_HEARTBEAT="${HARNESS_PII_HEARTBEAT:-$XDG_STATE_HOME/harness/pii-plugin.heartbeat}"
PII_READY="${HARNESS_PII_READY:-$XDG_STATE_HOME/harness/pii-plugin.ready}"
PII_TOKEN_KEY="${HARNESS_PII_TOKEN_KEY:-${HARNESS_PII_HMAC_KEY:-}}"
PII_RESTORE_SECRET="${HARNESS_PII_RESTORE_SECRET:-}"

pii_log() { printf '[harness][pii] %s\n' "$*"; }

pii_nonempty() {
  [ -n "$(printf '%s' "${1:-}" | tr -d '[:space:]')" ]
}

# Generated key material lives here (bind-mounted home: survives recreates).
# HARNESS_PII_STATE_DIR relocates the plugin's vault/audit/key directory (the
# plugin reads the same env var; seed/pii-plugin/config.ts:94). Generated keys
# and the vault-non-empty guard follow it. Unset keeps the historical default
# exactly, and HARNESS_PII_STATE_DIR naming that default changes nothing.
PII_DEFAULT_PII_DIR="$APP_HOME/.local/share/pii-plugin"
PII_GENERATED_DIR="$PII_DEFAULT_PII_DIR"
PII_COMPAT_COPY_NEEDED=0
if [ -n "${HARNESS_PII_STATE_DIR:-}" ]; then
  PII_GENERATED_DIR="$HARNESS_PII_STATE_DIR"
  _pii_state_cmp="${PII_GENERATED_DIR%/}"
  [ "$_pii_state_cmp" = "$PII_DEFAULT_PII_DIR" ] || PII_COMPAT_COPY_NEEDED=1
  unset _pii_state_cmp
fi
PII_GENERATED_TOKEN_KEY_FILE="$PII_GENERATED_DIR/generated-token.key"
PII_GENERATED_RESTORE_SECRET_FILE="$PII_GENERATED_DIR/generated-restore.secret"

# 32 random bytes as 64 hex chars. openssl first, od (coreutils) fallback.
pii_mint_key() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32 2>/dev/null && return 0
  fi
  od -A n -t x1 -N 32 /dev/urandom 2>/dev/null | tr -d '[:space:]'
}

# Print the usable secret for $1=file: the explicit value ($2) wins, then the
# persisted generated value, else mint + persist (0600). Logs to stderr so
# callers can capture stdout cleanly. Returns non-zero when nothing usable.
# (No `local`: POSIX sh only; names are function-prefixed and unset on exit.)
pii_ensure_key() {
  _pii_k=""
  if pii_nonempty "$2"; then printf '%s' "$2"; return 0; fi
  if [ -f "$1" ]; then
    _pii_k="$(tr -d '[:space:]' <"$1" 2>/dev/null)"
    if pii_nonempty "$_pii_k"; then printf '%s' "$_pii_k"; unset _pii_k; return 0; fi
  fi
  mkdir -p "$PII_GENERATED_DIR" 2>/dev/null || { unset _pii_k; return 1; }
  chmod 700 "$PII_GENERATED_DIR" 2>/dev/null || true
  _pii_k="$(pii_mint_key)"
  pii_nonempty "$_pii_k" || { unset _pii_k; return 1; }
  printf '%s' "$_pii_k" >"$1" 2>/dev/null || { unset _pii_k; return 1; }
  chmod 600 "$1" 2>/dev/null || true
  pii_log "$3 was not provided; generated and stored at $1 (0600, reused on next boot)" >&2
  printf '%s' "$_pii_k"; unset _pii_k
}

pii_write_ready() {
  if ! printf 'ready %s mode=%s analyzer=%s timeout_ms=%s token_key=%s restore_secret=%s\n' \
       "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$PII_MODE" "$PII_ANALYZER_URL" \
       "$PII_TIMEOUT_MS" \
       "$(pii_nonempty "$PII_TOKEN_KEY" && printf present || printf absent)" \
       "$(pii_nonempty "$PII_RESTORE_SECRET" && printf present || printf absent)" \
       >"$PII_READY"; then
    pii_log "cannot write readiness marker $PII_READY; refusing to start"
    exit 1
  fi
  chmod 600 "$PII_READY" 2>/dev/null || true
}

# Merge (never replace) the plugin entry. The object form is rewritten in
# place, so a mid-run UI edit is reverted on the next start while every
# unrelated plugin and key survives. A string entry from an older config is
# upgraded to the object form.
pii_register_plugin() {
  PII_CONFIG_CHANGED=0
  if ! command -v jq >/dev/null 2>&1; then
    pii_log "jq is unavailable; cannot register the plugin"
    return 1
  fi
  if [ ! -f "$PII_CONFIG" ]; then
    if ! (umask 077; printf '{}\n' >"$PII_CONFIG"); then
      pii_log "cannot create $PII_CONFIG"
      return 1
    fi
  fi

  entities_json="$(printf '%s' "$PII_ENTITIES" \
    | jq -R 'split(",") | map(gsub("^[[:space:]]+|[[:space:]]+$"; "")) | map(select(length > 0))')" \
    || entities_json='[]'
  ip_json="$(printf '%s' "$PII_IP_ALLOWLIST" \
    | jq -R 'split(",") | map(gsub("^[[:space:]]+|[[:space:]]+$"; "")) | map(select(length > 0))')" \
    || ip_json='[]'

  if ! jq --arg pkg "$PII_PLUGIN_DIR" --arg entry "$PII_PLUGIN_ENTRY" \
       --arg mode "$PII_MODE" --arg url "$PII_ANALYZER_URL" \
       --argjson timeout "$PII_TIMEOUT_MS" --argjson entities "$entities_json" \
       --argjson ips "$ip_json" --argjson degrade "$PII_DEGRADE_BOOL" \
       --arg beat "$PII_HEARTBEAT" --argjson restorePort "$PII_RESTORE_PORT" '
         .plugins = (if (.plugins | type) == "array" then .plugins else [] end)
         | .plugins = (
             .plugins
             | map(
                 if (type == "string") and (. == $pkg or . == $entry) then
                   {
                     package: $pkg,
                     options: {
                       failClosed: true,
                       mode: $mode,
                       analyzer: {url: $url, timeoutMs: $timeout},
                       analyzerUrl: $url,
                       timeoutMs: $timeout,
                       entities: $entities,
                       ipAllowlist: $ips,
                       degradeSecondChance: $degrade,
                       heartbeatPath: $beat,
                       restore: {host: "127.0.0.1", port: $restorePort}
                     }
                   }
                 elif (type == "object") and ((.package // "") == $pkg or (.package // "") == $entry) then
                   .package = $pkg
                   | .options = ((.options // {}) + {
                       failClosed: true,
                       mode: $mode,
                       analyzer: (((.options // {}).analyzer // {}) + {url: $url, timeoutMs: $timeout}),
                       analyzerUrl: $url,
                       timeoutMs: $timeout,
                       entities: $entities,
                       ipAllowlist: $ips,
                       degradeSecondChance: $degrade,
                       heartbeatPath: $beat,
                       restore: (((.options // {}).restore // {}) + {host: "127.0.0.1", port: $restorePort})
                     })
                 else . end
               )
           )
         | if ([.plugins[] | if type == "string" then . else (.package // "") end] | index($pkg)) then .
           else .plugins += [{
             package: $pkg,
             options: {
               failClosed: true,
               mode: $mode,
               analyzer: {url: $url, timeoutMs: $timeout},
               analyzerUrl: $url,
               timeoutMs: $timeout,
               entities: $entities,
               ipAllowlist: $ips,
               degradeSecondChance: $degrade,
               heartbeatPath: $beat,
               restore: {host: "127.0.0.1", port: $restorePort}
             }
           }]
           end
       ' "$PII_CONFIG" >"$PII_CONFIG.pii.tmp" 2>/dev/null; then
    pii_log "could not merge the plugin entry into $PII_CONFIG"
    rm -f "$PII_CONFIG.pii.tmp"
    return 1
  fi
  if cmp -s "$PII_CONFIG.pii.tmp" "$PII_CONFIG" 2>/dev/null; then
    rm -f "$PII_CONFIG.pii.tmp"
    return 0
  fi
  if ! mv "$PII_CONFIG.pii.tmp" "$PII_CONFIG"; then
    pii_log "could not replace $PII_CONFIG"
    rm -f "$PII_CONFIG.pii.tmp"
    return 1
  fi
  chmod 600 "$PII_CONFIG" 2>/dev/null || true
  PII_CONFIG_CHANGED=1
  return 0
}

pii_unregister_plugin() {
  PII_CONFIG_CHANGED=0
  if ! command -v jq >/dev/null 2>&1 || [ ! -f "$PII_CONFIG" ]; then
    return 0
  fi
  if ! jq --arg pkg "$PII_PLUGIN_DIR" --arg entry "$PII_PLUGIN_ENTRY" '
        .plugins = (if (.plugins | type) == "array" then .plugins else [] end)
        | .plugins = [
            .plugins[]
            | select((if type == "string" then . else (.package // "") end) != $pkg)
            | select((if type == "string" then . else (.package // "") end) != $entry)
          ]
      ' "$PII_CONFIG" >"$PII_CONFIG.pii.tmp" 2>/dev/null; then
    rm -f "$PII_CONFIG.pii.tmp"
    return 0
  fi
  if cmp -s "$PII_CONFIG.pii.tmp" "$PII_CONFIG" 2>/dev/null; then
    rm -f "$PII_CONFIG.pii.tmp"
    return 0
  fi
  if mv "$PII_CONFIG.pii.tmp" "$PII_CONFIG"; then
    chmod 600 "$PII_CONFIG" 2>/dev/null || true
    PII_CONFIG_CHANGED=1
  else
    rm -f "$PII_CONFIG.pii.tmp"
  fi
  return 0
}

case "$PII_MODE" in
  enforce|shadow|off) ;;
  *)
    pii_log "invalid HARNESS_PII_MODE='$PII_MODE' (expected enforce, shadow or off)"
    exit 1
    ;;
esac
case "$PII_TIMEOUT_MS" in
  ''|*[!0-9]*)
    pii_log "invalid HARNESS_PII_TIMEOUT_MS='$PII_TIMEOUT_MS' (expected a positive integer)"
    exit 1
    ;;
esac
if [ "$PII_TIMEOUT_MS" -le 0 ]; then
  pii_log "invalid HARNESS_PII_TIMEOUT_MS='$PII_TIMEOUT_MS' (expected a positive integer)"
  exit 1
fi
case "$PII_RESTORE_PORT" in
  ''|*[!0-9]*)
    pii_log "invalid HARNESS_PII_RESTORE_PORT='$PII_RESTORE_PORT' (expected a positive integer)"
    exit 1
    ;;
esac
case "$PII_DEGRADE_SECOND_CHANCE" in
  1|true|TRUE|yes|YES|on|ON)
    PII_DEGRADE_SECOND_CHANCE=1
    PII_DEGRADE_BOOL=true
    ;;
  0|false|FALSE|no|NO|off|OFF|'')
    PII_DEGRADE_SECOND_CHANCE=0
    PII_DEGRADE_BOOL=false
    ;;
  *)
    pii_log "invalid HARNESS_PII_DEGRADE_SECOND_CHANCE='$PII_DEGRADE_SECOND_CHANCE' (expected 0 or 1)"
    exit 1
    ;;
esac
if [ "$PII_MODE" != "off" ]; then
  case "$PII_ANALYZER_URL" in
    http://?*|https://?*) ;;
    *)
      pii_log "HARNESS_PII_MODE=$PII_MODE requires HARNESS_PII_ANALYZER_URL (http:// or https://); refusing to start"
      exit 1
      ;;
  esac
fi

# Export the effective values: the plugin reads the environment as a fallback
# when a UI edit removes an option. Key material stays in the environment, not
# in opencode.json, so a config export cannot leak it.
export HARNESS_PII_MODE="$PII_MODE"
export HARNESS_PII_ANALYZER_URL="$PII_ANALYZER_URL"
export HARNESS_PII_ENTITIES="$PII_ENTITIES"
export HARNESS_PII_TIMEOUT_MS="$PII_TIMEOUT_MS"
export HARNESS_PII_IP_ALLOWLIST="$PII_IP_ALLOWLIST"
export HARNESS_PII_DEGRADE_SECOND_CHANCE="$PII_DEGRADE_SECOND_CHANCE"
export HARNESS_PII_RESTORE_PORT="$PII_RESTORE_PORT"
export HARNESS_PII_HEARTBEAT="$PII_HEARTBEAT"
export HARNESS_PII_READY="$PII_READY"
if pii_nonempty "$PII_TOKEN_KEY"; then
  export HARNESS_PII_TOKEN_KEY="$PII_TOKEN_KEY"
fi
if pii_nonempty "$PII_RESTORE_SECRET"; then
  export HARNESS_PII_RESTORE_SECRET="$PII_RESTORE_SECRET"
fi

mkdir -p "$(dirname "$PII_HEARTBEAT")" "$(dirname "$PII_READY")" 2>/dev/null || {
  pii_log "cannot create the PII state directory; refusing to start"
  exit 1
}

# A leftover heartbeat from a previous boot would make the verify gate read a
# stale file as "hook died". Clear it so absent means "not loaded yet" and
# stale (written this boot, then old) means "loaded and then died". The plugin
# rewrites it within a minute of the OpenCode process loading the hook.
rm -f "$PII_HEARTBEAT" 2>/dev/null || true

if [ "$PII_MODE" = "off" ]; then
  pii_unregister_plugin
  pii_write_ready
  pii_log "PII redaction disabled (mode=off)"
else
  # Missing key material is minted once and persisted under the bind-mounted
  # plugin state dir (explicit env always wins; shadow/off need no keys).
  # A fresh token key over a non-empty vault would orphan existing tokens,
  # so that combination still refuses to start. A missing restore secret is
  # always safe to mint (it only gates panel access, not token resolution).
  if ! pii_nonempty "$PII_TOKEN_KEY" \
    && [ -s "$PII_GENERATED_DIR/vault.jsonl" ]; then
    pii_log "HARNESS_PII_TOKEN_KEY is not set and the vault is non-empty; a fresh key would orphan existing tokens — refusing to start (restore the original key)"
    exit 1
  fi
  PII_TOKEN_KEY="$(pii_ensure_key "$PII_GENERATED_TOKEN_KEY_FILE" "$PII_TOKEN_KEY" HARNESS_PII_TOKEN_KEY)" || {
    pii_log "cannot establish a token key; refusing to start"
    exit 1
  }
  PII_RESTORE_SECRET="$(pii_ensure_key "$PII_GENERATED_RESTORE_SECRET_FILE" "$PII_RESTORE_SECRET" HARNESS_PII_RESTORE_SECRET)" || {
    pii_log "cannot establish a restore secret; refusing to start"
    exit 1
  }
  # Compatibility copy when the plugin state dir was relocated (hardened
  # profile): the pii-restore guest extension reads
  # ~/.local/share/pii-plugin/restore.secret through its sandboxed filesystem
  # allowlist (extensions/pii-restore/service/main.js:61-68) and cannot receive
  # an env override. Only the secret is copied (0600); vault/audit data stays in
  # the profile state dir. The pii-audit panel reads nothing in hardened — its
  # audit.jsonl path is stripped the same way — so that is fail-closed by
  # design. Everyday mode (unset or default-valued state dir) writes nothing.
  if [ "$PII_COMPAT_COPY_NEEDED" = "1" ]; then
    if ! mkdir -p "$PII_DEFAULT_PII_DIR" 2>/dev/null; then
      pii_log "cannot create $PII_DEFAULT_PII_DIR for the restore-secret compatibility copy; refusing to start"
      exit 1
    fi
    chmod 700 "$PII_DEFAULT_PII_DIR" 2>/dev/null || true
    # `generated-restore.secret` mirrors the derived key file name;
    # `restore.secret` is the name the guest service actually reads.
    for _pii_compat_name in generated-restore.secret restore.secret; do
      PII_COMPAT_SECRET_FILE="$PII_DEFAULT_PII_DIR/$_pii_compat_name"
      if ! (umask 077; printf '%s' "$PII_RESTORE_SECRET" >"$PII_COMPAT_SECRET_FILE") 2>/dev/null; then
        pii_log "cannot write the restore-secret compatibility copy at $PII_COMPAT_SECRET_FILE; refusing to start"
        exit 1
      fi
      chmod 600 "$PII_COMPAT_SECRET_FILE" 2>/dev/null || true
      unset PII_COMPAT_SECRET_FILE
    done
    unset _pii_compat_name
    pii_log "restore-secret compatibility copies in $PII_DEFAULT_PII_DIR (vault/audit stay in $PII_GENERATED_DIR)"
  fi
  # Fail closed on missing key material in enforce mode: without a stable token
  # key the plugin cannot mint deterministic tokens, and without the restore
  # secret the panel cannot re-identify. Shadow still audits with absent keys.
  if [ "$PII_MODE" = "enforce" ]; then
    if ! pii_nonempty "$PII_TOKEN_KEY"; then
      pii_log "HARNESS_PII_TOKEN_KEY (or HARNESS_PII_HMAC_KEY) is required in enforce mode; refusing to start"
      exit 1
    fi
    if ! pii_nonempty "$PII_RESTORE_SECRET"; then
      pii_log "HARNESS_PII_RESTORE_SECRET is required in enforce mode; refusing to start"
      exit 1
    fi
  elif [ "$PII_MODE" = "shadow" ]; then
    if ! pii_nonempty "$PII_TOKEN_KEY" || ! pii_nonempty "$PII_RESTORE_SECRET"; then
      pii_log "warning: shadow mode without token/restore key; audit records may not be correlatable"
    fi
  fi

  if [ ! -f "$PII_PLUGIN_ENTRY" ] || [ ! -r "$PII_PLUGIN_ENTRY" ] \
     || [ ! -f "$PII_PLUGIN_DIR/package.json" ]; then
    if [ "$PII_MODE" = "enforce" ]; then
      pii_log "plugin entry/package.json under $PII_PLUGIN_DIR is missing or unreadable; refusing to start"
      exit 1
    fi
    pii_log "warning: plugin entry/package.json under $PII_PLUGIN_DIR is missing; shadow audit cannot run"
  else
    if ! pii_register_plugin; then
      pii_log "cannot register the PII plugin; refusing to start"
      exit 1
    fi
  fi
  pii_write_ready
  pii_log "plugin registered (mode=$PII_MODE, analyzer=$PII_ANALYZER_URL, timeout=${PII_TIMEOUT_MS}ms, second_chance=$PII_DEGRADE_BOOL)"
fi

# Folder-install the PII Restore extension. The panel cannot reach the plugin
# loopback directly; the extension service forwards only exact tokens and never
# stores transcript text. Like the preset switcher, this is a background
# fail-open job: a missing UI password or an older OpenChamber should not stop
# redaction, which is enforced by the plugin.
pii_restore_log() { printf '[harness][pii-restore] %s\n' "$*"; }

pii_restore_main() {
  PII_RESTORE_ID="pii-restore"
  PII_RESTORE_DIR="/opt/harness/extensions/pii-restore"

  if [ "$PII_MODE" = "off" ]; then
    pii_restore_log "PII mode is off; skipping extension install"
    return 0
  fi
  if [ ! -d "$PII_RESTORE_DIR" ]; then
    pii_restore_log "extension folder $PII_RESTORE_DIR is missing; skipping"
    return 0
  fi
  if [ -z "${OPENCHAMBER_UI_PASSWORD:-}" ]; then
    pii_restore_log "OPENCHAMBER_UI_PASSWORD is empty; skipping extension install"
    return 0
  fi
  if ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
    pii_restore_log "curl/jq unavailable; skipping extension install"
    return 0
  fi

  base="http://127.0.0.1:${OPENCHAMBER_PORT:-3000}"

  tries=0
  healthy=0
  while [ "$tries" -lt 60 ]; do
    if curl -fsS --max-time 2 "$base/health" 2>/dev/null | grep -qi 'ok'; then
      healthy=1
      break
    fi
    tries=$((tries + 1))
    sleep 2
  done
  if [ "$healthy" != "1" ]; then
    pii_restore_log "server not healthy after 120s; skipping extension install"
    return 0
  fi

  cookie_jar=$(mktemp "${TMPDIR:-/tmp}/oc-pii-restore.XXXXXX") || {
    pii_restore_log "could not create cookie jar; skipping extension install"
    return 0
  }
  chmod 600 "$cookie_jar" 2>/dev/null || true
  trap 'rm -f "$cookie_jar"' 0 1 2 15

  if ! pr_login_json=$(jq -n --arg password "$OPENCHAMBER_UI_PASSWORD" '{password:$password}' 2>/dev/null) \
     || ! printf '%s' "$pr_login_json" | curl -fsS --max-time 10 -c "$cookie_jar" \
          -H 'Content-Type: application/json' --data-binary @- \
          "$base/auth/session" >/dev/null 2>&1; then
    pii_restore_log "UI login failed; install PII Restore from Settings -> Extensions"
    return 0
  fi

  guests_json=$(curl -fsS --max-time 10 -b "$cookie_jar" "$base/api/guests" 2>/dev/null) || guests_json=""
  if [ -z "$guests_json" ]; then
    pii_restore_log "could not list extensions; leaving install to Settings -> Extensions"
  elif printf '%s' "$guests_json" | jq -e --arg id "$PII_RESTORE_ID" \
       '.guests[]? | select(.id == $id)' >/dev/null 2>&1; then
    pii_restore_log "extension already installed"
  else
    pr_install_json=$(jq -n --arg path "$PII_RESTORE_DIR" '{path:$path}' \
      | curl -sS --max-time 30 -b "$cookie_jar" -H 'Content-Type: application/json' \
          --data-binary @- "$base/api/guests" 2>/dev/null) || pr_install_json=""
    if printf '%s' "$pr_install_json" | jq -e --arg id "$PII_RESTORE_ID" \
         '.guest.id == $id' >/dev/null 2>&1; then
      pii_restore_log "installed $PII_RESTORE_DIR"
    else
      pii_restore_log "folder install failed; install PII Restore from Settings -> Extensions"
    fi
  fi

  # Approve exactly what the manifest requests; a partial list is refused.
  guests_json=$(curl -fsS --max-time 10 -b "$cookie_jar" "$base/api/guests" 2>/dev/null) || guests_json=""
  pr_row=$(printf '%s' "$guests_json" | jq -c --arg id "$PII_RESTORE_ID" \
    '.guests[]? | select(.id == $id)' 2>/dev/null) || pr_row=""
  if [ -z "$pr_row" ] || [ "$pr_row" = "null" ]; then
    pii_restore_log "extension not listed; approve it in Settings -> Extensions"
  elif printf '%s' "$pr_row" | jq -e \
       '((.capabilities.requested // []) | length) > 0
        and (((.capabilities.granted // []) | sort) == ((.capabilities.requested // []) | sort))' \
       >/dev/null 2>&1; then
    pii_restore_log "capabilities already granted"
  else
    pr_requested=$(printf '%s' "$pr_row" | jq -c '.capabilities.requested // []' 2>/dev/null) || pr_requested="[]"
    if [ "$pr_requested" = "[]" ]; then
      pii_restore_log "manifest requests no capabilities"
    else
      pr_grant_json=$(jq -n --argjson granted "$pr_requested" '{granted:$granted}') || pr_grant_json=""
      if [ -n "$pr_grant_json" ] \
         && printf '%s' "$pr_grant_json" | curl -fsS --max-time 10 -b "$cookie_jar" \
              -X PUT -H 'Content-Type: application/json' --data-binary @- \
              "$base/api/guests/$PII_RESTORE_ID/capabilities" >/dev/null 2>&1; then
        pii_restore_log "granted capabilities: $pr_requested"
      else
        pii_restore_log "capability approval failed; approve the extension in Settings -> Extensions"
      fi
    fi
  fi

  if [ "$PII_MODE" = "enforce" ] && ! pii_nonempty "$PII_RESTORE_SECRET"; then
    pii_restore_log "restore secret absent; the panel forwarder will fail closed"
  elif pii_nonempty "$PII_RESTORE_SECRET"; then
    pii_restore_log "restore secret is in the OpenCode env and the plugin writes ~/.local/share/pii-plugin/restore.secret for the guest service (OpenChamber strips non-allowlisted env)"
  fi
  return 0
}

# --- 3b-2. PII Audit Log reader panel ---------------------------------------
# Fail-open job: installs the pii-audit read-only extension (tail-first reader
# of the plugin's audit.jsonl + /restore forwarder). A missing UI password or
# an older OpenChamber must not stop redaction, which the plugin enforces.
pii_audit_log() { printf '[harness][pii-audit] %s\n' "$*"; }

pii_audit_main() {
  PII_AUDIT_ID="pii-audit"
  PII_AUDIT_DIR="/opt/harness/extensions/pii-audit"

  if [ "$PII_MODE" = "off" ]; then
    pii_audit_log "PII mode is off; skipping extension install"
    return 0
  fi
  if [ ! -d "$PII_AUDIT_DIR" ]; then
    pii_audit_log "extension folder $PII_AUDIT_DIR is missing; skipping"
    return 0
  fi
  if [ -z "${OPENCHAMBER_UI_PASSWORD:-}" ]; then
    pii_audit_log "OPENCHAMBER_UI_PASSWORD is empty; skipping extension install"
    return 0
  fi
  if ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
    pii_audit_log "curl/jq unavailable; skipping extension install"
    return 0
  fi

  base="http://127.0.0.1:${OPENCHAMBER_PORT:-3000}"

  tries=0
  healthy=0
  while [ "$tries" -lt 60 ]; do
    if curl -fsS --max-time 2 "$base/health" 2>/dev/null | grep -qi 'ok'; then
      healthy=1
      break
    fi
    tries=$((tries + 1))
    sleep 2
  done
  if [ "$healthy" != "1" ]; then
    pii_audit_log "server not healthy after 120s; skipping extension install"
    return 0
  fi

  cookie_jar=$(mktemp "${TMPDIR:-/tmp}/oc-pii-audit.XXXXXX") || {
    pii_audit_log "could not create cookie jar; skipping extension install"
    return 0
  }
  chmod 600 "$cookie_jar" 2>/dev/null || true
  trap 'rm -f "$cookie_jar"' 0 1 2 15

  if ! pa_login_json=$(jq -n --arg password "$OPENCHAMBER_UI_PASSWORD" '{password:$password}' 2>/dev/null) \
     || ! printf '%s' "$pa_login_json" | curl -fsS --max-time 10 -c "$cookie_jar" \
          -H 'Content-Type: application/json' --data-binary @- \
          "$base/auth/session" >/dev/null 2>&1; then
    pii_audit_log "UI login failed; install PII Audit Log from Settings -> Extensions"
    return 0
  fi

  guests_json=$(curl -fsS --max-time 10 -b "$cookie_jar" "$base/api/guests" 2>/dev/null) || guests_json=""
  if [ -z "$guests_json" ]; then
    pii_audit_log "could not list extensions; leaving install to Settings -> Extensions"
  elif printf '%s' "$guests_json" | jq -e --arg id "$PII_AUDIT_ID" \
       '.guests[]? | select(.id == $id)' >/dev/null 2>&1; then
    pii_audit_log "extension already installed"
  else
    pa_install_json=$(jq -n --arg path "$PII_AUDIT_DIR" '{path:$path}' \
      | curl -sS --max-time 30 -b "$cookie_jar" -H 'Content-Type: application/json' \
          --data-binary @- "$base/api/guests" 2>/dev/null) || pa_install_json=""
    if printf '%s' "$pa_install_json" | jq -e --arg id "$PII_AUDIT_ID" \
         '.guest.id == $id' >/dev/null 2>&1; then
      pii_audit_log "installed $PII_AUDIT_DIR"
    else
      pii_audit_log "folder install failed; install PII Audit Log from Settings -> Extensions"
    fi
  fi

  # Approve exactly what the manifest requests; a partial list is refused.
  guests_json=$(curl -fsS --max-time 10 -b "$cookie_jar" "$base/api/guests" 2>/dev/null) || guests_json=""
  pa_row=$(printf '%s' "$guests_json" | jq -c --arg id "$PII_AUDIT_ID" \
    '.guests[]? | select(.id == $id)' 2>/dev/null) || pa_row=""
  if [ -z "$pa_row" ] || [ "$pa_row" = "null" ]; then
    pii_audit_log "extension not listed; approve it in Settings -> Extensions"
  elif printf '%s' "$pa_row" | jq -e \
       '((.capabilities.requested // []) | length) > 0
        and (((.capabilities.granted // []) | sort) == ((.capabilities.requested // []) | sort))' \
       >/dev/null 2>&1; then
    pii_audit_log "capabilities already granted"
  else
    pa_requested=$(printf '%s' "$pa_row" | jq -c '.capabilities.requested // []' 2>/dev/null) || pa_requested="[]"
    if [ "$pa_requested" = "[]" ]; then
      pii_audit_log "manifest requests no capabilities"
    else
      pa_grant_json=$(jq -n --argjson granted "$pa_requested" '{granted:$granted}') || pa_grant_json=""
      if [ -n "$pa_grant_json" ] \
         && printf '%s' "$pa_grant_json" | curl -fsS --max-time 10 -b "$cookie_jar" \
              -X PUT -H 'Content-Type: application/json' --data-binary @- \
              "$base/api/guests/$PII_AUDIT_ID/capabilities" >/dev/null 2>&1; then
        pii_audit_log "granted capabilities: $pa_requested"
      else
        pii_audit_log "capability approval failed; approve the extension in Settings -> Extensions"
      fi
    fi
  fi

  # The /restore forwarder in the service uses the same restore secret the
  # pii-restore service reads; the reveal switch fails closed without it.
  if [ "$PII_MODE" = "enforce" ] && ! pii_nonempty "$PII_RESTORE_SECRET"; then
    pii_audit_log "restore secret absent; the reveal switch will fail closed"
  elif pii_nonempty "$PII_RESTORE_SECRET"; then
    pii_audit_log "restore secret is in the OpenCode env; the plugin writes ~/.local/share/pii-plugin/restore.secret for the guest service"
  fi
  return 0
}

# --- 3c. small model default (session titles + background tasks) -----------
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

# --- 3d. pinned plugin path -----------------------------------------------
# The oh-my-opencode-slim plugin is registered by the absolute path of the
# image's global install, not its bare npm name. OpenCode resolves a bare
# package name through the npm registry at runtime: on a fresh home cache a
# blocked or slow registry hangs OpenCode's boot indefinitely (no heartbeat,
# no plugins), and a reachable registry silently drifts the plugin off the
# pinned image version (observed: image 3.0.6, runtime @latest 3.0.7) despite
# autoupdate=false. The seed is patched at build time; this re-applies the
# same rewrite to homes seeded by older images so upgrades stop depending on
# the npm cache. Fail-open: a missing jq or config just leaves the entry as is.
# Both opencode.json and opencode.jsonc are handled; OpenCode reads either.
if [ -d /usr/local/lib/node_modules/oh-my-opencode-slim ] \
   && command -v jq >/dev/null 2>&1; then
  for _omo_cfg in "$CONFIG_DIR/opencode.json" "$CONFIG_DIR/opencode.jsonc"; do
    [ -f "$_omo_cfg" ] || continue
    if jq --arg omo /usr/local/lib/node_modules/oh-my-opencode-slim \
         '(if has("plugin") then .plugin |= map(if . == "oh-my-opencode-slim" then $omo else . end) else . end)
           | (if has("plugins") then .plugins |= map(if . == "oh-my-opencode-slim" then $omo
               elif (type == "object" and .package == "oh-my-opencode-slim") then (.package = $omo)
               else . end) else . end)' \
         "$_omo_cfg" >"$CONFIG_DIR/.opencode.json.plugin.tmp" 2>/dev/null; then
      if cmp -s "$CONFIG_DIR/.opencode.json.plugin.tmp" "$_omo_cfg"; then
        rm -f "$CONFIG_DIR/.opencode.json.plugin.tmp"
      else
        mv "$CONFIG_DIR/.opencode.json.plugin.tmp" "$_omo_cfg"
        log "pinned oh-my-opencode-slim plugin to the image install path in $(basename "$_omo_cfg") (no runtime npm fetch)"
      fi
    else
      rm -f "$CONFIG_DIR/.opencode.json.plugin.tmp"
      log "warning: could not pin the oh-my-opencode-slim plugin path in $(basename "$_omo_cfg"); leaving the config as is"
    fi
  done
  unset _omo_cfg
fi

# --- 3e. chisle refresh -----------------------------------------------------
# Chisle (pinned in the image via BUILD_CHISLE_VERSION) provides the always-on
# terse/YAGNI ruleset (fenced block in AGENTS.md), the /chisle skill, and the
# OpenCode v2 tool-output compression plugin (plugins/chisle/, native
# `Plugin.define` entrypoint). The seed carries the current install, but
# `cp -a -n` above never overwrites, so this re-runs the pinned installer on
# every start: the skills and the compression plugin are refreshed
# unconditionally, the ruleset fence is written only when missing, and a stale
# v1 plugin left by an older image is removed. Fail-open: a missing binary or
# a failed run leaves the config as is.
# OPENCODE_CONFIG_DIR is scoped to this invocation only — exporting it would
# make OpenCode load the same directory twice (see the note above). The
# compressor's state dir is redirected off the config root: spill files can
# hold pre-redaction tool bytes and must not sit in a config tree an operator
# might export or inspect as "just config".
if [ -d /usr/local/lib/node_modules/chisle ] \
   && command -v chisle >/dev/null 2>&1; then
  CHISLE_STATE_DIR="${CHISLE_STATE_DIR:-$XDG_STATE_HOME/chisle}"
  export CHISLE_STATE_DIR
  mkdir -p "$CHISLE_STATE_DIR" 2>/dev/null || true
  if OPENCODE_CONFIG_DIR="$CONFIG_DIR" chisle --only opencode >/dev/null 2>&1; then
    log "chisle ruleset/skills/plugin present in $CONFIG_DIR (pinned installer)"
  else
    log "warning: chisle refresh failed; leaving the config as is"
  fi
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

# --- 4c. background preset-switcher OpenChamber extension ------------------
# Fail-open helper. OpenChamber extensions installed from a folder are stored
# in that instance's extensions.json, so the harness registers the bundled
# preset-switcher on every start instead of asking the user to add it by hand.
# It also watches for a reload trigger written by the panel after it rewrites
# oh-my-opencode-slim.json: the preset file is read when OpenCode starts, so an
# apply needs POST /api/config/reload (the only route that re-reads config and
# restarts managed OpenCode; core-routes.js).
preset_switcher_log() { printf '[harness][preset-switcher] %s\n' "$*"; }

preset_switcher_main() {
  PRESET_SWITCHER_ID="preset-switcher"
  PRESET_SWITCHER_DIR="/opt/harness/extensions/preset-switcher"
  PRESET_SWITCHER_TRIGGER="$OPENCHAMBER_DATA_DIR/preset-switcher-reload-requested"

  if [ ! -d "$PRESET_SWITCHER_DIR" ]; then
    preset_switcher_log "extension folder $PRESET_SWITCHER_DIR is missing; skipping"
    return 0
  fi
  if [ -z "${OPENCHAMBER_UI_PASSWORD:-}" ]; then
    preset_switcher_log "OPENCHAMBER_UI_PASSWORD is empty; skipping extension install and reload watcher"
    return 0
  fi
  if ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
    preset_switcher_log "curl/jq unavailable; skipping extension install and reload watcher"
    return 0
  fi

  base="http://127.0.0.1:${OPENCHAMBER_PORT:-3000}"

  tries=0
  healthy=0
  while [ "$tries" -lt 60 ]; do
    if curl -fsS --max-time 2 "$base/health" 2>/dev/null | grep -qi 'ok'; then
      healthy=1
      break
    fi
    tries=$((tries + 1))
    sleep 2
  done
  if [ "$healthy" != "1" ]; then
    preset_switcher_log "server not healthy after 120s; skipping extension install and reload watcher"
    return 0
  fi

  cookie_jar=$(mktemp "${TMPDIR:-/tmp}/oc-preset-switcher.XXXXXX") || {
    preset_switcher_log "could not create cookie jar; skipping extension install and reload watcher"
    return 0
  }
  chmod 600 "$cookie_jar" 2>/dev/null || true
  trap 'rm -f "$cookie_jar"' 0 1 2 15

  ps_login() {
    ps_login_json=$(jq -n --arg password "$OPENCHAMBER_UI_PASSWORD" '{password:$password}' 2>/dev/null) || return 1
    printf '%s' "$ps_login_json" | curl -fsS --max-time 10 -c "$cookie_jar" \
      -H 'Content-Type: application/json' --data-binary @- \
      "$base/auth/session" >/dev/null 2>&1
  }

  if ! ps_login; then
    preset_switcher_log "UI login failed; skipping extension install and reload watcher"
    return 0
  fi

  # Folder install is idempotent: only POST when the catalog does not list it.
  guests_json=$(curl -fsS --max-time 10 -b "$cookie_jar" "$base/api/guests" 2>/dev/null) || guests_json=""
  if [ -z "$guests_json" ]; then
    preset_switcher_log "could not list extensions; leaving install to Settings -> Extensions"
  elif printf '%s' "$guests_json" | jq -e --arg id "$PRESET_SWITCHER_ID" \
       '.guests[]? | select(.id == $id)' >/dev/null 2>&1; then
    preset_switcher_log "extension already installed"
  else
    ps_install_json=$(jq -n --arg path "$PRESET_SWITCHER_DIR" '{path:$path}' \
      | curl -sS --max-time 30 -b "$cookie_jar" -H 'Content-Type: application/json' \
          --data-binary @- "$base/api/guests" 2>/dev/null) || ps_install_json=""
    if printf '%s' "$ps_install_json" | jq -e --arg id "$PRESET_SWITCHER_ID" \
         '.guest.id == $id' >/dev/null 2>&1; then
      preset_switcher_log "installed $PRESET_SWITCHER_DIR"
    else
      preset_switcher_log "folder install failed; install it from Settings -> Extensions"
    fi
  fi

  # Approve exactly what the manifest requests (filesystem for this panel); a
  # partial list is refused by the route, so the stored list must equal it.
  ps_guest_json=$(curl -fsS --max-time 10 -b "$cookie_jar" "$base/api/guests" 2>/dev/null) || ps_guest_json=""
  ps_row=$(printf '%s' "$ps_guest_json" | jq -c --arg id "$PRESET_SWITCHER_ID" \
    '.guests[]? | select(.id == $id)' 2>/dev/null) || ps_row=""
  if [ -z "$ps_row" ] || [ "$ps_row" = "null" ]; then
    preset_switcher_log "extension not listed; approve it in Settings -> Extensions"
  elif printf '%s' "$ps_row" | jq -e \
       '((.capabilities.requested // []) | length) > 0
        and (((.capabilities.granted // []) | sort) == ((.capabilities.requested // []) | sort))' \
       >/dev/null 2>&1; then
    preset_switcher_log "capabilities already granted"
  else
    ps_requested=$(printf '%s' "$ps_row" | jq -c '.capabilities.requested // []' 2>/dev/null) || ps_requested="[]"
    if [ "$ps_requested" = "[]" ]; then
      preset_switcher_log "manifest requests no capabilities"
    else
      ps_grant_json=$(jq -n --argjson granted "$ps_requested" '{granted:$granted}') || ps_grant_json=""
      if [ -n "$ps_grant_json" ] \
         && printf '%s' "$ps_grant_json" | curl -fsS --max-time 10 -b "$cookie_jar" \
              -X PUT -H 'Content-Type: application/json' --data-binary @- \
              "$base/api/guests/$PRESET_SWITCHER_ID/capabilities" >/dev/null 2>&1; then
        preset_switcher_log "granted capabilities: $ps_requested"
      else
        preset_switcher_log "capability approval failed; approve the extension in Settings -> Extensions"
      fi
    fi
  fi

  ps_reload() {
    ps_code=$(curl -sS --max-time 30 -o /dev/null -w '%{http_code}' -b "$cookie_jar" \
      -X POST -H 'Content-Type: application/json' -d '{}' \
      "$base/api/config/reload" 2>/dev/null) || ps_code="000"
    case "$ps_code" in
      2*) return 0 ;;
      401|403)
        ps_login || return 1
        ps_code=$(curl -sS --max-time 30 -o /dev/null -w '%{http_code}' -b "$cookie_jar" \
          -X POST -H 'Content-Type: application/json' -d '{}' \
          "$base/api/config/reload" 2>/dev/null) || ps_code="000"
        case "$ps_code" in
          2*) return 0 ;;
        esac
        ;;
    esac
    preset_switcher_log "configuration reload failed (HTTP ${ps_code:-none}); OpenCode keeps the running preset"
    return 1
  }

  preset_switcher_log "watching $PRESET_SWITCHER_TRIGGER for apply requests"
  while :; do
    if [ -e "$PRESET_SWITCHER_TRIGGER" ]; then
      # Debounce: a panel may write the marker before its file write is fully
      # settled. Delete first so the reload itself cannot retrigger the loop.
      sleep 2
      rm -f "$PRESET_SWITCHER_TRIGGER" 2>/dev/null || true
      if ps_reload; then
        preset_switcher_log "configuration reloaded from $PRESET_SWITCHER_TRIGGER"
      fi
    fi
    sleep 1
  done
}

# --- 4d. host-side model catalog snapshot for the preset-switcher panel -----
# The panel is sandboxed to file reads under ~/.config/openchamber/**, so
# publish the full managed OpenCode model catalog there:
#   {"version":1,"updatedAt":"<ISO8601>","models":["provider/model", ...]}
# Written atomically (tmp + mv). Fail-open: no server, no jq/opencode, or an
# empty/parse-failing response leaves the last good snapshot untouched and
# never blocks boot. One refresh after a short delay covers providers that
# finish initializing just after the server becomes healthy.
MODEL_SNAPSHOT_PATH="$OPENCHAMBER_DATA_DIR/preset-switcher-models.json"
models_log() { printf '[harness][models] %s\n' "$*"; }

model_snapshot_write() {
  if ! command -v opencode >/dev/null 2>&1 \
     || ! command -v jq >/dev/null 2>&1; then
    models_log "opencode/jq unavailable; skipping model snapshot"
    return 0
  fi
  if command -v timeout >/dev/null 2>&1; then
    _ms_catalog=$(timeout 15 opencode api get /api/model 2>/dev/null) || _ms_catalog=""
  else
    _ms_catalog=$(opencode api get /api/model 2>/dev/null) || _ms_catalog=""
  fi
  if [ -z "$_ms_catalog" ]; then
    models_log "could not read /api/model; keeping any existing snapshot"
    unset _ms_catalog
    return 0
  fi

  _ms_tmp=$(mktemp "${MODEL_SNAPSHOT_PATH}.XXXXXX" 2>/dev/null) || _ms_tmp=""
  if [ -z "$_ms_tmp" ]; then
    models_log "could not create a temporary file next to $MODEL_SNAPSHOT_PATH"
    unset _ms_catalog
    return 0
  fi

  # select(length > 0) makes jq exit without output on an empty catalog; the
  # explicit length check below keeps that from replacing a good snapshot with
  # an empty file.
  if ! printf '%s' "$_ms_catalog" | jq -c '
        [ .data[]?
          | select((.providerID | type) == "string" and .providerID != "")
          | ((.modelID // .id) // empty) as $model
          | select(($model | type) == "string" and $model != "")
          | (.providerID + "/" + $model)
        ]
        | unique
        | sort
        | select(length > 0)
        | {version: 1, updatedAt: (now | todate), models: .}
      ' >"$_ms_tmp" 2>/dev/null \
     || [ ! -s "$_ms_tmp" ] \
     || ! jq -e '(.models | length) > 0' "$_ms_tmp" >/dev/null 2>&1; then
    rm -f "$_ms_tmp" 2>/dev/null || true
    models_log "model catalog was empty or unreadable; keeping the last snapshot"
    unset _ms_catalog _ms_tmp
    return 0
  fi

  chmod 600 "$_ms_tmp" 2>/dev/null || true
  if mv -f "$_ms_tmp" "$MODEL_SNAPSHOT_PATH" 2>/dev/null; then
    models_log "model snapshot updated ($(jq '.models | length' "$MODEL_SNAPSHOT_PATH" 2>/dev/null) models -> $MODEL_SNAPSHOT_PATH)"
  else
    rm -f "$_ms_tmp" 2>/dev/null || true
    models_log "could not replace $MODEL_SNAPSHOT_PATH; keeping the last snapshot"
  fi
  unset _ms_catalog _ms_tmp
  return 0
}

preset_switcher_models_main() {
  if [ -z "${OPENCHAMBER_DATA_DIR:-}" ]; then
    models_log "OPENCHAMBER_DATA_DIR is empty; skipping model snapshot"
    return 0
  fi
  if [ -z "${OPENCHAMBER_UI_PASSWORD:-}" ]; then
    models_log "UI password is empty; skipping model snapshot"
    return 0
  fi
  if ! command -v curl >/dev/null 2>&1; then
    models_log "curl unavailable; skipping model snapshot"
    return 0
  fi

  base="http://127.0.0.1:${OPENCHAMBER_PORT:-3000}"
  tries=0
  healthy=0
  while [ "$tries" -lt 60 ]; do
    if curl -fsS --max-time 2 "$base/health" 2>/dev/null | grep -qi 'ok'; then
      healthy=1
      break
    fi
    tries=$((tries + 1))
    sleep 2
  done
  if [ "$healthy" != "1" ]; then
    models_log "server not healthy after 120s; skipping model snapshot"
    return 0
  fi

  model_snapshot_write
  # Providers can finish registering models just after the first request; one
  # delayed refresh catches that without keeping a daemon around.
  sleep 20
  model_snapshot_write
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

# OpenCode's boot refreshes the models.dev catalog; on a firewalled network
# every attempt stalls on the kernel's ~127s SYN timeout (three attempts with
# retries ≈ 6 minutes) before falling back to the catalog snapshot bundled
# with the pinned OpenCode version. The harness couples everything to the
# image, so use the bundled snapshot: boots stay deterministic and work
# air-gapped. OpenChamber passes its environment to the managed OpenCode
# process, so this reaches `opencode serve`. Set HARNESS_MODELS_FETCH=1 to
# re-enable the live catalog fetch.
if [ "${HARNESS_MODELS_FETCH:-0}" != "1" ]; then
  export OPENCODE_DISABLE_MODELS_FETCH=1
  log "models.dev catalog fetch disabled (bundled snapshot; set HARNESS_MODELS_FETCH=1 to enable)"
fi

if [ -n "${OPENCHAMBER_UI_PASSWORD:-}" ]; then
  log "UI password authentication is enabled"
else
  log "warning: OPENCHAMBER_UI_PASSWORD is not set; anyone who can reach the port can use this container"
fi
log "starting OpenChamber on http://${OPENCHAMBER_HOST}:${OPENCHAMBER_PORT}"

# Fail-open: bind HTTPS GitHub remotes in the background so `git push` works
# from any shell once the user connects GitHub in the UI.
( git_autobind_main ) &

# Fail-open: register the preset-switcher extension and reload OpenCode when
# its panel asks to apply a preset.
( preset_switcher_main ) &

# Fail-open: publish the live OpenCode model catalog where the preset-switcher
# panel can read it.
( preset_switcher_models_main ) &

# Fail-open: folder-install the PII Restore panel. Redaction itself is enforced
# synchronously above by the plugin registration and stays fail-closed; this
# job only adds the UI affordance for mapping tokens back.
( pii_restore_main ) &

# Fail-open: folder-install the PII Audit Log reader panel (audit.jsonl tail
# reader + reveal switch over the same loopback forwarder as PII Restore).
( pii_audit_main ) &

exec openchamber serve --host "$OPENCHAMBER_HOST" --port "$OPENCHAMBER_PORT" --foreground
