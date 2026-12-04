#!/bin/sh
#
# --start: compose v2, the v1 fallback, systemctl for Podman; without it nothing is started. The Podman host checks
# warn with the command to run and never run it.
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

TOK=$(token_file start)
ANS=$(answers yes y y y y y y y y)
AGENT_ANSWERS_FILE="$ANS"
AGENT_SETUP_ROOT=$(mkroot root-debian13 start)
export AGENT_ANSWERS_FILE AGENT_SETUP_ROOT
OUT="$TMP/out"

# --- Docker ------------------------------------------------------------------------------------
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" --output-dir "$OUT"
assert_eq 0 "$RUN_RC" "docker without --start completes"
assert_not_contains "$(shim_log)" "pull" "without --start nothing is pulled"
assert_not_contains "$(shim_log)" "up -d" "and nothing is started"

: >"$AGENT_SHIM_LOG"
run_setup --start --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" \
    --output-dir "$OUT"
assert_eq 0 "$RUN_RC" "docker --start completes"
LOG=$(grep -E 'pull|up -d' "$AGENT_SHIM_LOG" || true)
assert_eq "docker compose -f $OUT/compose.yaml pull
docker compose -f $OUT/compose.yaml up -d" "$LOG" "compose v2: pull, then up -d"
assert_not_contains "$RUN_OUT" "Start it:" "a started agent gets no start command"

: >"$AGENT_SHIM_LOG"
AGENT_SHIM_COMPOSE_V2_RC=1
export AGENT_SHIM_COMPOSE_V2_RC
run_setup --start --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" \
    --output-dir "$OUT"
assert_eq 0 "$RUN_RC" "docker --start with compose v1 completes"
LOG=$(grep -E 'pull|up -d' "$AGENT_SHIM_LOG" || true)
assert_eq "docker-compose -f $OUT/compose.yaml pull
docker-compose -f $OUT/compose.yaml up -d" "$LOG" "compose v1 fallback: docker-compose pull, then up -d"

use_shims docker stat systemctl loginctl id
run_setup --start --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" \
    --output-dir "$TMP/nocompose"
assert_eq 1 "$RUN_RC" "--start without any compose fails"
assert_file_absent "$TMP/nocompose" "before writing anything"
AGENT_SHIM_COMPOSE_V2_RC=0

# --- Podman ------------------------------------------------------------------------------------
use_shims podman stat systemctl loginctl id
AGENT_SETUP_ROOT=$(mkroot root-rhel9 start-podman)
AGENT_UID=1000
XDG_RUNTIME_DIR=/run/user/1000
export AGENT_SETUP_ROOT AGENT_UID XDG_RUNTIME_DIR
mkdir -p "$AGENT_SETUP_ROOT/run/user/1000/podman"
: >"$AGENT_SETUP_ROOT/run/user/1000/podman/podman.sock"

: >"$AGENT_SHIM_LOG"
run_setup --start --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES"
assert_eq 0 "$RUN_RC" "podman --start completes"
LOG=$(grep -v -e 'is-active' -e '^podman' -e '^loginctl' "$AGENT_SHIM_LOG" || true)
assert_eq "systemctl --user daemon-reload
systemctl --user start radar-agent.service" "$LOG" "podman: daemon-reload, then start"
assert_not_contains "$RUN_OUT" "warning" "a healthy Podman host gets no warning"

: >"$AGENT_SHIM_LOG"
AGENT_SHIM_SOCKET_ACTIVE=0
AGENT_SHIM_LINGER=no
export AGENT_SHIM_SOCKET_ACTIVE AGENT_SHIM_LINGER
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES"
assert_eq 0 "$RUN_RC" "podman with socket and linger off still writes"
assert_contains "$RUN_OUT" "    systemctl --user enable --now podman.socket" "the socket warning names the command"
assert_contains "$RUN_OUT" "    loginctl enable-linger tester" "the linger warning names the command"
assert_not_contains "$(shim_log)" "enable" "neither command is run by the script"
assert_contains "$RUN_OUT" "systemctl --user daemon-reload && systemctl --user start radar-agent.service" \
    "without --start the one-line start command is printed"
AGENT_SHIM_SOCKET_ACTIVE=1
AGENT_SHIM_LINGER=yes

AGENT_SHIM_PODMAN_VERSION=4.3.1
export AGENT_SHIM_PODMAN_VERSION
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES"
assert_eq 1 "$RUN_RC" "Podman 4.3 fails"
assert_contains "$(flatten "$RUN_OUT")" "Quadlet" "because Quadlet is missing"

AGENT_SHIM_PODMAN_VERSION=5.2.0-dev
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES"
assert_eq 0 "$RUN_RC" "Podman 5.2.0-dev passes the version floor"

AGENT_SHIM_PODMAN_VERSION=4.4.0
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES"
assert_eq 0 "$RUN_RC" "Podman 4.4.0 passes the version floor"

XDG_CONFIG_HOME="$TMP/elsewhere"
export XDG_CONFIG_HOME
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES"
assert_eq 1 "$RUN_RC" "a relocated XDG_CONFIG_HOME is refused (the Quadlet reads %h/.config)"
unset XDG_CONFIG_HOME

exit_case
