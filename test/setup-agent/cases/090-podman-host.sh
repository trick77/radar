#!/bin/sh
#
# Podman host checks: socket and linger off warn with the command to run and never run it; a Podman without Quadlet
# fails.
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

TOK=$(token_file podman)
AGENT_ANSWERS_FILE=$(answers yes y y y)
AGENT_SETUP_ROOT=$(mkroot root-rhel9 podman)
AGENT_UID=1000
AGENT_SHIM_SOCKET_ACTIVE=0
AGENT_SHIM_LINGER=no
export AGENT_ANSWERS_FILE AGENT_SETUP_ROOT AGENT_UID AGENT_SHIM_SOCKET_ACTIVE AGENT_SHIM_LINGER
use_shims podman stat systemctl loginctl id

run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES"
assert_eq 0 "$RUN_RC" "podman with socket and linger off still writes"
assert_contains "$RUN_OUT" "    systemctl --user enable --now podman.socket" "the socket warning names the command"
assert_contains "$RUN_OUT" "    loginctl enable-linger tester" "the linger warning names the command"
assert_not_contains "$(shim_log)" "enable" "neither command is run by the script"
assert_contains "$RUN_OUT" "systemctl --user daemon-reload && systemctl --user start radar-agent.service" \
    "without --start the one-line start command is printed"

AGENT_SHIM_PODMAN_VERSION=4.3.1
export AGENT_SHIM_PODMAN_VERSION
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES"
assert_eq 1 "$RUN_RC" "Podman 4.3 fails"
assert_contains "$(flatten "$RUN_OUT")" "Quadlet" "because Quadlet is missing"

exit_case
