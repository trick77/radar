#!/bin/sh
#
# There is no unattended mode: without a terminal the script dies before any probe, flags or not.
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

ROOT=$(mkroot root-debian13 tty)
AGENT_SETUP_ROOT="$ROOT"
export AGENT_SETUP_ROOT
TOK=$(token_file tty)

run_setup --hub-url https://radar.example.com --token-file "$TOK" --runtime docker \
    --template-dir "$TEMPLATES" --output-dir "$TMP/out"
assert_eq 1 "$RUN_RC" "no terminal: the run fails, even with every value given as a flag"
assert_contains "$(flatten "$RUN_OUT")" "no unattended mode" "the message says there is no unattended mode"
assert_eq "" "$(shim_log)" "it fails before any probe (no docker, stat or systemctl call)"
assert_file_absent "$TMP/out" "nothing is written"

# AGENT_VALUES_FILE alone does not lift the requirement; only the y/n seam does.
VALS=$(values tty https://radar.example.com "$TEST_TOKEN")
run_capture env PATH="$SHIMS/bin:$SHIMS/base" AGENT_VALUES_FILE="$VALS" "$SH_BIN" "$SETUP"
assert_eq 1 "$RUN_RC" "a values file does not replace the terminal"

exit_case
