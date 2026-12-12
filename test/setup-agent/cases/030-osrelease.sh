#!/bin/sh
#
# /etc/os-release is parsed, never sourced or evaluated: hostile content stays text.
# Variables set here are read by the SOURCED setup script, invisible to shellcheck.
# shellcheck disable=SC2034
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

PWNED="$TMP/pwned"
ROOT=$(mkroot root-debian13 hostile)
sed "s|@PWNED@|$PWNED|g" "$FIXTURES/os-release-hostile" >"$ROOT/etc/os-release"

# Sourced: the parser alone.
AGENT_SOURCED=1
# shellcheck source=/dev/null
. "$SETUP"
init_state
P_OSRELEASE="$ROOT/etc/os-release"
REC=$(read_os_release)
assert_file_absent "$PWNED" "parsing executes nothing"
assert_contains "$REC" "debian|13\`touch $PWNED\`|" "a backtick in a value stays literal"
assert_contains "$REC" "'quoted'   piped" "inner quotes survive, a pipe is replaced so the record keeps its fields"

# End to end: the hostile name is printed as text and still nothing runs.
AGENT_SOURCED=0
run_capture env PATH="$SHIMS/bin:$SHIMS/base" AGENT_SETUP_ROOT="$ROOT" AGENT_ANSWERS_FILE="$(answers hostile n)" \
    "$SH_BIN" "$SETUP" --hub-url https://radar.example.com --token-file "$(token_file hostile)" \
    --template-dir "$TEMPLATES" --output-dir "$TMP/out"
assert_eq 0 "$RUN_RC" "a run on the hostile os-release completes"
assert_contains "$RUN_OUT" "host:            Evil \$(touch $PWNED)" "the pretty name is printed literally"
assert_file_absent "$PWNED" "a full run executes nothing from os-release"

exit_case
