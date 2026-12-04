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
assert_contains "$REC" "Evil \$(touch $PWNED)" "a command substitution stays literal"
assert_contains "$REC" "'quoted'   piped" "inner quotes survive, a pipe is replaced so the record keeps its fields"

P_OSRELEASE="$FIXTURES/root-rhel9/etc/os-release"
assert_eq "rhel|9.4|fedora|Red Hat Enterprise Linux 9.4 (Plow)" "$(read_os_release)" "RHEL 9 parses"
P_OSRELEASE="$FIXTURES/root-debian13/etc/os-release"
assert_eq "debian|13||Debian GNU/Linux 13 (trixie)" "$(read_os_release)" "Debian 13 parses"

# End to end: the hostile name is printed as text and still nothing runs.
AGENT_SOURCED=0
ANS=$(answers hostile n)
run_capture env PATH="$SHIMS/bin:$SHIMS/base" AGENT_SETUP_ROOT="$ROOT" AGENT_ANSWERS_FILE="$ANS" \
    "$SH_BIN" "$SETUP" --hub-url https://radar.example.com --token-file "$(token_file hostile)" \
    --template-dir "$TEMPLATES" --output-dir "$TMP/out"
assert_eq 0 "$RUN_RC" "a run on the hostile os-release completes"
assert_contains "$RUN_OUT" "host:            Evil \$(touch $PWNED)" "the pretty name is printed literally"
assert_file_absent "$PWNED" "a full run executes nothing from os-release"

# Missing os-release: not fatal, the agent copes without it; the bind is left out (120-host-files checks the render).
rm "$ROOT/etc/os-release"
run_capture env PATH="$SHIMS/bin:$SHIMS/base" AGENT_SETUP_ROOT="$ROOT" AGENT_ANSWERS_FILE="$ANS" \
    "$SH_BIN" "$SETUP" --hub-url https://radar.example.com --token-file "$(token_file hostile)" \
    --template-dir "$TEMPLATES" --output-dir "$TMP/out"
assert_eq 0 "$RUN_RC" "a host without os-release still gets a plan"
assert_contains "$RUN_OUT" "host:            unknown (/etc/os-release missing)" "the host line says so"
assert_contains "$RUN_OUT" "host OS:         not bound (/etc/os-release missing): the agent reports no host OS" \
    "and the plan says the bind is left out"

exit_case
