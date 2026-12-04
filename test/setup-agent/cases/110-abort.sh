#!/bin/sh
#
# Aborting at the write gate (SIGINT, SIGTERM) leaves no scratch dir and no file holding the token.
#
# The answers file is a FIFO: the gate's read blocks on it until a writer opens it, which is how the test knows the
# script is waiting at the gate. The script runs in the FOREGROUND (exec'd so its pid is known): a background job of a
# non-interactive shell starts with SIGINT ignored, and an ignored signal cannot be trapped. A background helper
# opens the FIFO, signals the script, then closes the FIFO so the blocked read returns.
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

TOK=$(token_file abort)
AGENT_SETUP_ROOT=$(mkroot root-debian13 abort)
SCRATCH_ROOT="$TMP/scratch-root"
mkdir -p "$SCRATCH_ROOT"
# The script's scratch dir goes under TMPDIR.
TMPDIR="$SCRATCH_ROOT"
export AGENT_SETUP_ROOT TMPDIR

# abort_at_gate SIGNAL NAME - run the script until it waits at the gate, send SIGNAL; RUN_RC holds its status.
abort_at_gate() {
    _ag_fifo="$TMP/gate-$2"
    _ag_pid="$TMP/pid-$2"
    mkfifo "$_ag_fifo"
    (
        exec 3>"$_ag_fifo"
        kill "-$1" "$(cat "$_ag_pid")"
        exec 3>&-
    ) &
    _ag_helper=$!
    if sh -c 'printf "%s\n" "$$" >"$1"; shift; exec "$@"' _ "$_ag_pid" \
        env PATH="$SHIMS/bin:$SHIMS/base" AGENT_ANSWERS_FILE="$_ag_fifo" "$SH_BIN" "$SETUP" \
        --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" \
        --output-dir "$TMP/out-$2" >"$TMP/stdout-$2" 2>&1; then
        RUN_RC=0
    else
        RUN_RC=$?
    fi
    # Never hang: a script that died before the gate leaves the helper blocked on the FIFO; a reader frees it.
    if kill -0 "$_ag_helper" 2>/dev/null; then
        : <"$_ag_fifo"
    fi
    wait "$_ag_helper" || true
    rm -f "$_ag_fifo"
}

# leaked NAME - files under the test's temp root that hold the token, the token file itself excepted.
leaked() {
    grep -rl SECRETtesttoken "$TMP" 2>/dev/null | grep -v "^$TOK\$" || true
}

abort_at_gate INT int
assert_eq 130 "$RUN_RC" "SIGINT at the write gate exits 130"
# The question itself is printed only once the answer is read; the plan just before it proves the position.
assert_contains "$(cat "$TMP/stdout-int")" "write:           $TMP/out-int/.env" "the script had reached the gate"
assert_eq "" "$(ls -A "$SCRATCH_ROOT")" "SIGINT: the scratch dir is gone"
assert_eq "" "$(leaked)" "SIGINT: no file under the temp root holds the token"
assert_file_absent "$TMP/out-int" "SIGINT: nothing is written"

abort_at_gate TERM term
assert_eq 143 "$RUN_RC" "SIGTERM at the write gate exits 143"
assert_contains "$(cat "$TMP/stdout-term")" "write:           $TMP/out-term/.env" "the script had reached the gate"
assert_eq "" "$(ls -A "$SCRATCH_ROOT")" "SIGTERM: the scratch dir is gone"
assert_eq "" "$(leaked)" "SIGTERM: no file under the temp root holds the token"
assert_file_absent "$TMP/out-term" "SIGTERM: nothing is written"

# A normal run removes its scratch dir as well.
ANS=$(answers yes y)
AGENT_ANSWERS_FILE="$ANS"
export AGENT_ANSWERS_FILE
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" --output-dir "$TMP/ok"
assert_eq 0 "$RUN_RC" "an accepted run completes"
assert_eq "" "$(ls -A "$SCRATCH_ROOT")" "and leaves no scratch dir"

exit_case
