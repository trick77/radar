# shellcheck shell=sh
#
# Assertions, shims and run helpers for the setup-agent.sh cases. Sourced as `. "$LIB"`; run.sh exports REPO,
# FIXTURES, GOLDEN, LIB, TMP, CASE_NAME and SH.
#
# Assertions never return non-zero: a case runs under `set -eu` and would stop at the first failure. Failures are
# counted, and exit_case turns the count into the case's status.

TESTS_RUN=0
TESTS_FAILED=0

SETUP="$REPO/setup-agent.sh"
TEMPLATES="$REPO/deploy/agent"
# Every case's token. run_capture fails the case if it ever shows up in the script's output.
TEST_TOKEN="rda_SECRETtesttoken0123456789"
SH_BIN=$(command -v "$SH")

# A clean, predictable environment for the script under test.
HOME="$TMP/home"
mkdir -p "$HOME"
AGENT_TTY=/nonexistent/radar-tty
export HOME AGENT_TTY SETUP TEMPLATES TEST_TOKEN
unset XDG_CONFIG_HOME XDG_RUNTIME_DIR AGENT_SETUP_ROOT AGENT_ANSWERS_FILE AGENT_VALUES_FILE AGENT_UID \
    AGENT_SOURCED AGENT_DEBUG_PATHS NO_COLOR || true

ok() {
    printf 'ok   %s\n' "$1"
}

fail() {
    TESTS_FAILED=$((TESTS_FAILED + 1))
    printf 'FAIL %s\n' "$1" >&2
}

assert_eq() {
    # assert_eq EXPECTED ACTUAL MSG
    TESTS_RUN=$((TESTS_RUN + 1))
    if [ "$1" = "$2" ]; then
        ok "$3"
    else
        fail "$3"
        printf '       expected: [%s]\n         actual: [%s]\n' "$1" "$2" >&2
    fi
}

assert_contains() {
    # assert_contains HAYSTACK NEEDLE MSG
    TESTS_RUN=$((TESTS_RUN + 1))
    case "$1" in
    *"$2"*) ok "$3" ;;
    *)
        fail "$3"
        printf '       needle not found: [%s]\n' "$2" >&2
        printf '%s\n' "$1" | sed 's/^/         | /' >&2
        ;;
    esac
}

assert_not_contains() {
    # assert_not_contains HAYSTACK NEEDLE MSG
    TESTS_RUN=$((TESTS_RUN + 1))
    case "$1" in
    *"$2"*)
        fail "$3"
        printf '       needle unexpectedly found: [%s]\n' "$2" >&2
        printf '%s\n' "$1" | sed 's/^/         | /' >&2
        ;;
    *) ok "$3" ;;
    esac
}

assert_file_absent() {
    TESTS_RUN=$((TESTS_RUN + 1))
    if [ -e "$1" ]; then
        fail "$2 (path exists: $1)"
    else
        ok "$2"
    fi
}

assert_file_present() {
    TESTS_RUN=$((TESTS_RUN + 1))
    if [ -e "$1" ]; then
        ok "$2"
    else
        fail "$2 (path missing: $1)"
    fi
}

# assert_golden GOLDEN_NAME FILE MSG - byte-for-byte against golden/GOLDEN_NAME. GOLDEN_UPDATE=1 rewrites the
# golden from FILE first (review the diff before committing it).
assert_golden() {
    TESTS_RUN=$((TESTS_RUN + 1))
    [ "${GOLDEN_UPDATE:-0}" != 1 ] || [ ! -f "$2" ] || cp "$2" "$GOLDEN/$1"
    if diff -u "$GOLDEN/$1" "$2" >"$TMP/golden.diff" 2>&1; then
        ok "$3"
    else
        fail "$3"
        sed 's/^/       /' "$TMP/golden.diff" >&2
    fi
}

# assert_mode PATH MODESTRING MSG - e.g. -rw-------; read from ls, because stat is shimmed.
assert_mode() {
    # shellcheck disable=SC2012 # one known path; ls is the portable way to the mode string.
    _am_mode=$(ls -ld "$1" 2>/dev/null | cut -c1-10) || _am_mode=""
    assert_eq "$2" "$_am_mode" "$3"
}

# run_capture CMD... - combined output in RUN_OUT, status in RUN_RC. Every capture also asserts that the agent
# token never reaches the script's output.
run_capture() {
    if RUN_OUT=$("$@" 2>&1); then
        RUN_RC=0
    else
        RUN_RC=$?
    fi
    # Exported because the consumers are the case files, not this file.
    export RUN_OUT RUN_RC
    case "$RUN_OUT" in
    *SECRETtesttoken*)
        TESTS_RUN=$((TESTS_RUN + 1))
        fail "the agent token appeared in the output of: $*"
        ;;
    esac
}

# run_setup ARGS... - setup-agent.sh under the shell being tested, with PATH reduced to the shims and a few base
# tools, so a docker or podman installed on the test machine can never answer.
run_setup() {
    run_capture env PATH="$SHIMS/bin:$SHIMS/base" "$SH_BIN" "$SETUP" "$@"
}

# flatten TEXT - whitespace runs to one space, so a needle across a wrapped line still matches.
flatten() {
    printf '%s' "$1" | tr -s ' \t\n' ' '
}

# answers NAME LINE... / values NAME LINE... - write a seam file, print its path.
answers() {
    _ans_f="$TMP/ans-$1"
    shift
    : >"$_ans_f"
    for _ans_l in "$@"; do
        printf '%s\n' "$_ans_l" >>"$_ans_f"
    done
    printf '%s\n' "$_ans_f"
}

values() {
    _val_f="$TMP/val-$1"
    shift
    : >"$_val_f"
    for _val_l in "$@"; do
        printf '%s\n' "$_val_l" >>"$_val_f"
    done
    printf '%s\n' "$_val_f"
}

# token_file NAME [CONTENT] - a token file holding CONTENT (default TEST_TOKEN plus newline); prints its path.
token_file() {
    _tf_f="$TMP/token-$1"
    if [ "$#" -ge 2 ]; then
        printf '%s' "$2" >"$_tf_f"
    else
        printf '%s\n' "$TEST_TOKEN" >"$_tf_f"
    fi
    printf '%s\n' "$_tf_f"
}

# mkroot FIXTURE NAME - a private copy of a fixture root, so a case may change it; prints its path.
mkroot() {
    _mr_dst="$TMP/root-$2"
    mkdir -p "$_mr_dst"
    cp -R "$FIXTURES/$1/." "$_mr_dst/"
    printf '%s\n' "$_mr_dst"
}

# mkshims - shims as real executables (a function would satisfy `command -v` and hide a dropped binary check),
# driven at run time by AGENT_SHIM_* and logging every call to $AGENT_SHIM_LOG. use_shims picks which exist.
mkshims() {
    SHIMS="$TMP/shims"
    mkdir -p "$SHIMS/all" "$SHIMS/bin" "$SHIMS/base"
    AGENT_SHIM_LOG="$SHIMS/calls.log"
    : >"$AGENT_SHIM_LOG"
    AGENT_SHIM_TEMPLATES="$TEMPLATES"
    export SHIMS AGENT_SHIM_LOG AGENT_SHIM_TEMPLATES

    # What setup-agent.sh itself needs besides the shims.
    for _ms_t in awk sed head tr mktemp cat mv rm mkdir wc env; do
        ln -s "$(command -v "$_ms_t")" "$SHIMS/base/$_ms_t"
    done

    cat >"$SHIMS/all/docker" <<'SHIM'
#!/bin/sh
printf 'docker %s\n' "$*" >>"$AGENT_SHIM_LOG"
case "${1:-}" in
info) exit "${AGENT_SHIM_DOCKER_INFO_RC:-0}" ;;
compose)
    [ "${AGENT_SHIM_COMPOSE_V2_RC:-0}" = 0 ] || exit "$AGENT_SHIM_COMPOSE_V2_RC"
    printf 'Docker Compose version v2.29.0\n'
    ;;
esac
exit 0
SHIM

    cat >"$SHIMS/all/docker-compose" <<'SHIM'
#!/bin/sh
printf 'docker-compose %s\n' "$*" >>"$AGENT_SHIM_LOG"
printf 'docker-compose version 1.29.2\n'
exit 0
SHIM

    cat >"$SHIMS/all/podman" <<'SHIM'
#!/bin/sh
printf 'podman %s\n' "$*" >>"$AGENT_SHIM_LOG"
[ "${1:-}" != --version ] || printf 'podman version %s\n' "${AGENT_SHIM_PODMAN_VERSION:-4.9.4}"
exit 0
SHIM

    # The API URL answers AGENT_SHIM_CURL_API_BODY; a template URL answers the file of that name from
    # AGENT_SHIM_TEMPLATES. AGENT_SHIM_CURL_API_RC fails only the API call.
    cat >"$SHIMS/all/curl" <<'SHIM'
#!/bin/sh
printf 'curl %s\n' "$*" >>"$AGENT_SHIM_LOG"
for a in "$@"; do url="$a"; done
case "$url" in
https://api.github.com/*)
    [ "${AGENT_SHIM_CURL_API_RC:-0}" = 0 ] || exit "$AGENT_SHIM_CURL_API_RC"
    printf '%s' "${AGENT_SHIM_CURL_API_BODY:-}"
    ;;
https://raw.githubusercontent.com/*)
    [ "${AGENT_SHIM_CURL_RAW_RC:-0}" = 0 ] || exit "$AGENT_SHIM_CURL_RAW_RC"
    cat "$AGENT_SHIM_TEMPLATES/${url##*/}" || exit 22
    ;;
*) exit 6 ;;
esac
exit 0
SHIM

    # The socket path is a symlink as far as this shim is concerned: without -L it answers the link's own group
    # (AGENT_SHIM_STAT_LINK_GID, default 0), with -L the socket's (AGENT_SHIM_STAT_GID).
    cat >"$SHIMS/all/stat" <<'SHIM'
#!/bin/sh
printf 'stat %s\n' "$*" >>"$AGENT_SHIM_LOG"
[ "${AGENT_SHIM_STAT_RC:-0}" = 0 ] || exit "$AGENT_SHIM_STAT_RC"
if [ "${1:-}" = -L ]; then
    printf '%s\n' "${AGENT_SHIM_STAT_GID:-988}"
else
    printf '%s\n' "${AGENT_SHIM_STAT_LINK_GID:-0}"
fi
SHIM

    cat >"$SHIMS/all/systemctl" <<'SHIM'
#!/bin/sh
printf 'systemctl %s\n' "$*" >>"$AGENT_SHIM_LOG"
case "$*" in
"--user is-active podman.socket") [ "${AGENT_SHIM_SOCKET_ACTIVE:-1}" = 1 ] || exit 3 ;;
esac
exit 0
SHIM

    cat >"$SHIMS/all/loginctl" <<'SHIM'
#!/bin/sh
printf 'loginctl %s\n' "$*" >>"$AGENT_SHIM_LOG"
printf 'Linger=%s\n' "${AGENT_SHIM_LINGER:-yes}"
SHIM

    cat >"$SHIMS/all/id" <<'SHIM'
#!/bin/sh
case "$*" in
-un) printf '%s\n' "${AGENT_SHIM_USER:-tester}" ;;
*) printf '%s\n' "${AGENT_SHIM_UID:-1000}" ;;
esac
SHIM

    chmod +x "$SHIMS"/all/*
    use_shims docker docker-compose curl stat systemctl loginctl id
}

# use_shims NAME... - exactly these shims on the script's PATH.
use_shims() {
    rm -f "${SHIMS:?}"/bin/*
    for _us_n in "$@"; do
        ln -s "$SHIMS/all/$_us_n" "$SHIMS/bin/$_us_n"
    done
}

shim_log() {
    cat "$AGENT_SHIM_LOG"
}

exit_case() {
    printf '%s: %s assertions, %s failed\n' "${CASE_NAME:-case}" "$TESTS_RUN" "$TESTS_FAILED"
    [ "$TESTS_FAILED" -eq 0 ] || exit 1
    exit 0
}
