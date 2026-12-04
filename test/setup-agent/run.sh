#!/bin/sh
#
# Test runner for setup-agent.sh.
#
#   sh   test/setup-agent/run.sh          # all cases
#   dash test/setup-agent/run.sh          # same cases, under dash
#   sh   test/setup-agent/run.sh token    # only cases whose file name matches
#
# Each case runs in its own process with a fresh, canonicalised $TMP.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
REPO=$(cd "$HERE/../.." && pwd -P)
FIXTURES="$HERE/fixtures"
GOLDEN="$HERE/golden"
LIB="$HERE/lib.sh"
export REPO FIXTURES GOLDEN LIB

# The shell the cases and setup-agent.sh run under: `dash run.sh` must exercise dash, so ask the OS what this
# process is rather than hardcoding sh. AGENT_TEST_SH overrides.
SH="${AGENT_TEST_SH:-}"
if [ -z "$SH" ]; then
    SH=$(ps -o comm= -p $$ 2>/dev/null | sed 's|.*/||; s/^-//') || SH=""
fi
[ -n "$SH" ] || SH="sh"
export SH

PATTERN="${1:-}"

TMP=""
trap '[ -z "$TMP" ] || rm -rf "$TMP"' EXIT
trap '[ -z "$TMP" ] || rm -rf "$TMP"; exit 130' INT
trap '[ -z "$TMP" ] || rm -rf "$TMP"; exit 143' TERM

PASS=0
FAIL=0

for CASEFILE in "$HERE"/cases/*.sh; do
    CASE_NAME=$(basename "$CASEFILE")
    if [ -n "$PATTERN" ]; then
        case "$CASE_NAME" in
        *"$PATTERN"*) ;;
        *) continue ;;
        esac
    fi

    # Canonicalised: on macOS mktemp answers under /var -> /private/var. Two guarded steps, never
    # `cd "$(mktemp -d)"`: a failed mktemp would leave `pwd -P` naming the checkout, which the trap then removes.
    # An explicit template: macOS mktemp without one ignores TMPDIR.
    if ! _raw=$(mktemp -d "${TMPDIR:-/tmp}/radar-setup-test.XXXXXX") || [ -z "$_raw" ]; then
        printf 'run.sh: mktemp -d failed; refusing to run without a temp dir\n' >&2
        exit 2
    fi
    TMP=$(cd "$_raw" && pwd -P) || {
        printf 'run.sh: cannot resolve %s\n' "$_raw" >&2
        exit 2
    }
    export TMP CASE_NAME

    printf '\n=== %s\n' "$CASE_NAME"
    if (cd "$TMP" && "$SH" "$CASEFILE"); then
        PASS=$((PASS + 1))
    else
        FAIL=$((FAIL + 1))
        printf 'CASE FAILED: %s\n' "$CASE_NAME" >&2
    fi
    rm -rf "$TMP"
    TMP=""
done

printf '\n=== summary: %s passed, %s failed (shell: %s)\n' "$PASS" "$FAIL" "$SH"
[ "$FAIL" -eq 0 ]
