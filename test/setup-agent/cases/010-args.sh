#!/bin/sh
#
# Flag parsing and the terminal requirement: everything here fails before any question.
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

AGENT_SETUP_ROOT=$(mkroot root-debian13 args)
export AGENT_SETUP_ROOT

run_setup --help
assert_eq 0 "$RUN_RC" "--help exits 0"
assert_contains "$RUN_OUT" "Usage: setup-agent.sh" "--help prints the usage"
assert_eq "" "$(shim_log)" "--help probes nothing"

# There is deliberately no --token: a token in argv lands in shell history and ps.
run_setup --token "$TEST_TOKEN"
assert_eq 1 "$RUN_RC" "--token is rejected"
assert_contains "$RUN_OUT" "unknown flag: --token" "--token is an unknown flag"

run_setup --hub-url https://admin:hunter2@radar.example.com
assert_eq 1 "$RUN_RC" "a hub URL with credentials is refused"
assert_not_contains "$RUN_OUT" "hunter2" "the refusal does not echo the password"

for _bad in "--hub-url" "--runtime lxc" "--hub-url https://radar.example.com/api" "--ref v1;rm"; do
    # shellcheck disable=SC2086 # word splitting into flag and value is the point.
    run_setup $_bad
    assert_eq 1 "$RUN_RC" "refused: $_bad"
done

# No unattended mode: without a terminal the script dies before any probe, flags or not.
run_setup --hub-url https://radar.example.com --token-file "$(token_file tty)" --runtime docker \
    --template-dir "$TEMPLATES" --output-dir "$TMP/out"
assert_eq 1 "$RUN_RC" "no terminal: the run fails, even with every value given as a flag"
assert_contains "$(flatten "$RUN_OUT")" "no unattended mode" "the message says there is no unattended mode"
assert_eq "" "$(shim_log)" "it fails before any probe"
assert_file_absent "$TMP/out" "nothing is written"

exit_case
