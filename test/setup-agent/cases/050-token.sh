#!/bin/sh
#
# The token: a bad --token-file and the hidden prompt. run_capture asserts on every run that the token never
# reaches the output.
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

AGENT_SETUP_ROOT=$(mkroot root-debian13 tok)
export AGENT_SETUP_ROOT
OUT="$TMP/out"

run_setup --token-file "$TMP/does-not-exist" --hub-url https://radar.example.com
assert_eq 1 "$RUN_RC" "a missing token file fails"
assert_eq "" "$(shim_log)" "before any probe: a typo fails before the first question"

run_setup --token-file "$(token_file wrong "nta_SECRETtesttoken0123456789")"
assert_eq 1 "$RUN_RC" "a token without the rda_ prefix fails"
assert_contains "$(flatten "$RUN_OUT")" "does not start with rda_" "the refusal names the prefix"

# The prompt: hub URL and token from the values seam; the token line is never echoed.
AGENT_ANSWERS_FILE=$(answers yes y)
AGENT_VALUES_FILE=$(values prompt "https://radar.example.com/" "$TEST_TOKEN")
export AGENT_ANSWERS_FILE AGENT_VALUES_FILE
run_setup --template-dir "$TEMPLATES" --output-dir "$OUT"
assert_eq 0 "$RUN_RC" "prompted hub URL and token: the run completes"
assert_contains "$RUN_OUT" "Agent token from Radar (rda_...): (hidden)" "the token prompt is shown, its answer is not"
assert_eq "AGENT_HUB_URL=https://radar.example.com" "$(grep '^AGENT_HUB_URL=' "$OUT/.env")" \
    "the prompted hub URL loses its trailing slash"
assert_eq "AGENT_TOKEN=$TEST_TOKEN" "$(grep '^AGENT_TOKEN=' "$OUT/.env")" "the prompted token reaches the env file"

exit_case
