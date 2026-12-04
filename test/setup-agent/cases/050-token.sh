#!/bin/sh
#
# The token: --token-file (missing, empty, wrong prefix, CRLF) and the hidden prompt. run_capture asserts on every
# run that the token never reaches the output.
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

ROOT=$(mkroot root-debian13 tok)
AGENT_SETUP_ROOT="$ROOT"
export AGENT_SETUP_ROOT
OUT="$TMP/out"

run_setup --token-file "$TMP/does-not-exist" --hub-url https://radar.example.com
assert_eq 1 "$RUN_RC" "a missing token file fails"
assert_contains "$(flatten "$RUN_OUT")" "does not exist" "and says so"
assert_eq "" "$(shim_log)" "before any probe: a typo fails before the first question"

run_setup --token-file "$(token_file empty "")"
assert_eq 1 "$RUN_RC" "an empty token file fails"

run_setup --token-file "$(token_file wrong "nta_SECRETtesttoken0123456789")"
assert_eq 1 "$RUN_RC" "a token without the rda_ prefix fails"
assert_contains "$(flatten "$RUN_OUT")" "does not start with rda_" "the refusal names the prefix"

run_setup --token-file "$(token_file bare "rda_")"
assert_eq 1 "$RUN_RC" "the bare prefix is not a token"

# CRLF: the CR is stripped, the second line ignored.
ANS=$(answers yes y)
AGENT_ANSWERS_FILE="$ANS"
export AGENT_ANSWERS_FILE
CRLF=$(token_file crlf "$(printf '%s\r\nsecond-line\r\n' "$TEST_TOKEN")")
run_setup --token-file "$CRLF" --hub-url https://radar.example.com --template-dir "$TEMPLATES" --output-dir "$OUT"
assert_eq 0 "$RUN_RC" "a CRLF token file is accepted"
assert_eq "AGENT_TOKEN=$TEST_TOKEN" "$(grep '^AGENT_TOKEN=' "$OUT/.env")" "its CR is stripped from the env file"
assert_eq 0 "$(tr -cd '\r' <"$OUT/.env" | wc -c | tr -d ' ')" "no CR anywhere in the env file"
assert_not_contains "$(cat "$OUT/.env")" "second-line" "only the first line is the token"

# The prompt: hub URL and token from the values seam; the token line is never echoed.
rm -rf "$OUT"
VALS=$(values prompt "https://radar.example.com/" "$TEST_TOKEN")
AGENT_VALUES_FILE="$VALS"
export AGENT_VALUES_FILE
run_setup --template-dir "$TEMPLATES" --output-dir "$OUT"
assert_eq 0 "$RUN_RC" "prompted hub URL and token: the run completes"
assert_contains "$RUN_OUT" "Agent token from Radar (rda_...): (hidden)" "the token prompt is shown, its answer is not"
assert_eq "AGENT_HUB_URL=https://radar.example.com" "$(grep '^AGENT_HUB_URL=' "$OUT/.env")" \
    "the prompted hub URL loses its trailing slash"
assert_eq "AGENT_TOKEN=$TEST_TOKEN" "$(grep '^AGENT_TOKEN=' "$OUT/.env")" "the prompted token reaches the env file"

rm -rf "$OUT"
VALS=$(values blank "https://radar.example.com" "")
AGENT_VALUES_FILE="$VALS"
run_setup --template-dir "$TEMPLATES" --output-dir "$OUT"
assert_eq 1 "$RUN_RC" "no token at the prompt fails"
assert_file_absent "$OUT" "and writes nothing"

VALS=$(values prompt-wrong "https://radar.example.com" "nta_SECRETtesttoken0123456789")
AGENT_VALUES_FILE="$VALS"
run_setup --template-dir "$TEMPLATES" --output-dir "$OUT"
assert_eq 1 "$RUN_RC" "a prompted token with the wrong prefix fails"

VALS=$(values nohub "")
AGENT_VALUES_FILE="$VALS"
run_setup --token-file "$(token_file nohub)" --template-dir "$TEMPLATES" --output-dir "$OUT"
assert_eq 1 "$RUN_RC" "an empty hub URL fails"
assert_contains "$RUN_OUT" "the Radar hub URL is required" "and says it is required"

VALS=$(values http "http://radar.lan:8080")
AGENT_VALUES_FILE="$VALS"
run_setup --token-file "$(token_file http)" --template-dir "$TEMPLATES" --output-dir "$OUT"
assert_eq 0 "$RUN_RC" "a plain-http hub URL is accepted"
assert_contains "$(flatten "$RUN_OUT")" "plain http" "with a warning"

exit_case
