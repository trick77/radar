#!/bin/sh
#
# Template fetching: the newest release tag from the API body, --ref, --template-dir, and a failed lookup that dies
# naming both overrides. Never master.
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

TOK=$(token_file fetch)
ANS=$(answers yes y y y y y)
AGENT_ANSWERS_FILE="$ANS"
AGENT_SETUP_ROOT=$(mkroot root-debian13 fetch)
export AGENT_ANSWERS_FILE AGENT_SETUP_ROOT
RAW=https://raw.githubusercontent.com/trick77/radar
API=https://api.github.com/repos/trick77/radar/releases/latest

# Pretty-printed, as the API answers. The quotes are JSON data for a shim, not shell quoting.
# shellcheck disable=SC2089
AGENT_SHIM_CURL_API_BODY='{
  "url": "https://api.github.com/repos/trick77/radar/releases/1",
  "tag_name": "0.4.2",
  "name": "0.4.2"
}'
# shellcheck disable=SC2090
export AGENT_SHIM_CURL_API_BODY

run_setup --hub-url https://radar.example.com --token-file "$TOK" --output-dir "$TMP/latest"
assert_eq 0 "$RUN_RC" "the newest release is resolved and fetched"
assert_contains "$(shim_log)" "curl -fsSL $API" "the API is asked"
assert_contains "$(shim_log)" "curl -fsSL $RAW/0.4.2/deploy/agent/compose.yaml.tmpl" "compose.yaml.tmpl at the tag"
assert_contains "$(shim_log)" "curl -fsSL $RAW/0.4.2/deploy/agent/env.tmpl" "env.tmpl at the tag"
assert_contains "$RUN_OUT" "templates:       deploy/agent at 0.4.2" "the plan names the tag"
assert_golden docker.compose.yaml "$TMP/latest/compose.yaml" "the fetched render equals the --template-dir golden"
assert_not_contains "$(shim_log)" "/master/" "never master"

: >"$AGENT_SHIM_LOG"
run_setup --ref 0.1.0 --hub-url https://radar.example.com --token-file "$TOK" --output-dir "$TMP/ref"
assert_eq 0 "$RUN_RC" "--ref fetches without asking the API"
assert_not_contains "$(shim_log)" "$API" "--ref skips the API"
assert_contains "$(shim_log)" "$RAW/0.1.0/deploy/agent/compose.yaml.tmpl" "--ref picks the tag"

: >"$AGENT_SHIM_LOG"
run_setup --template-dir "$TEMPLATES" --hub-url https://radar.example.com --token-file "$TOK" \
    --output-dir "$TMP/dir"
assert_eq 0 "$RUN_RC" "--template-dir works"
assert_not_contains "$(shim_log)" "curl" "--template-dir makes no network call"

# A failed lookup dies naming both overrides; nothing is written and master is never tried.
: >"$AGENT_SHIM_LOG"
AGENT_SHIM_CURL_API_RC=22
export AGENT_SHIM_CURL_API_RC
run_setup --hub-url https://radar.example.com --token-file "$TOK" --output-dir "$TMP/failed"
assert_eq 1 "$RUN_RC" "a failed release lookup fails"
assert_contains "$(flatten "$RUN_OUT")" "--ref <tag>" "naming --ref"
assert_contains "$(flatten "$RUN_OUT")" "--template-dir <path>" "and --template-dir"
assert_not_contains "$(shim_log)" "raw.githubusercontent.com" "no template is fetched from anywhere"
assert_file_absent "$TMP/failed" "nothing is written"

AGENT_SHIM_CURL_API_RC=0
AGENT_SHIM_CURL_API_BODY='{"message":"API rate limit exceeded"}'
run_setup --hub-url https://radar.example.com --token-file "$TOK" --output-dir "$TMP/failed"
assert_eq 1 "$RUN_RC" "an API answer without tag_name fails the same way"

# A tag whose templates cannot be downloaded.
AGENT_SHIM_CURL_RAW_RC=22
export AGENT_SHIM_CURL_RAW_RC
run_setup --ref 9.9.9 --hub-url https://radar.example.com --token-file "$TOK" --output-dir "$TMP/failed"
assert_eq 1 "$RUN_RC" "a failed template download fails"
assert_contains "$(flatten "$RUN_OUT")" "$RAW/9.9.9/deploy/agent/compose.yaml.tmpl" "naming the URL"
assert_file_absent "$TMP/failed" "nothing is written"

# Without curl or wget and without --template-dir there is no way to the templates.
use_shims docker docker-compose stat systemctl loginctl id
run_setup --hub-url https://radar.example.com --token-file "$TOK" --output-dir "$TMP/failed"
assert_eq 1 "$RUN_RC" "no curl and no wget fails"
assert_contains "$(flatten "$RUN_OUT")" "neither curl nor wget" "and says so"

exit_case
