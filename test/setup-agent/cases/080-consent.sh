#!/bin/sh
#
# The write gate and the env file: a declined gate writes nothing; the default output directory; an existing env file
# is kept without --force (and nothing is asked), replaced with it.
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

AGENT_SETUP_ROOT=$(mkroot root-debian13 consent)
export AGENT_SETUP_ROOT
TOK=$(token_file consent)

# run_in DIR ARGS... - setup-agent.sh with DIR as its working directory.
run_in() {
    _ri_dir="$1"
    shift
    if RUN_OUT=$(cd "$_ri_dir" && env PATH="$SHIMS/bin:$SHIMS/base" "$SH_BIN" "$SETUP" "$@" 2>&1); then
        RUN_RC=0
    else
        RUN_RC=$?
    fi
}

# --- declined gate ---------------------------------------------------------------------------
CWD="$TMP/cwd"
mkdir -p "$CWD"
AGENT_ANSWERS_FILE=$(answers no n)
export AGENT_ANSWERS_FILE
run_in "$CWD" --start --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES"
assert_eq 0 "$RUN_RC" "declining the gate exits 0: it is an answer, not an error"
assert_eq "" "$(ls -A "$CWD")" "declining creates nothing in the working directory"
assert_contains "$RUN_OUT" "Nothing was written." "and says so"
assert_contains "$RUN_OUT" "write:           ./radar-agent/compose.yaml" "the plan named the default output dir"
assert_not_contains "$(shim_log)" "pull" "--start does nothing after a declined gate"
assert_not_contains "$RUN_OUT" "$TEST_TOKEN" "the plan never shows the token"

# --- accepted, default output directory, no --start ------------------------------------------
AGENT_ANSWERS_FILE=$(answers yes y y y)
run_in "$CWD" --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES"
assert_eq 0 "$RUN_RC" "an accepted gate writes"
assert_file_present "$CWD/radar-agent/compose.yaml" "the default output dir is ./radar-agent"
assert_contains "$RUN_OUT" "docker compose -f ./radar-agent/compose.yaml pull && docker compose -f ./radar-agent/compose.yaml up -d" \
    "without --start the one-line start command is printed"
assert_not_contains "$(shim_log)" "pull" "and nothing is pulled"

# --- env file: kept, replaced ------------------------------------------------------------------
OUT="$CWD/radar-agent"
printf 'AGENT_HUB_URL=https://old.example.com\nAGENT_TOKEN=rda_SECRETtesttokenOLD\n' >"$OUT/.env"
chmod 644 "$OUT/.env"
printf 'stale\n' >"$OUT/compose.yaml"
cp "$OUT/.env" "$TMP/env.before"
AGENT_VALUES_FILE=$(values none)
export AGENT_VALUES_FILE
run_setup --template-dir "$TEMPLATES" --output-dir "$OUT"
assert_eq 0 "$RUN_RC" "a re-run without --force completes without hub URL or token"
assert_eq "$(cat "$TMP/env.before")" "$(cat "$OUT/.env")" "the existing env file is untouched without --force"
assert_contains "$RUN_OUT" "keep:            $OUT/.env (exists; --force replaces it)" "the plan says it is kept"
assert_not_contains "$(cat "$OUT/compose.yaml")" "stale" "compose.yaml is overwritten freely"
assert_not_contains "$RUN_OUT" "Radar hub URL" "nothing is asked when the env file is kept"

run_setup --force --hub-url https://new.example.com --token-file "$TOK" --template-dir "$TEMPLATES" \
    --output-dir "$OUT"
assert_eq "AGENT_HUB_URL=https://new.example.com" "$(grep '^AGENT_HUB_URL=' "$OUT/.env")" "--force replaces the hub URL"
assert_eq "AGENT_TOKEN=$TEST_TOKEN" "$(grep '^AGENT_TOKEN=' "$OUT/.env")" "--force replaces the token"
assert_mode "$OUT/.env" "-rw-------" "a replaced env file is 0600 even though the old one was 0644"

exit_case
