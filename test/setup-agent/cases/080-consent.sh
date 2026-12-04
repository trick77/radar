#!/bin/sh
#
# The write gate and the env file: a declined gate writes nothing; an existing env file is kept without --force
# (and nothing is asked), replaced with it, and seeds the defaults; the env file is 0600, its Podman directory 0700;
# the default output directory.
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

AGENT_SETUP_ROOT=$(mkroot root-debian13 consent)
export AGENT_SETUP_ROOT
TOK=$(token_file consent)

# --- declined gate ---------------------------------------------------------------------------
CWD="$TMP/cwd"
mkdir -p "$CWD"
ANS=$(answers no n)
if RUN_OUT=$(cd "$CWD" && env PATH="$SHIMS/bin:$SHIMS/base" AGENT_ANSWERS_FILE="$ANS" "$SH_BIN" "$SETUP" \
    --start --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" 2>&1); then
    RUN_RC=0
else
    RUN_RC=$?
fi
assert_eq 0 "$RUN_RC" "declining the gate exits 0: it is an answer, not an error"
assert_eq "" "$(ls -A "$CWD")" "declining creates nothing in the working directory"
assert_contains "$RUN_OUT" "Nothing was written." "and says so"
assert_contains "$RUN_OUT" "write:           ./radar-agent/compose.yaml" "the plan named the default output dir"
assert_not_contains "$(shim_log)" "pull" "--start does nothing after a declined gate"
assert_not_contains "$RUN_OUT" "$TEST_TOKEN" "the plan never shows the token"

# --- default output directory -----------------------------------------------------------------
ANS=$(answers yes y y y y y y)
AGENT_ANSWERS_FILE="$ANS"
export AGENT_ANSWERS_FILE
if RUN_OUT=$(cd "$CWD" && env PATH="$SHIMS/bin:$SHIMS/base" "$SH_BIN" "$SETUP" \
    --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" 2>&1); then
    RUN_RC=0
else
    RUN_RC=$?
fi
assert_eq 0 "$RUN_RC" "an accepted gate writes"
assert_file_present "$CWD/radar-agent/compose.yaml" "the default output dir is ./radar-agent"
assert_contains "$RUN_OUT" "docker compose -f ./radar-agent/compose.yaml pull && docker compose -f ./radar-agent/compose.yaml up -d" \
    "without --start the one-line start command is printed"
assert_contains "$RUN_OUT" "docker compose -f ./radar-agent/compose.yaml run --rm radar-agent print" \
    "and the access test"

mkdir -p "$TMP/radar-agent"
if RUN_OUT=$(cd "$TMP/radar-agent" && env PATH="$SHIMS/bin:$SHIMS/base" "$SH_BIN" "$SETUP" \
    --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" 2>&1); then
    RUN_RC=0
else
    RUN_RC=$?
fi
assert_file_present "$TMP/radar-agent/compose.yaml" "inside a directory named radar-agent, the output is ."
assert_file_absent "$TMP/radar-agent/radar-agent" "and not a nested radar-agent"

# --- env file: mode, kept, replaced, seeded ----------------------------------------------------
OUT="$TMP/out"
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" --output-dir "$OUT"
assert_eq 0 "$RUN_RC" "first run writes"
assert_mode "$OUT/.env" "-rw-------" "the env file is 0600"

printf 'AGENT_HUB_URL=https://old.example.com\nAGENT_TOKEN=rda_SECRETtesttokenOLD\n' >"$OUT/.env"
chmod 644 "$OUT/.env"
printf 'stale\n' >"$OUT/compose.yaml"
cp "$OUT/.env" "$TMP/env.before"
VALS=$(values none)
AGENT_VALUES_FILE="$VALS"
export AGENT_VALUES_FILE
run_setup --template-dir "$TEMPLATES" --output-dir "$OUT"
assert_eq 0 "$RUN_RC" "a re-run without --force completes without hub URL or token"
assert_eq "$(cat "$TMP/env.before")" "$(cat "$OUT/.env")" "the existing env file is untouched without --force"
assert_contains "$RUN_OUT" "keep:            $OUT/.env (exists; --force replaces it)" "the plan says it is kept"
assert_not_contains "$(cat "$OUT/compose.yaml")" "stale" "compose.yaml is overwritten freely"
assert_not_contains "$RUN_OUT" "Radar hub URL" "nothing is asked when the env file is kept"

run_setup --hub-url https://new.example.com --token-file "$TOK" --template-dir "$TEMPLATES" --output-dir "$OUT"
assert_eq "$(cat "$TMP/env.before")" "$(cat "$OUT/.env")" "flags do not replace a kept env file either"
assert_contains "$(flatten "$RUN_OUT")" "--hub-url and --token-file are ignored" "and the run says the flags were ignored"

# --force with blank answers: hub URL and token come from the existing file.
VALS=$(values seeded "" "")
AGENT_VALUES_FILE="$VALS"
run_setup --force --template-dir "$TEMPLATES" --output-dir "$OUT"
assert_eq 0 "$RUN_RC" "--force with blank answers completes"
assert_contains "$RUN_OUT" "Radar hub URL, scheme and host (e.g. https://radar.example.com) [https://old.example.com]" \
    "the hub URL prompt is seeded from the existing env file"
assert_eq "AGENT_HUB_URL=https://old.example.com" "$(grep '^AGENT_HUB_URL=' "$OUT/.env")" "a blank answer keeps it"
assert_eq "AGENT_TOKEN=rda_SECRETtesttokenOLD" "$(grep '^AGENT_TOKEN=' "$OUT/.env")" "a blank token keeps the old one"
assert_mode "$OUT/.env" "-rw-------" "a replaced env file is 0600 even though the old one was 0644"
assert_contains "$(cat "$OUT/.env")" "# Optional, shown with their defaults." "the env file is the rendered template again"

run_setup --force --hub-url https://new.example.com --token-file "$TOK" --template-dir "$TEMPLATES" \
    --output-dir "$OUT"
assert_eq "AGENT_HUB_URL=https://new.example.com" "$(grep '^AGENT_HUB_URL=' "$OUT/.env")" "--force replaces the hub URL"
assert_eq "AGENT_TOKEN=$TEST_TOKEN" "$(grep '^AGENT_TOKEN=' "$OUT/.env")" "--force replaces the token"
assert_file_absent "$OUT/.env.tmp.$$" "no temp file is left behind"

# --- Podman: env directory 0700 -----------------------------------------------------------------
use_shims podman stat systemctl loginctl id
AGENT_SETUP_ROOT=$(mkroot root-rhel9 consent-podman)
AGENT_UID=1000
export AGENT_SETUP_ROOT AGENT_UID
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES"
assert_eq 0 "$RUN_RC" "podman run writes"
assert_mode "$HOME/.config/radar-agent" "drwx------" "the Podman env directory is 0700"
assert_mode "$HOME/.config/radar-agent/env" "-rw-------" "the Podman env file is 0600"

exit_case
