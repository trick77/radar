#!/bin/sh
#
# Env values: compose's .env quotes what it would otherwise interpret; the Podman env file (read by systemd) takes
# values unquoted and refuses what systemd would unquote. Substitution goes through ENVIRON, so & / \ survive.
# Variables cross into and out of the SOURCED setup script (SC2034, SC2154), and literal $ in single quotes is the
# point of the quoting cases (SC2016).
# shellcheck disable=SC2034,SC2154,SC2016
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

AGENT_SOURCED=1
# shellcheck source=/dev/null
. "$SETUP"
init_state

# --- compose .env ----------------------------------------------------------------------
_env_compose T 'rda_plain'
assert_eq 'rda_plain' "$_ev_out" "a plain value stays unquoted"
_env_compose T 'rda_a#b'
assert_eq "'rda_a#b'" "$_ev_out" "a value with # is single-quoted"
_env_compose T 'rda_a$b'
assert_eq "'rda_a\$b'" "$_ev_out" "a value with \$ is single-quoted"
_env_compose T '"rda_x'
assert_eq "'\"rda_x'" "$_ev_out" "a value starting with a quote is single-quoted"
_env_compose T "rda_it's"
assert_eq "rda_it's" "$_ev_out" "a single quote alone needs no quoting"

run_capture _env_compose T "rda_a#b'c"
assert_eq 1 "$RUN_RC" "# together with a single quote is fatal"
run_capture _env_compose T "'rda_x"
assert_eq 1 "$RUN_RC" "a leading single quote is fatal"
run_capture _env_compose T "$(printf 'rda_a\nAGENT_EVIL=1')"
assert_eq 1 "$RUN_RC" "a newline is fatal"
assert_contains "$RUN_OUT" "newline" "and named"
run_capture _env_compose T "$(printf 'rda_a\rb')"
assert_eq 1 "$RUN_RC" "a carriage return is fatal"
assert_contains "$RUN_OUT" "carriage return" "and named"

# --- systemd env file ------------------------------------------------------------------
_env_systemd T 'rda_plain#$x'
assert_eq 'rda_plain#$x' "$_ev_out" "the systemd env file takes # and \$ unquoted"
run_capture _env_systemd T 'rda_a b'
assert_eq 1 "$RUN_RC" "whitespace is fatal for systemd"
run_capture _env_systemd T 'rda_a"b'
assert_eq 1 "$RUN_RC" "a double quote is fatal for systemd"
run_capture _env_systemd T "rda_a'b"
assert_eq 1 "$RUN_RC" "a single quote is fatal for systemd"
run_capture _env_systemd T 'rda_a\b'
assert_eq 1 "$RUN_RC" "a backslash is fatal for systemd"

# --- substitution through ENVIRON ---------------------------------------------------------
SCRATCH_DIR="$TMP/scratch"
mkdir -p "$SCRATCH_DIR"
AGENT_VAL_HUB_URL='https://h.example'
AGENT_VAL_TOKEN='rda_a&b/c\d__TOKEN__'
export AGENT_VAL_HUB_URL AGENT_VAL_TOKEN
render_template "$TEMPLATES/env.tmpl" "$TMP/env" "" "HUB_URL TOKEN"
assert_eq 'AGENT_TOKEN=rda_a&b/c\d__TOKEN__' "$(grep '^AGENT_TOKEN=' "$TMP/env")" \
    "& / \\ survive, and a value that looks like a token is not substituted again"

# --- end to end -----------------------------------------------------------------------------
AGENT_SOURCED=0
AGENT_SETUP_ROOT=$(mkroot root-debian13 quoting)
ANS=$(answers yes y y)
AGENT_ANSWERS_FILE="$ANS"
export AGENT_SETUP_ROOT AGENT_ANSWERS_FILE
run_setup --hub-url https://radar.example.com --token-file "$(token_file dollar 'rda_SECRETtesttoken$x#y')" \
    --template-dir "$TEMPLATES" --output-dir "$TMP/out"
assert_eq 0 "$RUN_RC" "a token with \$ and # is written"
assert_eq "AGENT_TOKEN='rda_SECRETtesttoken\$x#y'" "$(grep '^AGENT_TOKEN=' "$TMP/out/.env")" \
    "single-quoted in the compose .env"

use_shims podman stat systemctl loginctl id
AGENT_UID=1000
export AGENT_UID
run_setup --hub-url https://radar.example.com --token-file "$(token_file quote "rda_SECRETtesttoken'x")" \
    --template-dir "$TEMPLATES"
assert_eq 1 "$RUN_RC" "a token with a quote is refused for the Podman env file"
assert_file_absent "$HOME/.config/radar-agent/env" "and nothing is written"

exit_case
