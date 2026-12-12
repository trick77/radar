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

_env_compose T 'rda_plain'
assert_eq 'rda_plain' "$_ev_out" "compose: a plain value stays unquoted"
_env_compose T 'rda_a$b#c'
assert_eq "'rda_a\$b#c'" "$_ev_out" "compose: a value with \$ and # is single-quoted"
run_capture _env_compose T "$(printf 'rda_a\nAGENT_EVIL=1')"
assert_eq 1 "$RUN_RC" "compose: a newline is fatal, no second variable sneaks in"

_env_systemd T 'rda_plain#$x'
assert_eq 'rda_plain#$x' "$_ev_out" "systemd: # and \$ go unquoted"
run_capture _env_systemd T "rda_a'b"
assert_eq 1 "$RUN_RC" "systemd: a quote is fatal"

SCRATCH_DIR="$TMP/scratch"
mkdir -p "$SCRATCH_DIR"
AGENT_VAL_HUB_URL='https://h.example'
AGENT_VAL_TOKEN='rda_a&b/c\d__TOKEN__'
export AGENT_VAL_HUB_URL AGENT_VAL_TOKEN
render_template "$TEMPLATES/env.tmpl" "$TMP/env" "" "HUB_URL TOKEN"
assert_eq 'AGENT_TOKEN=rda_a&b/c\d__TOKEN__' "$(grep '^AGENT_TOKEN=' "$TMP/env")" \
    "& / \\ survive, and a value that looks like a token is not substituted again"

exit_case
