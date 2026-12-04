#!/bin/sh
#
# Rendering against goldens, from the real deploy/agent/*.tmpl: a template change that breaks the script fails
# here. Plus: a marker or token this script does not know is fatal and writes nothing.
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

TOK=$(token_file render)
ANS=$(answers yes y)
AGENT_ANSWERS_FILE="$ANS"
export AGENT_ANSWERS_FILE

# --- Docker, no SELinux ----------------------------------------------------------------
AGENT_SETUP_ROOT=$(mkroot root-debian13 docker)
export AGENT_SETUP_ROOT
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" \
    --output-dir "$TMP/docker"
assert_eq 0 "$RUN_RC" "docker render: the run completes"
assert_golden docker.compose.yaml "$TMP/docker/compose.yaml" "compose.yaml matches golden/docker.compose.yaml"
assert_golden docker.env "$TMP/docker/.env" ".env matches golden/docker.env"
# Comment lines stripped: the template's own comment names label=disable.
assert_not_contains "$(grep -v '^[[:space:]]*#' "$TMP/docker/compose.yaml" || true)" "label=disable" \
    "no SELinux block without SELinux"

# --- Docker, SELinux enforcing ---------------------------------------------------------
AGENT_SETUP_ROOT=$(mkroot root-debian13 docker-selinux)
mkdir -p "$AGENT_SETUP_ROOT/sys/fs/selinux"
printf '1\n' >"$AGENT_SETUP_ROOT/sys/fs/selinux/enforce"
AGENT_SHIM_STAT_GID=0
export AGENT_SETUP_ROOT AGENT_SHIM_STAT_GID
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" \
    --output-dir "$TMP/docker-selinux"
assert_eq 0 "$RUN_RC" "docker render with SELinux: the run completes"
assert_golden docker-selinux.compose.yaml "$TMP/docker-selinux/compose.yaml" \
    "compose.yaml matches golden/docker-selinux.compose.yaml"
assert_contains "$RUN_OUT" "security_opt:    label=disable (SELinux enforcing)" "the plan says so"
AGENT_SHIM_STAT_GID=988

# A gid stat cannot read is fatal.
AGENT_SHIM_STAT_RC=1
export AGENT_SHIM_STAT_RC
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" \
    --output-dir "$TMP/nogid"
assert_eq 1 "$RUN_RC" "a socket gid that cannot be read fails"
assert_contains "$(flatten "$RUN_OUT")" "could not read the group id of /var/run/docker.sock" "naming the socket"
assert_file_absent "$TMP/nogid" "and writes nothing"
AGENT_SHIM_STAT_RC=0

# --- Podman, RHEL 9, SELinux enforcing -------------------------------------------------
use_shims podman stat systemctl loginctl id
AGENT_SETUP_ROOT=$(mkroot root-rhel9 podman)
AGENT_UID=1000
export AGENT_SETUP_ROOT AGENT_UID
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES"
assert_eq 0 "$RUN_RC" "podman render: the run completes"
assert_golden podman.container "$HOME/.config/containers/systemd/radar-agent.container" \
    "the Quadlet matches golden/podman.container"
assert_golden podman.env "$HOME/.config/radar-agent/env" "the env file matches golden/podman.env"
assert_contains "$RUN_OUT" "SELinux:         SecurityLabelDisable=true (SELinux enforcing)" "the plan says so"
assert_contains "$RUN_OUT" "host:            Red Hat Enterprise Linux 9.4 (Plow)" "the host is named"
assert_contains "$RUN_OUT" "systemctl --user status radar-agent.service" "the finish names the status command"
assert_contains "$RUN_OUT" "journalctl --user -u radar-agent.service -n 20" "and the journal"
assert_contains "$RUN_OUT" "whether the hub accepted the token" "and how to tell whether the token was accepted"

# --- unknown markers and tokens are fatal ----------------------------------------------
use_shims docker docker-compose stat systemctl loginctl id
AGENT_SETUP_ROOT=$(mkroot root-debian13 skew)
unset AGENT_UID
NEWER="$TMP/tmpl-newer"
mkdir -p "$NEWER"
cp "$TEMPLATES"/* "$NEWER/"
sed 's|^\(    #__AGENT_GROUP_ADD__\)$|\1\n    #__AGENT_SOMETHING_NEW__|' "$TEMPLATES/compose.yaml.tmpl" >"$NEWER/compose.yaml.tmpl"
# A sed without \n in the replacement (BSD) leaves the file unchanged: append instead so the case cannot pass
# vacuously.
grep -q '#__AGENT_SOMETHING_NEW__' "$NEWER/compose.yaml.tmpl" ||
    printf '    #__AGENT_SOMETHING_NEW__\n' >>"$NEWER/compose.yaml.tmpl"
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$NEWER" --output-dir "$TMP/skew"
assert_eq 1 "$RUN_RC" "an unknown marker line is fatal"
assert_contains "$(flatten "$RUN_OUT")" "#__AGENT_SOMETHING_NEW__" "the marker is named"
assert_contains "$(flatten "$RUN_OUT")" "template is newer or older than this script; use --ref" "with the remedy"
assert_file_absent "$TMP/skew" "nothing is written"

cp "$TEMPLATES/compose.yaml.tmpl" "$NEWER/compose.yaml.tmpl"
printf 'AGENT_EXTRA=__EXTRA__\n' >>"$NEWER/env.tmpl"
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$NEWER" --output-dir "$TMP/skew"
assert_eq 1 "$RUN_RC" "an unknown inline token is fatal"
assert_contains "$(flatten "$RUN_OUT")" "__EXTRA__" "the token is named"
assert_file_absent "$TMP/skew" "nothing is written"

# Missing template in --template-dir.
rm "$NEWER/env.tmpl"
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$NEWER" --output-dir "$TMP/skew"
assert_eq 1 "$RUN_RC" "a missing template fails"
assert_contains "$(flatten "$RUN_OUT")" "template 'env.tmpl' not found" "naming it"

exit_case
