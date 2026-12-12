#!/bin/sh
#
# The end-to-end runs: Docker and Podman with --start, rendered from the real deploy/agent/*.tmpl against goldens,
# so a template change that breaks the script fails here. Plus: a marker this script does not know is fatal.
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

TOK=$(token_file render)
AGENT_ANSWERS_FILE=$(answers yes y y y)
export AGENT_ANSWERS_FILE

# --- Docker, no SELinux, --start ---------------------------------------------------------
AGENT_SETUP_ROOT=$(mkroot root-debian13 docker)
export AGENT_SETUP_ROOT
OUT="$TMP/docker"
run_setup --start --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" \
    --output-dir "$OUT"
assert_eq 0 "$RUN_RC" "docker render: the run completes"
assert_contains "$RUN_OUT" "runtime:         Docker, socket /var/run/docker.sock" "Docker is picked"
assert_contains "$(shim_log)" "stat -L -c %g $AGENT_SETUP_ROOT/var/run/docker.sock" \
    "the socket gid is read through a symlink, on the PROBE path"
assert_golden docker.compose.yaml "$OUT/compose.yaml" "compose.yaml matches golden/docker.compose.yaml"
assert_golden docker.env "$OUT/.env" ".env matches golden/docker.env"
assert_mode "$OUT/.env" "-rw-------" "the env file is 0600"
assert_eq "docker compose -f $OUT/compose.yaml pull
docker compose -f $OUT/compose.yaml up -d" "$(grep -E 'pull|up -d' "$AGENT_SHIM_LOG" || true)" \
    "--start: pull, then up -d"
assert_not_contains "$RUN_OUT" "Start it:" "a started agent gets no start command"

# --- Docker, SELinux enforcing -----------------------------------------------------------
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

# --- Podman, RHEL 9, SELinux enforcing, --start --------------------------------------------
use_shims podman stat systemctl loginctl id
AGENT_SETUP_ROOT=$(mkroot root-rhel9 podman)
AGENT_UID=1000
XDG_RUNTIME_DIR=/run/user/1000
export AGENT_SETUP_ROOT AGENT_UID XDG_RUNTIME_DIR
mkdir -p "$AGENT_SETUP_ROOT/run/user/1000/podman"
: >"$AGENT_SETUP_ROOT/run/user/1000/podman/podman.sock"
: >"$AGENT_SHIM_LOG"
run_setup --start --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" \
    --output-dir "$TMP/ignored"
assert_eq 0 "$RUN_RC" "podman render: the run completes"
assert_contains "$RUN_OUT" "runtime:         rootless Podman 4.9.4, socket /run/user/1000/podman/podman.sock" \
    "rootless Podman is picked, with its socket"
assert_contains "$(flatten "$RUN_OUT")" "--output-dir is ignored for Podman" "--output-dir is ignored with a warning"
assert_file_absent "$TMP/ignored" "and nothing lands there"
assert_golden podman.container "$HOME/.config/containers/systemd/radar-agent.container" \
    "the Quadlet matches golden/podman.container"
assert_golden podman.env "$HOME/.config/radar-agent/env" "the env file matches golden/podman.env"
assert_mode "$HOME/.config/radar-agent" "drwx------" "the Podman env directory is 0700"
assert_mode "$HOME/.config/radar-agent/env" "-rw-------" "the Podman env file is 0600"
assert_contains "$RUN_OUT" "SELinux:         SecurityLabelDisable=true (SELinux enforcing)" "the plan says so"
assert_contains "$RUN_OUT" "host:            Red Hat Enterprise Linux 9.4 (Plow)" "the host is named"
assert_eq "systemctl --user daemon-reload
systemctl --user start radar-agent.service" \
    "$(grep -v -e 'is-active' -e '^podman' -e '^loginctl' -e '^stat' "$AGENT_SHIM_LOG" || true)" \
    "--start: daemon-reload, then start"
assert_not_contains "$RUN_OUT" "enable" "a healthy Podman host gets no socket or linger warning"
assert_contains "$RUN_OUT" "journalctl --user -u radar-agent.service -n 20" "the finish names the journal"

# --- an unknown marker is fatal (template newer than the script) ----------------------------
use_shims docker stat systemctl loginctl id
AGENT_SETUP_ROOT=$(mkroot root-debian13 skew)
unset AGENT_UID XDG_RUNTIME_DIR
NEWER="$TMP/tmpl-newer"
mkdir -p "$NEWER"
cp "$TEMPLATES"/* "$NEWER/"
printf '    #__AGENT_SOMETHING_NEW__\n' >>"$NEWER/compose.yaml.tmpl"
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$NEWER" --output-dir "$TMP/skew"
assert_eq 1 "$RUN_RC" "an unknown marker line is fatal"
assert_contains "$(flatten "$RUN_OUT")" "#__AGENT_SOMETHING_NEW__" "the marker is named"
assert_contains "$(flatten "$RUN_OUT")" "use --ref" "with the remedy"
assert_file_absent "$TMP/skew" "nothing is written"

exit_case
