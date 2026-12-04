#!/bin/sh
#
# Runtime detection: Docker only, Podman only, both (a question), neither, and Podman as root.
#
# Every run declines the write gate (answers file "n"), so it goes through detection and the plan and writes
# nothing.
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

ROOT=$(mkroot root-debian13 rt)
AGENT_SETUP_ROOT="$ROOT"
TOK=$(token_file rt)
ANS=$(answers decline n)
AGENT_ANSWERS_FILE="$ANS"
export AGENT_SETUP_ROOT AGENT_ANSWERS_FILE

run_rt() {
    run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" \
        --output-dir "$TMP/out" "$@"
}

# --- Docker only ---------------------------------------------------------------
use_shims docker docker-compose stat systemctl loginctl id
run_rt
assert_eq 0 "$RUN_RC" "docker only: the run completes"
assert_contains "$RUN_OUT" "runtime:         Docker, socket /var/run/docker.sock" "docker only: Docker is picked"
assert_contains "$RUN_OUT" "group_add:       988" "the socket's gid comes from stat -L -c %g"
assert_contains "$(shim_log)" "stat -L -c %g $ROOT/var/run/docker.sock" "stat follows a symlink, on the PROBE path"

# docker on PATH but `docker info` failing does not count as Docker.
AGENT_SHIM_DOCKER_INFO_RC=1
export AGENT_SHIM_DOCKER_INFO_RC
run_rt
assert_eq 1 "$RUN_RC" "docker info failing and no podman: the run fails"
assert_contains "$(flatten "$RUN_OUT")" "no container runtime found" "and says no runtime was found"
assert_contains "$(flatten "$RUN_OUT")" "'docker info' failed" "naming why Docker did not count"
assert_contains "$(flatten "$RUN_OUT")" "podman is not on PATH" "and why Podman did not"
AGENT_SHIM_DOCKER_INFO_RC=0

# No socket file: not Docker either.
mv "$ROOT/var/run/docker.sock" "$ROOT/var/run/docker.sock.off"
run_rt
assert_eq 1 "$RUN_RC" "no socket: the run fails"
assert_contains "$(flatten "$RUN_OUT")" "/var/run/docker.sock does not exist" "the missing socket is named"
mv "$ROOT/var/run/docker.sock.off" "$ROOT/var/run/docker.sock"

# --- neither ---------------------------------------------------------------------
use_shims stat systemctl loginctl id
run_rt
assert_eq 1 "$RUN_RC" "neither runtime: the run fails"
assert_contains "$(flatten "$RUN_OUT")" "docker is not on PATH" "naming what was looked for (docker)"
assert_contains "$(flatten "$RUN_OUT")" "podman is not on PATH" "and (podman)"

# --- Podman only -----------------------------------------------------------------
use_shims podman stat systemctl loginctl id
AGENT_UID=1000
XDG_RUNTIME_DIR=/run/user/1000
export AGENT_UID XDG_RUNTIME_DIR
run_rt
assert_eq 0 "$RUN_RC" "podman only: the run completes"
assert_contains "$RUN_OUT" "runtime:         rootless Podman 4.9.4, socket /run/user/1000/podman/podman.sock" \
    "podman only: rootless Podman is picked, with its socket"
assert_contains "$(flatten "$RUN_OUT")" "--output-dir is ignored for Podman" "--output-dir is ignored with a warning"
assert_contains "$RUN_OUT" "$HOME/.config/containers/systemd/radar-agent.container" "the plan names the Quadlet"
assert_contains "$RUN_OUT" "$HOME/.config/radar-agent/env (mode 0600)" "and the env file"

# --- Podman as root ----------------------------------------------------------------
AGENT_UID=0
run_rt
assert_eq 1 "$RUN_RC" "podman as root without docker: the run fails"
assert_contains "$(flatten "$RUN_OUT")" "Podman as root is not supported" "and says rootful Podman is unsupported"
assert_contains "$(flatten "$RUN_OUT")" "run this script as the user that owns the containers" "with the remedy"

use_shims docker docker-compose podman stat systemctl loginctl id
run_rt --runtime podman
assert_eq 1 "$RUN_RC" "--runtime podman as root fails, even with docker usable"
assert_contains "$(flatten "$RUN_OUT")" "Podman as root is not supported" "with the same reason"

run_rt
assert_eq 0 "$RUN_RC" "root with docker and podman: docker is used without a question"
assert_contains "$RUN_OUT" "runtime:         Docker" "Docker is picked for root"

# --- both usable: a question -------------------------------------------------------
AGENT_UID=1000
VALS=$(values both podman)
AGENT_VALUES_FILE="$VALS"
export AGENT_VALUES_FILE
run_rt
assert_eq 0 "$RUN_RC" "both usable: the run completes"
assert_contains "$RUN_OUT" "Which one should the agent watch? (docker/podman) [docker]: podman" \
    "both usable: the operator is asked, docker the default"
assert_contains "$RUN_OUT" "runtime:         rootless Podman" "the answer podman is taken"

VALS=$(values both-default "")
AGENT_VALUES_FILE="$VALS"
run_rt
assert_contains "$RUN_OUT" "runtime:         Docker" "an empty answer takes the default, docker"

VALS=$(values both-bad lxc)
AGENT_VALUES_FILE="$VALS"
run_rt
assert_eq 1 "$RUN_RC" "an answer that is neither runtime fails under the values seam"

VALS=$(values both-flag)
AGENT_VALUES_FILE="$VALS"
run_rt --runtime docker
assert_eq 0 "$RUN_RC" "--runtime answers the question"
assert_not_contains "$RUN_OUT" "Which one should" "--runtime removes the question"

exit_case
