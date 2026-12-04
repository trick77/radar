#!/bin/sh
#
# Flag parsing: help, unknown flags (--token among them), values that are refused before any question, and the
# probe-path dump.
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

ROOT=$(mkroot root-debian13 args)
AGENT_SETUP_ROOT="$ROOT"
export AGENT_SETUP_ROOT

run_setup --help
assert_eq 0 "$RUN_RC" "--help exits 0"
assert_contains "$RUN_OUT" "Usage: setup-agent.sh" "--help prints the usage"
assert_contains "$RUN_OUT" "no unattended mode" "--help says there is no unattended mode"
assert_eq "" "$(shim_log)" "--help probes nothing"

run_setup --bogus
assert_eq 1 "$RUN_RC" "an unknown flag fails"
assert_contains "$RUN_OUT" "unknown flag: --bogus (try --help)" "an unknown flag names itself and --help"

# There is deliberately no --token: a token in argv lands in shell history and ps.
run_setup --token "$TEST_TOKEN"
assert_eq 1 "$RUN_RC" "--token is rejected"
assert_contains "$RUN_OUT" "unknown flag: --token" "--token is an unknown flag"

run_setup --hub-url
assert_eq 1 "$RUN_RC" "a value flag in last position fails"
assert_contains "$RUN_OUT" "--hub-url requires a value" "and names the flag"

run_setup --runtime lxc
assert_eq 1 "$RUN_RC" "--runtime accepts only docker or podman"
assert_contains "$RUN_OUT" "docker or podman" "the refusal names both"

run_setup --hub-url https://radar.example.com/api
assert_eq 1 "$RUN_RC" "a hub URL with a path is refused"
assert_contains "$(flatten "$RUN_OUT")" "without a path" "the refusal says why"

run_setup --hub-url "https://radar.example.com/?x=1"
assert_eq 1 "$RUN_RC" "a hub URL with a query is refused"

run_setup --hub-url ftp://radar.example.com
assert_eq 1 "$RUN_RC" "a non-http(s) hub URL is refused"

run_setup --hub-url https://admin:hunter2@radar.example.com
assert_eq 1 "$RUN_RC" "a hub URL with credentials is refused"
assert_not_contains "$RUN_OUT" "hunter2" "the refusal does not echo the password"

run_setup --hub-url https://
assert_eq 1 "$RUN_RC" "a hub URL without a host is refused"

run_setup --socket /run/user/1000/docker.sock
assert_eq 1 "$RUN_RC" "a non-default --socket is refused"
assert_contains "$(flatten "$RUN_OUT")" "only /var/run/docker.sock is supported" "with the reason"

run_setup --ref 'v1;rm'
assert_eq 1 "$RUN_RC" "a --ref that is not a tag name is refused"

# The prefixing rule, inspectable: probe paths under the fixture root, per-path overrides win, the tty is not
# prefixed.
run_capture env PATH="$SHIMS/bin:$SHIMS/base" AGENT_DEBUG_PATHS=1 AGENT_UID=1000 \
    AGENT_SELINUX_PATH=/elsewhere/enforce XDG_RUNTIME_DIR=/run/user/1000 "$SH_BIN" "$SETUP"
assert_eq 0 "$RUN_RC" "AGENT_DEBUG_PATHS=1 exits 0"
assert_contains "$RUN_OUT" "osrelease|$ROOT/etc/os-release" "os-release is a prefixed probe path"
assert_contains "$RUN_OUT" "hostname|$ROOT/etc/hostname" "/etc/hostname is a prefixed probe path"
assert_contains "$RUN_OUT" "dockersock|$ROOT/var/run/docker.sock" "the docker socket is a prefixed probe path"
assert_contains "$RUN_OUT" "podmansock|$ROOT/run/user/1000/podman/podman.sock" \
    "the podman socket follows XDG_RUNTIME_DIR under the prefix"
assert_contains "$RUN_OUT" "selinux|/elsewhere/enforce" "a per-path override wins over the prefix"
assert_contains "$RUN_OUT" "tty|/nonexistent/radar-tty" "the tty is not prefixed"

exit_case
