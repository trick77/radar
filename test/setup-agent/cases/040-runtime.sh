#!/bin/sh
#
# Runtime detection beyond the single-runtime runs of 060-render: neither, Podman as root, both (a question).
# Every run declines the write gate, so it goes through detection and the plan and writes nothing.
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

AGENT_SETUP_ROOT=$(mkroot root-debian13 rt)
TOK=$(token_file rt)
AGENT_ANSWERS_FILE=$(answers decline n)
export AGENT_SETUP_ROOT AGENT_ANSWERS_FILE

run_rt() {
    run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" \
        --output-dir "$TMP/out"
}

use_shims stat systemctl loginctl id
run_rt
assert_eq 1 "$RUN_RC" "neither runtime: the run fails"
assert_contains "$(flatten "$RUN_OUT")" "docker is not on PATH" "naming what was looked for (docker)"
assert_contains "$(flatten "$RUN_OUT")" "podman is not on PATH" "and (podman)"

use_shims podman stat systemctl loginctl id
AGENT_UID=0
export AGENT_UID
run_rt
assert_eq 1 "$RUN_RC" "podman as root without docker: the run fails"
assert_contains "$(flatten "$RUN_OUT")" "Podman as root is not supported" "and says rootful Podman is unsupported"

use_shims docker podman stat systemctl loginctl id
AGENT_UID=1000
AGENT_VALUES_FILE=$(values both podman)
export AGENT_VALUES_FILE
run_rt
assert_eq 0 "$RUN_RC" "both usable: the run completes"
assert_contains "$RUN_OUT" "Which one should the agent watch? (docker/podman) [docker]: podman" \
    "both usable: the operator is asked, docker the default"
assert_contains "$RUN_OUT" "runtime:         rootless Podman" "the answer podman is taken"

exit_case
