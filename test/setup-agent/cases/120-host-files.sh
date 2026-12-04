#!/bin/sh
#
# /etc/hostname and /etc/os-release are bound only when the host has them: a missing bind source fails container
# creation. And the socket's gid is read through a symlink (stat -L): the stat shim answers the link's group 0 without
# -L, so a dropped -L shows up as group_add "0".
set -eu
# shellcheck source=/dev/null
. "$LIB"
mkshims

TOK=$(token_file host)
ANS=$(answers yes y y y y)
AGENT_ANSWERS_FILE="$ANS"
export AGENT_ANSWERS_FILE

# body FILE - FILE without comment lines (the templates' comments name both files).
body() {
    grep -v '^[[:space:]]*#' "$1" || true
}

# markers FILE - marker lines left in FILE (the header comment quotes `#__AGENT_<KEY>__` in prose, not as a line).
markers() {
    grep '^[[:space:]]*#__AGENT_[A-Z0-9_]*__[[:space:]]*$' "$1" || true
}

# --- Docker, no /etc/hostname -----------------------------------------------------------------------
AGENT_SETUP_ROOT=$(mkroot root-debian13 nohost)
rm "$AGENT_SETUP_ROOT/etc/hostname"
export AGENT_SETUP_ROOT
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" --output-dir "$TMP/d"
assert_eq 0 "$RUN_RC" "docker without /etc/hostname: the run completes"
assert_contains "$RUN_OUT" \
    "host name:       not bound (/etc/hostname missing): the agent reports the container's name" "the plan says so"
assert_not_contains "$(body "$TMP/d/compose.yaml")" "/etc/hostname" "compose.yaml has no hostname bind"
assert_contains "$(body "$TMP/d/compose.yaml")" "source: /etc/os-release" "the os-release bind stays"
assert_eq "" "$(markers "$TMP/d/compose.yaml")" "no marker is left"
assert_contains "$(body "$TMP/d/compose.yaml")" '- "988"' "group_add holds the socket's gid, read through the symlink"
assert_not_contains "$(body "$TMP/d/compose.yaml")" '- "0"' "not the symlink's own group"

# An empty file counts as missing.
: >"$AGENT_SETUP_ROOT/etc/hostname"
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" --output-dir "$TMP/e"
assert_not_contains "$(body "$TMP/e/compose.yaml")" "/etc/hostname" "an empty /etc/hostname is not bound"

# --- Docker, neither file -------------------------------------------------------------------------
rm "$AGENT_SETUP_ROOT/etc/hostname" "$AGENT_SETUP_ROOT/etc/os-release"
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES" --output-dir "$TMP/n"
assert_eq 0 "$RUN_RC" "docker without either file: the run completes"
assert_not_contains "$(body "$TMP/n/compose.yaml")" "/etc/os-release" "compose.yaml has no os-release bind"
assert_not_contains "$(body "$TMP/n/compose.yaml")" "/etc/hostname" "nor a hostname bind"
assert_contains "$(body "$TMP/n/compose.yaml")" "target: /var/run/docker.sock" "the socket bind keeps the volumes list valid"
assert_eq "" "$(markers "$TMP/n/compose.yaml")" "no marker is left"

# --- Podman, no /etc/hostname -----------------------------------------------------------------------
use_shims podman stat systemctl loginctl id
AGENT_SETUP_ROOT=$(mkroot root-rhel9 nohost-podman)
rm "$AGENT_SETUP_ROOT/etc/hostname"
AGENT_UID=1000
export AGENT_SETUP_ROOT AGENT_UID
UNIT="$HOME/.config/containers/systemd/radar-agent.container"
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES"
assert_eq 0 "$RUN_RC" "podman without /etc/hostname: the run completes"
assert_contains "$RUN_OUT" \
    "host name:       not bound (/etc/hostname missing): the agent reports the container's name" "the plan says so"
assert_not_contains "$(body "$UNIT")" "/etc/hostname" "the Quadlet has no hostname bind"
assert_contains "$(body "$UNIT")" "Volume=/etc/os-release:/host/etc/os-release:ro" "the os-release bind stays"
assert_eq "" "$(markers "$UNIT")" "no marker is left"

# With the file, the bind is there (the goldens cover the full render).
printf 'rhel-host\n' >"$AGENT_SETUP_ROOT/etc/hostname"
run_setup --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES"
assert_contains "$(body "$UNIT")" "Volume=/etc/hostname:/host/etc/hostname:ro" "with /etc/hostname the bind is rendered"
assert_not_contains "$RUN_OUT" "host name:" "and the plan has no note"

# Per-path override wins over the fixture root.
run_capture env PATH="$SHIMS/bin:$SHIMS/base" AGENT_HOSTNAME_PATH="$TMP/no-such-hostname" "$SH_BIN" "$SETUP" \
    --hub-url https://radar.example.com --token-file "$TOK" --template-dir "$TEMPLATES"
assert_not_contains "$(body "$UNIT")" "/etc/hostname" "AGENT_HOSTNAME_PATH steers the probe"

exit_case
