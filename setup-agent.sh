#!/bin/sh
#
# Radar agent setup.
#
#   curl -fsSL https://raw.githubusercontent.com/trick77/radar/master/setup-agent.sh | sh
#   sh setup-agent.sh --help
#
# Asks a few questions on a Debian Docker host or a RHEL host with rootless Podman, probes the host and writes a
# ready-to-start agent deployment from the deploy/agent/ templates of the newest release. It INSTALLS NOTHING and
# writes nothing until the operator approves the plan; it starts nothing without --start.
#
#   Docker (rootful):  <output-dir>/compose.yaml and <output-dir>/.env (default ./radar-agent)
#   Podman (rootless): ~/.config/containers/systemd/radar-agent.container (Quadlet, Podman >= 4.4)
#                      and ~/.config/radar-agent/env
#
# The env file holds the token: it is created 0600, never printed, and an existing one is kept unless --force.
#
# THERE IS NO UNATTENDED MODE. Prompts read ${AGENT_TTY:-/dev/tty}, never stdin (under `curl | sh` stdin IS this script). Without a terminal the
# script dies before any probe. Flags replace questions; they do not remove the need for a terminal. A fleet is
# configured by templating deploy/agent/ from the provisioning system instead.
#
# PROBE PATHS vs EMIT PATHS. A probe path is read on this host during detection, resolved through _p() so tests can point AGENT_SETUP_ROOT (or a
# per-path override) at a fixture tree. EMIT path: written into an output file or shown as a command, always the
# real host path. _p() on the way in, never on the way out.
#
# POSIX MECHANICS. `#!/bin/sh`, must pass `shellcheck -s sh` and run under dash and busybox ash.
# * set -eu, never pipefail. No `local`: function variables are globals named `_<fn>_<var>`; shared state is
#   UPPERCASE. No arrays, printf never echo, never `cmd | while read`, no `readlink -f`.
# * Nothing from the host is sourced or eval'd: /etc/os-release and env files are parsed with awk.
# * A yes/no prompt returns 1 for "no": every call site is `if radar_ask ...; then`. A capturing assignment
#   `X=$(f)` propagates a die only at statement level, never inside if/&&/||.
# * The file is only function definitions; the last line runs radar_main, so a truncated download runs nothing.
#
# PROMPT ORDER, the contract AGENT_ANSWERS_FILE and AGENT_VALUES_FILE encode. Free-text (AGENT_VALUES_FILE, own index):
#   1. runtime, docker or podman      only when both are usable and --runtime is absent
#   2. hub URL                        unless --hub-url, or the existing env file is kept
#   3. agent token (hidden)           unless --token-file, or the existing env file is kept
# Yes/no (AGENT_ANSWERS_FILE, own index):
#   1. write the files                the single write gate, default yes
#
# TEST SEAMS, env vars and not a provisioning interface:
#   AGENT_SOURCED=1          source the file without running it
#   AGENT_SETUP_ROOT         prefix for every probe path; per-path: AGENT_OSRELEASE_PATH, AGENT_SELINUX_PATH,
#                            AGENT_HOSTNAME_PATH, AGENT_DOCKERSOCK_PATH, AGENT_PODMANSOCK_PATH
#   AGENT_TTY                the terminal prompts read from
#   AGENT_UID                the caller's uid instead of `id -u`
#   AGENT_ANSWERS_FILE       positional y/n answers; also lifts the terminal requirement
#   AGENT_VALUES_FILE        positional free-text answers
#   AGENT_DEBUG_PATHS=1      print the resolved probe paths and exit

set -eu

# --- State and output

# init_state - shared state with its defaults. Called by radar_main and by tests that source this file.
init_state() {
    AGENT_SETUP_ROOT="${AGENT_SETUP_ROOT:-}"
    AGENT_ANSWER_INDEX=0 AGENT_VALUE_INDEX=0 NOTES="" WRITTEN="" SCRATCH_DIR="" INSTALL_TMP="" STARTED=0
    C_RESET="" C_BOLD="" C_RED="" C_YELLOW="" C_CYAN=""
}

# _cleanup - remove the scratch dir and a half-written install temp file. Idempotent and silent, so EXIT firing
# after a signal handler is harmless.
_cleanup() {
    if [ -n "${SCRATCH_DIR:-}" ] && [ -d "$SCRATCH_DIR" ]; then
        rm -rf "$SCRATCH_DIR"
    fi
    SCRATCH_DIR=""
    if [ -n "${INSTALL_TMP:-}" ] && [ -e "$INSTALL_TMP" ]; then
        rm -f "$INSTALL_TMP"
    fi
    INSTALL_TMP=""
}

# _on_signal STATUS - clean up and exit. Needed besides the EXIT trap: dash does not run the EXIT trap when the
# shell dies of a signal, which would leave the scratch dir behind.
_on_signal() {
    _cleanup
    trap - EXIT
    exit "$1"
}

# install_traps - the script-wide handlers; radar_ask_secret reinstalls them after its own INT handler.
install_traps() {
    trap _cleanup EXIT
    trap '_on_signal 130' INT
    trap '_on_signal 143' TERM
    trap '_on_signal 129' HUP
}

# init_colors - escapes only when both streams are terminals, NO_COLOR is unset and TERM is not dumb.
init_colors() {
    [ -t 1 ] || return 0
    [ -t 2 ] || return 0
    [ -z "${NO_COLOR:-}" ] || return 0
    case "${TERM:-}" in
    "" | dumb) return 0 ;;
    esac
    C_RESET=$(printf '\033[0m')
    C_BOLD=$(printf '\033[1m')
    C_RED=$(printf '\033[31m')
    C_YELLOW=$(printf '\033[33m')
    C_CYAN=$(printf '\033[36m')
}

# _wrap WIDTH PREFIX INDENT TEXT - fold PREFIX+TEXT at WIDTH, builtins only (die must work on a host missing awk).
# `set -f` keeps a * in a message from globbing during the word split.
_wrap() {
    _wr_w="$1"
    _wr_pfx="$2"
    _wr_ind="$3"
    _wr_line=""
    set -f
    # shellcheck disable=SC2086 # deliberate: split the text into words.
    set -- ${4:-}
    set +f
    for _wr_word in "$@"; do
        if [ -z "$_wr_line" ]; then
            _wr_line="$_wr_pfx$_wr_word"
        elif [ $((${#_wr_line} + 1 + ${#_wr_word})) -gt "$_wr_w" ]; then
            printf '%s\n' "$_wr_line"
            _wr_line="$_wr_ind$_wr_word"
        else
            _wr_line="$_wr_line $_wr_word"
        fi
    done
    if [ -n "$_wr_line" ]; then
        printf '%s\n' "$_wr_line"
    elif [ -n "$_wr_pfx" ]; then
        printf '%s\n' "$_wr_pfx"
    fi
}

# die MSG... - error on stderr, exit 1. Builtins only: no pipeline, no sed.
die() {
    _die_out=$(_wrap 76 'setup-agent: error: ' '  ' "$*")
    printf '%s%s\n' "${C_RED:-}${C_BOLD:-}setup-agent: error:${C_RESET:-}" "${_die_out#setup-agent: error:}" >&2
    exit 1
}

# warn MSG... - a degradation the operator must know about; repeated in the finish report.
warn() {
    _warn_out=$(_wrap 76 'setup-agent: warning: ' '  ' "$*")
    printf '%s%s\n' "${C_YELLOW:-}${C_BOLD:-}setup-agent: warning:${C_RESET:-}" \
        "${_warn_out#setup-agent: warning:}" >&2
    NOTES="${NOTES:+$NOTES
}- $*"
}

# warn_cmd CMD MSG... - a warning whose remedy is a command, printed on its own line so it can be copied.
warn_cmd() {
    _wc_cmd="$1"
    shift
    warn "$@"
    printf '    %s\n' "$_wc_cmd" >&2
    NOTES="$NOTES
    $_wc_cmd"
}

info() {
    printf '%s\n' "$*"
}

step() {
    printf '\n%s==> %s%s\n' "${C_CYAN:-}${C_BOLD:-}" "$*" "${C_RESET:-}"
}

# --- Prompting

# radar_ask QUESTION DEFAULT - DEFAULT y or n; returns 0 for yes, 1 for no. Call as `if radar_ask ...; then`.
radar_ask() {
    _ask_q="$1"
    if [ "$2" = y ]; then
        _ask_hint="${C_BOLD:-}[Y/n]${C_RESET:-}"
    else
        _ask_hint="${C_BOLD:-}[y/N]${C_RESET:-}"
    fi
    while :; do
        if [ -n "${AGENT_ANSWERS_FILE:-}" ]; then
            AGENT_ANSWER_INDEX=$((AGENT_ANSWER_INDEX + 1))
            _ask_reply=$(sed -n "${AGENT_ANSWER_INDEX}p" "$AGENT_ANSWERS_FILE")
            [ -n "$_ask_reply" ] ||
                die "AGENT_ANSWERS_FILE exhausted at answer $AGENT_ANSWER_INDEX (question: $_ask_q)"
            printf '%s %s %s\n' "$_ask_q" "$_ask_hint" "$_ask_reply"
        else
            printf '%s %s ' "$_ask_q" "$_ask_hint"
            IFS= read -r _ask_reply <"$P_TTY" || die "could not read an answer from $P_TTY"
        fi
        _ask_norm=$(printf '%s' "$_ask_reply" | tr -d '\r' | tr '[:upper:]' '[:lower:]')
        [ -n "$_ask_norm" ] || _ask_norm="$2"
        case "$_ask_norm" in
        y | yes) return 0 ;;
        n | no) return 1 ;;
        esac
        [ -z "${AGENT_ANSWERS_FILE:-}" ] ||
            die "AGENT_ANSWERS_FILE line $AGENT_ANSWER_INDEX is '$_ask_reply', expected y or n"
        printf 'please answer y or n\n'
    done
}

# _next_value - the next AGENT_VALUES_FILE line into ASK_REPLY; an exhausted file answers empty.
_next_value() {
    AGENT_VALUE_INDEX=$((AGENT_VALUE_INDEX + 1))
    ASK_REPLY=$(sed -n "${AGENT_VALUE_INDEX}p" "$AGENT_VALUES_FILE")
}

# radar_ask_value QUESTION [DEFAULT] - free text into ASK_REPLY (a global, not stdout: `$(...)` would run it in a
# subshell and lose the values-file index). Empty answer → DEFAULT. CR is stripped.
radar_ask_value() {
    _av_def="${2:-}"
    if [ -n "$_av_def" ]; then
        _av_q="$1 [$_av_def]"
    else
        _av_q="$1"
    fi
    if [ -n "${AGENT_VALUES_FILE:-}" ]; then
        _next_value
        printf '%s: %s\n' "$_av_q" "$ASK_REPLY"
    elif _tty_ok; then
        printf '%s: ' "$_av_q"
        IFS= read -r ASK_REPLY <"$P_TTY" || ASK_REPLY=""
    else
        ASK_REPLY=""
    fi
    ASK_REPLY=$(printf '%s' "$ASK_REPLY" | tr -d '\r')
    [ -n "$ASK_REPLY" ] || ASK_REPLY="$_av_def"
}

# radar_ask_secret QUESTION - like radar_ask_value, input hidden and never echoed. A missing stty means visible
# input rather than a failed run; the saved terminal settings are restored on every way out, Ctrl-C included.
radar_ask_secret() {
    if [ -n "${AGENT_VALUES_FILE:-}" ]; then
        _next_value
        printf '%s: (hidden)\n' "$1"
    elif ! _tty_ok; then
        ASK_REPLY=""
    elif command -v stty >/dev/null 2>&1; then
        printf '%s (input hidden): ' "$1"
        _as_saved=$(stty -g <"$P_TTY" 2>/dev/null) || _as_saved=""
        trap '[ -z "$_as_saved" ] || stty "$_as_saved" <"$P_TTY" 2>/dev/null; printf "\n"; _on_signal 130' INT
        [ -z "$_as_saved" ] || stty -echo <"$P_TTY" 2>/dev/null || true
        IFS= read -r ASK_REPLY <"$P_TTY" || ASK_REPLY=""
        [ -z "$_as_saved" ] || stty "$_as_saved" <"$P_TTY" 2>/dev/null || true
        trap '_on_signal 130' INT
        printf '\n'
    else
        printf '%s (no stty: input is VISIBLE): ' "$1"
        IFS= read -r ASK_REPLY <"$P_TTY" || ASK_REPLY=""
    fi
    ASK_REPLY=$(printf '%s' "$ASK_REPLY" | tr -d '\r')
}

# _tty_ok - the terminal can actually be opened. `-r` is not enough: /dev/tty is mode 0666 even in a process
# without a controlling terminal, and only the open fails.
_tty_ok() {
    (: <"$P_TTY") 2>/dev/null
}

require_tty() {
    [ -z "${AGENT_ANSWERS_FILE:-}" ] || return 0
    _tty_ok && return 0
    die "no terminal available ($P_TTY cannot be opened), and this script is interactive: there is no" \
        "unattended mode. Run it from a terminal, or template deploy/agent/ from your provisioning system."
}

# --- Arguments

usage() {
    cat <<'EOF'
Usage: setup-agent.sh [options]

Writes a ready-to-start Radar agent deployment for this host and installs nothing:

  Docker (rootful)    <output-dir>/compose.yaml and <output-dir>/.env
  Podman (rootless)   ~/.config/containers/systemd/radar-agent.container (Quadlet)
                      and ~/.config/radar-agent/env

The runtime is detected; when both are usable you are asked. Templates come from
deploy/agent/ at the newest release tag. Nothing is written until you approve the
plan, an existing env file is kept unless --force, nothing starts without --start.

This script is INTERACTIVE and needs a terminal: there is no unattended mode.
Flags replace questions, they do not remove the need for a terminal. The token
is never a flag (it would land in shell history): use --token-file or the
hidden prompt.

Options:
      --hub-url URL        Radar hub, scheme and host only
                           (e.g. https://radar.example.com).
      --token-file PATH    Read the agent token (rda_...) from the first line of PATH.
      --runtime NAME       docker or podman, instead of asking.
      --socket PATH        Docker socket; only /var/run/docker.sock is supported.
      --output-dir DIR     Docker only: where compose.yaml and .env go (default
                           ./radar-agent, or . inside a directory named radar-agent).
      --ref TAG            Release tag to fetch templates from (default: newest).
      --template-dir DIR   Local copy of deploy/agent/; no network at all.
      --force              Replace an existing env file.
      --start              Start the agent after writing (Docker: compose pull and
                           up -d; Podman: systemctl --user daemon-reload and start).
  -h, --help               Print this and exit.
EOF
}

parse_args() {
    HUB_URL="" TOKEN="" TOKEN_FILE="" RUNTIME="" SOCKET="" REF="" TEMPLATE_DIR=""
    OUTPUT_DIR="./radar-agent" OUTPUT_DIR_EXPLICIT=0 FORCE=0 START=0
    while [ "$#" -gt 0 ]; do
        case "$1" in
        --hub-url | --token-file | --runtime | --socket | --output-dir | --ref | --template-dir)
            # Guarded: under `set -u` a value flag in last position would die with the shell's own message.
            [ "$#" -ge 2 ] || die "$1 requires a value"
            case "$1" in
            --hub-url) HUB_URL="$2" ;;
            --token-file) TOKEN_FILE="$2" ;;
            --runtime) RUNTIME="$2" ;;
            --socket) SOCKET="$2" ;;
            --output-dir) OUTPUT_DIR="$2" OUTPUT_DIR_EXPLICIT=1 ;;
            --ref) REF="$2" ;;
            --template-dir) TEMPLATE_DIR="$2" ;;
            esac
            shift
            ;;
        --force) FORCE=1 ;;
        --start) START=1 ;;
        -h | --help)
            usage
            exit 0
            ;;
        *) die "unknown flag: $1 (try --help)" ;;
        esac
        shift
    done

    # Read here, so a typo in the path fails before the first question. The content is never echoed.
    if [ -n "$TOKEN_FILE" ]; then
        [ -f "$TOKEN_FILE" ] || die "--token-file $TOKEN_FILE does not exist"
        [ -r "$TOKEN_FILE" ] || die "--token-file $TOKEN_FILE is not readable"
        TOKEN=$(head -n 1 "$TOKEN_FILE" | tr -d '\r')
        check_token "--token-file $TOKEN_FILE"
    fi
    [ -z "$HUB_URL" ] || normalize_hub_url "$HUB_URL"
    case "$RUNTIME" in
    "" | docker | podman) ;;
    *) die "--runtime must be docker or podman (got '$RUNTIME')" ;;
    esac
    if [ -n "$SOCKET" ] && [ "$SOCKET" != /var/run/docker.sock ]; then
        die "--socket $SOCKET: only /var/run/docker.sock is supported (the compose template binds that path)." \
            "Point /var/run/docker.sock at your daemon's socket, or edit the written compose.yaml by hand."
    fi
    case "$REF" in
    *[!A-Za-z0-9._-]*) die "--ref '$REF' is not a tag name" ;;
    esac
    # Inside a directory already named radar-agent, that directory is the output; --output-dir still wins.
    if [ "$OUTPUT_DIR_EXPLICIT" = 0 ] && [ "${PWD##*/}" = radar-agent ]; then
        OUTPUT_DIR="."
    fi
}

# check_token SOURCE - $TOKEN must be an agent token. The value never appears in a message.
check_token() {
    case "$TOKEN" in
    rda_?*) ;;
    "") die "no agent token from $1. Mint one in Radar (it starts with rda_) and re-run." ;;
    *) die "the agent token from $1 does not start with rda_; agent tokens minted by Radar do." ;;
    esac
}

# normalize_hub_url URL - validate into HUB_URL: http(s), a host, nothing beyond "/", trailing slash dropped.
normalize_hub_url() {
    _nh_v=$(printf '%s' "$1" | tr -d '\r')
    case "$_nh_v" in
    https://*) _nh_rest="${_nh_v#https://}" ;;
    http://*) _nh_rest="${_nh_v#http://}" ;;
    *) die "hub URL '$_nh_v' must start with https:// or http://" ;;
    esac
    _nh_rest="${_nh_rest%/}"
    case "$_nh_rest" in
    "") die "hub URL '$_nh_v' has no host" ;;
    *@*) die "the hub URL must not carry credentials (user@host)" ;;
    */* | *'?'* | *'#'*) die "hub URL '$_nh_v' must be scheme and host only, without a path, query or fragment" ;;
    *[[:space:]]* | *\"* | *\'* | *\\*) die "hub URL '$_nh_v' contains whitespace, a quote or a backslash" ;;
    esac
    HUB_URL="${_nh_v%/}"
}

# --- Paths

# _p PATH - prefix a PROBE path with AGENT_SETUP_ROOT. Never on a path that is written out.
_p() {
    printf '%s%s' "$AGENT_SETUP_ROOT" "$1"
}

init_paths() {
    # Not prefixed: a device, not part of the fixture tree.
    P_TTY="${AGENT_TTY:-/dev/tty}"
    P_OSRELEASE="${AGENT_OSRELEASE_PATH:-$(_p /etc/os-release)}"
    P_HOSTNAME="${AGENT_HOSTNAME_PATH:-$(_p /etc/hostname)}"
    P_SELINUX="${AGENT_SELINUX_PATH:-$(_p /sys/fs/selinux/enforce)}"
    P_UID="${AGENT_UID:-$(id -u)}"
    E_DOCKERSOCK="${SOCKET:-/var/run/docker.sock}"
    P_DOCKERSOCK="${AGENT_DOCKERSOCK_PATH:-$(_p "$E_DOCKERSOCK")}"
    # The rootless socket as Quadlet's %t/podman/podman.sock resolves it.
    E_PODMANSOCK="${XDG_RUNTIME_DIR:-/run/user/$P_UID}/podman/podman.sock"
    P_PODMANSOCK="${AGENT_PODMANSOCK_PATH:-$(_p "$E_PODMANSOCK")}"
}

debug_paths() {
    printf 'setup_root|%s\n' "$AGENT_SETUP_ROOT"
    printf 'tty|%s\n' "$P_TTY"
    printf 'osrelease|%s\n' "$P_OSRELEASE"
    printf 'hostname|%s\n' "$P_HOSTNAME"
    printf 'selinux|%s\n' "$P_SELINUX"
    printf 'dockersock|%s\n' "$P_DOCKERSOCK"
    printf 'podmansock|%s\n' "$P_PODMANSOCK"
    printf 'uid|%s\n' "$P_UID"
}

# --- Probes

check_tools() {
    for _ct_t in awk sed head tr mktemp cat mv id; do
        command -v "$_ct_t" >/dev/null 2>&1 || die "required command '$_ct_t' is missing"
    done
    if [ -z "$TEMPLATE_DIR" ] && [ -z "$(_http_client)" ]; then
        die "neither curl nor wget is available to fetch the templates. Install one, or pass --template-dir" \
            "with a local copy of deploy/agent/."
    fi
}

# read_os_release - prints `id|version_id|id_like|pretty_name`. Parsed with awk, NEVER sourced: the file is
# shell syntax by convention only, and `.` would execute whatever it contains.
read_os_release() {
    awk '
        function unquote(s,   q) {
            q = sprintf("%c", 39)
            sub(/\r$/, "", s)
            if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == q) s = substr(s, 2)
            if (substr(s, length(s), 1) == "\"" || substr(s, length(s), 1) == q) s = substr(s, 1, length(s) - 1)
            gsub(/\|/, " ", s)
            return s
        }
        /^[A-Z_]+=/ {
            eq = index($0, "=")
            key = substr($0, 1, eq - 1)
            val = unquote(substr($0, eq + 1))
            if (key == "ID") id = val
            else if (key == "VERSION_ID") ver = val
            else if (key == "ID_LIKE") like = val
            else if (key == "PRETTY_NAME") pretty = val
        }
        END { printf "%s|%s|%s|%s\n", id, ver, like, pretty }
    ' "$P_OSRELEASE"
}

# probe_os - /etc/os-release and /etc/hostname are bound into the container only when the host has them (non-empty):
# a missing bind source fails container creation, while the agent copes without either file.
probe_os() {
    HOSTNAME_BOUND=0
    [ ! -s "$P_HOSTNAME" ] || HOSTNAME_BOUND=1
    OSRELEASE_BOUND=0
    if [ ! -s "$P_OSRELEASE" ]; then
        info "  host:            unknown (/etc/os-release missing)"
        return 0
    fi
    OSRELEASE_BOUND=1
    _po_rec=$(read_os_release)
    IFS='|' read -r OS_ID OS_VER OS_LIKE OS_PRETTY <<EOF
$_po_rec
EOF
    info "  host:            ${OS_PRETTY:-$OS_ID $OS_VER}"
    case " $OS_ID $OS_LIKE " in
    *" debian "* | *" rhel "* | *" fedora "* | *" centos "*) ;;
    *) warn "this distribution ('$OS_ID') is untested; Radar targets Debian with Docker and RHEL with Podman." ;;
    esac
}

probe_selinux() {
    SELINUX=0
    if [ -r "$P_SELINUX" ]; then
        _ps_v=$(head -n 1 "$P_SELINUX" | tr -d ' \r')
        [ "$_ps_v" != 1 ] || SELINUX=1
    fi
    if [ "$SELINUX" = 1 ]; then
        info "  SELinux:         enforcing (the agent gets label=disable to reach the socket)"
    else
        info "  SELinux:         not enforcing"
    fi
}

# detect_runtime - RUNTIME docker or podman. Docker counts only when `docker info` works for this user; rootless
# Podman only for a non-root caller (rootful Podman is not supported).
detect_runtime() {
    DOCKER_WHY=""
    if ! command -v docker >/dev/null 2>&1; then
        DOCKER_WHY="docker is not on PATH"
    elif [ ! -e "$P_DOCKERSOCK" ]; then
        # -e, not -S: the fixture tree cannot hold a socket.
        DOCKER_WHY="$E_DOCKERSOCK does not exist"
    elif ! docker info >/dev/null 2>&1; then
        DOCKER_WHY="'docker info' failed (daemon down, or this user may not use $E_DOCKERSOCK)"
    fi
    PODMAN_WHY=""
    if ! command -v podman >/dev/null 2>&1; then
        PODMAN_WHY="podman is not on PATH"
    elif [ "$P_UID" = 0 ]; then
        PODMAN_WHY=root
    fi
    _dr_root="Podman as root is not supported: run this script as the user that owns the containers"
    _dr_root="$_dr_root (rootless Podman, Quadlet in ~/.config/containers/systemd)."

    case "$RUNTIME" in
    docker)
        [ -z "$DOCKER_WHY" ] || die "--runtime docker: $DOCKER_WHY."
        ;;
    podman)
        [ "$PODMAN_WHY" != root ] || die "$_dr_root"
        [ -z "$PODMAN_WHY" ] || die "--runtime podman: $PODMAN_WHY."
        ;;
    *)
        if [ -z "$DOCKER_WHY" ] && [ -z "$PODMAN_WHY" ]; then
            while :; do
                radar_ask_value \
                    "Docker and rootless Podman are both usable. Which one should the agent watch? (docker/podman)" \
                    docker
                case "$ASK_REPLY" in
                docker | podman)
                    RUNTIME="$ASK_REPLY"
                    break
                    ;;
                esac
                [ -z "${AGENT_VALUES_FILE:-}" ] || die "runtime answer '$ASK_REPLY' is neither docker nor podman"
                printf 'please answer docker or podman\n'
            done
        elif [ -z "$DOCKER_WHY" ]; then
            RUNTIME=docker
        elif [ -z "$PODMAN_WHY" ]; then
            RUNTIME=podman
        elif [ "$PODMAN_WHY" = root ]; then
            die "no usable Docker ($DOCKER_WHY). $_dr_root"
        else
            die "no container runtime found. Looked for Docker ($DOCKER_WHY) and rootless Podman" \
                "($PODMAN_WHY)."
        fi
        ;;
    esac
    if [ "$RUNTIME" = podman ] && [ -n "$SOCKET" ]; then
        warn "--socket is ignored for Podman: the Quadlet binds the user's socket at %t/podman/podman.sock."
    fi
}

# probe_docker - socket gid for group_add, compose flavour, output paths.
probe_docker() {
    # -L: a symlinked socket path would otherwise answer the link's own group (usually 0).
    _pd_gid=$(stat -L -c %g "$P_DOCKERSOCK" 2>/dev/null) || _pd_gid=""
    case "$_pd_gid" in
    "" | *[!0-9]*) die "could not read the group id of $E_DOCKERSOCK ('stat -L -c %g $E_DOCKERSOCK' failed)." ;;
    esac
    SOCK_GID="$_pd_gid"
    if docker compose version >/dev/null 2>&1; then
        COMPOSE_KIND=v2
    elif command -v docker-compose >/dev/null 2>&1 && docker-compose version >/dev/null 2>&1; then
        COMPOSE_KIND=v1
    else
        COMPOSE_KIND=""
        [ "$START" = 0 ] || die "--start needs docker compose (v2) or docker-compose (v1), and neither works here."
        warn "neither 'docker compose' nor 'docker-compose' works here: install the compose plugin to start the agent."
    fi
    info "  runtime:         Docker, socket $E_DOCKERSOCK (group $SOCK_GID)"
    COMPOSE_FILE="$OUTPUT_DIR/compose.yaml"
    ENV_FILE="$OUTPUT_DIR/.env"
}

compose_cmd() {
    if [ "${COMPOSE_KIND:-}" = v1 ]; then
        printf 'docker-compose'
    else
        printf 'docker compose'
    fi
}

# version_ge VERSION MAJOR MINOR - true when VERSION (x.y[.z][-suffix]) is at least MAJOR.MINOR.
version_ge() {
    _vg_maj="${1%%.*}"
    _vg_min="${1#*.}"
    _vg_min="${_vg_min%%[!0-9]*}"
    case "$_vg_maj$_vg_min" in
    "" | *[!0-9]*) return 1 ;;
    esac
    [ "$_vg_maj" -gt "$2" ] && return 0
    [ "$_vg_maj" -eq "$2" ] && [ "${_vg_min:-0}" -ge "$3" ]
}

# probe_podman - version floor, then the two host settings the Quadlet needs; each a warning with the command to
# run, never run by this script.
probe_podman() {
    _pp_ver=$(podman --version 2>/dev/null) || _pp_ver=""
    _pp_ver="${_pp_ver##* }"
    case "$_pp_ver" in
    [0-9]*.[0-9]*)
        version_ge "$_pp_ver" 4 4 ||
            die "Podman $_pp_ver is too old: Quadlet (systemd units for containers) needs Podman 4.4 or newer."
        ;;
    *) warn "could not read Podman's version; the Quadlet needs Podman 4.4 or newer." ;;
    esac
    PODMAN_VER="$_pp_ver"
    info "  runtime:         rootless Podman $PODMAN_VER, socket $E_PODMANSOCK"
    [ "$OUTPUT_DIR_EXPLICIT" = 0 ] ||
        warn "--output-dir is ignored for Podman: the Quadlet must live in ~/.config/containers/systemd."

    USER_NAME=$(id -un 2>/dev/null) || USER_NAME=""
    [ -n "$USER_NAME" ] || USER_NAME="${USER:-<user>}"
    if ! systemctl --user is-active podman.socket >/dev/null 2>&1; then
        warn_cmd "systemctl --user enable --now podman.socket" \
            "podman.socket is not active for $USER_NAME, so $E_PODMANSOCK the agent reads does not exist. Run:"
    elif [ ! -e "$P_PODMANSOCK" ]; then
        warn "podman.socket is active but $E_PODMANSOCK does not exist."
    fi
    _pp_linger=$(loginctl show-user "$USER_NAME" -p Linger 2>/dev/null) || _pp_linger=""
    if [ "$_pp_linger" != Linger=yes ]; then
        warn_cmd "loginctl enable-linger $USER_NAME" \
            "lingering is off for $USER_NAME: the agent would stop at logout and not start at boot. Run:"
    fi

    # The template reads %h/.config/radar-agent/env: a relocated config home would split unit and env file.
    [ -n "${HOME:-}" ] || die "HOME is not set; the Quadlet and its env file go under ~/.config."
    if [ -n "${XDG_CONFIG_HOME:-}" ] && [ "$XDG_CONFIG_HOME" != "$HOME/.config" ]; then
        die "XDG_CONFIG_HOME is $XDG_CONFIG_HOME, but the Quadlet reads its env file from" \
            "%h/.config/radar-agent/env. Re-run with XDG_CONFIG_HOME unset."
    fi
    _pp_cfg="${XDG_CONFIG_HOME:-$HOME/.config}"
    COMPOSE_FILE="$_pp_cfg/containers/systemd/radar-agent.container"
    ENV_FILE="$_pp_cfg/radar-agent/env"
}

# --- Configuration

# env_file_value FILE KEY - the last assignment of KEY, quotes and CR stripped; empty when absent or unreadable.
env_file_value() {
    [ -r "$1" ] || return 0
    RADAR_KEY="$2" awk '
        BEGIN { k = ENVIRON["RADAR_KEY"] "="; q = sprintf("%c", 39) }
        index($0, k) == 1 { v = substr($0, length(k) + 1) }
        END {
            sub(/\r$/, "", v)
            f = substr(v, 1, 1)
            if (length(v) >= 2 && (f == q || f == "\"") && substr(v, length(v), 1) == f) v = substr(v, 2, length(v) - 2)
            printf "%s", v
        }
    ' "$1"
}

# configure - hub URL and token. An existing env file is kept without --force, so nothing is asked; with --force
# its values are the defaults (blank keeps them).
configure() {
    REUSE_ENV=0
    if [ -e "$ENV_FILE" ] && [ "$FORCE" = 0 ]; then
        REUSE_ENV=1
        info "  env file:        $ENV_FILE exists and is kept (--force replaces it)"
        if [ -n "$HUB_URL" ] || [ -n "$TOKEN_FILE" ]; then
            warn "--hub-url and --token-file are ignored: $ENV_FILE is kept. Pass --force to replace it."
        fi
        return 0
    fi
    _cf_hub=$(env_file_value "$ENV_FILE" AGENT_HUB_URL)
    _cf_tok=$(env_file_value "$ENV_FILE" AGENT_TOKEN)
    if [ -z "$HUB_URL" ]; then
        radar_ask_value "Radar hub URL, scheme and host (e.g. https://radar.example.com)" "$_cf_hub"
        [ -n "$ASK_REPLY" ] || die "the Radar hub URL is required."
        normalize_hub_url "$ASK_REPLY"
    fi
    case "$HUB_URL" in
    http://*) warn "the Radar hub URL is plain http: the agent token travels unencrypted." ;;
    esac
    if [ -z "$TOKEN" ]; then
        if [ -n "$_cf_tok" ]; then
            radar_ask_secret "Agent token from Radar (rda_..., blank keeps the current one)"
            TOKEN="${ASK_REPLY:-$_cf_tok}"
        else
            radar_ask_secret "Agent token from Radar (rda_...)"
            TOKEN="$ASK_REPLY"
        fi
        check_token "the prompt"
    fi
}

# _env_compose NAME VALUE - VALUE as compose's env_file takes it, into _ev_out. `#` would start a comment and `$`
# interpolate, so such a value (or one starting with a quote) is single-quoted; single quotes have no escape.
_env_compose() {
    _env_lines "$1" "$2"
    _ev_out="$2"
    case "$2" in
    *'#'* | *'$'* | \'* | \"*)
        case "$2" in
        *"'"*) die "the value for $1 needs quoting (# or \$ or a leading quote) and contains a single quote:" \
            "not representable in .env." ;;
        esac
        _ev_out="'$2'"
        ;;
    esac
}

# _env_systemd NAME VALUE - VALUE for systemd's EnvironmentFile, written unquoted, so anything systemd would
# unquote or unescape is refused.
_env_systemd() {
    _env_lines "$1" "$2"
    case "$2" in
    *[[:space:]]* | *\"* | *\'* | *\\*)
        die "the value for $1 contains whitespace, a quote or a backslash: not representable in the Podman env file."
        ;;
    esac
    _ev_out="$2"
}

# _env_lines NAME VALUE - a newline or CR cannot be represented. Lines are counted: `*"$(printf '\n')"*` collapses
# to `**`, since command substitution strips the newline.
_env_lines() {
    if [ "$(printf '%s' "$2" | wc -l | tr -d ' ')" != 0 ]; then
        die "the value for $1 contains a newline, which an env file cannot represent."
    fi
    case "$2" in
    *"$(printf '\r')"*) die "the value for $1 contains a carriage return, which an env file cannot represent." ;;
    esac
}

# --- Templates

_http_client() {
    if command -v curl >/dev/null 2>&1; then
        printf 'curl'
    elif command -v wget >/dev/null 2>&1; then
        printf 'wget'
    fi
}

# _http_get URL - body on stdout. Only flags busybox wget shares with GNU wget.
_http_get() {
    case "$(_http_client)" in
    curl) curl -fsSL "$1" 2>/dev/null ;;
    wget) wget -qO- "$1" 2>/dev/null ;;
    *) return 1 ;;
    esac
}

# resolve_ref - REF = the newest release tag unless --ref or --template-dir. Never master: a failed lookup dies.
resolve_ref() {
    [ -z "$TEMPLATE_DIR" ] || return 0
    [ -z "$REF" ] || return 0
    _rr_url="https://api.github.com/repos/trick77/radar/releases/latest"
    _rr_body=$(_http_get "$_rr_url") || _rr_body=""
    _rr_tag=$(printf '%s\n' "$_rr_body" |
        sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
    case "$_rr_tag" in
    "" | *[!A-Za-z0-9._-]*)
        die "could not resolve the newest release tag from $_rr_url. Pass --ref <tag> to pick a release," \
            "or --template-dir <path> with a local copy of deploy/agent/."
        ;;
    esac
    REF="$_rr_tag"
}

# fetch_template NAME - into $SCRATCH_DIR/NAME.
fetch_template() {
    _ft_dest="$SCRATCH_DIR/$1"
    if [ -n "$TEMPLATE_DIR" ]; then
        [ -f "$TEMPLATE_DIR/$1" ] || die "template '$1' not found in --template-dir $TEMPLATE_DIR"
        cat "$TEMPLATE_DIR/$1" >"$_ft_dest" || die "could not copy $TEMPLATE_DIR/$1"
        return 0
    fi
    _ft_url="https://raw.githubusercontent.com/trick77/radar/$REF/deploy/agent/$1"
    if ! _http_get "$_ft_url" >"$_ft_dest" || [ ! -s "$_ft_dest" ]; then
        die "could not download $_ft_url. Pass --ref <tag> to pick another release, or --template-dir <path>" \
            "with a local copy of deploy/agent/."
    fi
}

# render_template IN OUT BLOCKS VALUES - BLOCKS and VALUES are the space-separated keys this script knows for IN.
# A `#__AGENT_<KEY>__` line is replaced whole by $AGENT_BLK_<KEY> (deleted when empty), an inline `__<KEY>__` by
# $AGENT_VAL_<KEY>. Both through ENVIRON, never `awk -v` (escape processing) or sed (a `/` or `&` in a value).
# Any other marker or token is fatal: it is a template from a different version.
render_template() {
    _rt_bad="$SCRATCH_DIR/unknown-markers"
    : >"$_rt_bad"
    _rt_rc=0
    RADAR_BLOCKS="$3" RADAR_VALS="$4" RADAR_BAD="$_rt_bad" awk '
        BEGIN {
            n = split(ENVIRON["RADAR_BLOCKS"], a, " "); for (i = 1; i <= n; i++) kb[a[i]] = 1
            n = split(ENVIRON["RADAR_VALS"], a, " "); for (i = 1; i <= n; i++) kv[a[i]] = 1
            bad = ""
        }
        /^[[:space:]]*#__[A-Z0-9_]+__[[:space:]]*$/ {
            key = $0
            sub(/^[[:space:]]*#__/, "", key)
            sub(/__[[:space:]]*$/, "", key)
            if (substr(key, 1, 6) == "AGENT_" && (substr(key, 7) in kb)) {
                blk = ENVIRON["AGENT_BLK_" substr(key, 7)]
                if (blk != "") print blk
                next
            }
            bad = bad " #__" key "__"
            print
            next
        }
        {
            line = $0
            out = ""
            while (match(line, /__[A-Z][A-Z0-9_]*__/)) {
                key = substr(line, RSTART + 2, RLENGTH - 4)
                if (key in kv) tok = ENVIRON["AGENT_VAL_" key]
                else { tok = substr(line, RSTART, RLENGTH); bad = bad " " tok }
                out = out substr(line, 1, RSTART - 1) tok
                line = substr(line, RSTART + RLENGTH)
            }
            print out line
        }
        END { if (bad != "") { print bad > ENVIRON["RADAR_BAD"]; exit 3 } }
    ' "$1" >"$2" || _rt_rc=$?
    if [ "$_rt_rc" = 3 ]; then
        die "${1##*/} has markers this script does not know ($(cat "$_rt_bad")): the template is newer or" \
            "older than this script; use --ref <tag> to match them."
    fi
    [ "$_rt_rc" = 0 ] || die "could not render ${1##*/}"
}

# _compose_bind PATH - a read-only bind of host PATH to /host/PATH, as a volumes item (indent 6, as the markers).
_compose_bind() {
    printf '      - type: bind\n        source: %s\n        target: /host%s\n        read_only: true' "$1" "$1"
}

# render_outputs - everything rendered or checked in the scratch dir BEFORE the write gate, so a template problem
# dies with nothing written. The scratch dir is removed by _cleanup (installed by install_traps) on every way out.
render_outputs() {
    SCRATCH_DIR=$(umask 077 && mktemp -d "${TMPDIR:-/tmp}/radar-agent.XXXXXX") ||
        die "could not create a temporary directory"
    resolve_ref
    if [ "$RUNTIME" = docker ]; then
        fetch_template compose.yaml.tmpl
        # Indentation fits the markers in compose.yaml.tmpl: security_opt items at 6, service keys at 4.
        AGENT_BLK_GROUP_ADD=$(printf '    group_add:\n      - "%s"' "$SOCK_GID")
        AGENT_BLK_SECURITY_OPT=""
        [ "$SELINUX" = 0 ] || AGENT_BLK_SECURITY_OPT="      - label=disable"
        AGENT_BLK_OSRELEASE="" AGENT_BLK_HOSTNAME=""
        [ "$OSRELEASE_BOUND" = 0 ] || AGENT_BLK_OSRELEASE=$(_compose_bind /etc/os-release)
        [ "$HOSTNAME_BOUND" = 0 ] || AGENT_BLK_HOSTNAME=$(_compose_bind /etc/hostname)
        export AGENT_BLK_GROUP_ADD AGENT_BLK_SECURITY_OPT AGENT_BLK_OSRELEASE AGENT_BLK_HOSTNAME
        render_template "$SCRATCH_DIR/compose.yaml.tmpl" "$SCRATCH_DIR/unit" \
            "GROUP_ADD SECURITY_OPT OSRELEASE HOSTNAME" ""
    else
        fetch_template radar-agent.container.tmpl
        AGENT_BLK_SELINUX=""
        [ "$SELINUX" = 0 ] || AGENT_BLK_SELINUX="SecurityLabelDisable=true"
        AGENT_BLK_OSRELEASE="" AGENT_BLK_HOSTNAME=""
        [ "$OSRELEASE_BOUND" = 0 ] || AGENT_BLK_OSRELEASE="Volume=/etc/os-release:/host/etc/os-release:ro"
        [ "$HOSTNAME_BOUND" = 0 ] || AGENT_BLK_HOSTNAME="Volume=/etc/hostname:/host/etc/hostname:ro"
        export AGENT_BLK_SELINUX AGENT_BLK_OSRELEASE AGENT_BLK_HOSTNAME
        render_template "$SCRATCH_DIR/radar-agent.container.tmpl" "$SCRATCH_DIR/unit" "SELINUX OSRELEASE HOSTNAME" ""
    fi
    [ "$REUSE_ENV" = 0 ] || return 0
    fetch_template env.tmpl
    if [ "$RUNTIME" = docker ]; then
        _env_compose AGENT_HUB_URL "$HUB_URL"
        ENV_VAL_HUB_URL="$_ev_out"
        _env_compose AGENT_TOKEN "$TOKEN"
        ENV_VAL_TOKEN="$_ev_out"
    else
        _env_systemd AGENT_HUB_URL "$HUB_URL"
        ENV_VAL_HUB_URL="$_ev_out"
        _env_systemd AGENT_TOKEN "$TOKEN"
        ENV_VAL_TOKEN="$_ev_out"
    fi
    # Checked here with empty values, rendered for real only after the gate (render_env): before approval no file
    # holds the token, so an abort at the prompt cannot leave one behind.
    AGENT_VAL_HUB_URL="" AGENT_VAL_TOKEN=""
    export AGENT_VAL_HUB_URL AGENT_VAL_TOKEN
    render_template "$SCRATCH_DIR/env.tmpl" /dev/null "" "HUB_URL TOKEN"
    unset AGENT_VAL_HUB_URL AGENT_VAL_TOKEN
}

# render_env - the env file with the token, into the 0700 scratch dir; called only after the write gate.
render_env() {
    AGENT_VAL_HUB_URL="$ENV_VAL_HUB_URL" AGENT_VAL_TOKEN="$ENV_VAL_TOKEN"
    export AGENT_VAL_HUB_URL AGENT_VAL_TOKEN
    (umask 077 && render_template "$SCRATCH_DIR/env.tmpl" "$SCRATCH_DIR/env" "" "HUB_URL TOKEN")
    # Out of the environment again: compose and systemctl, run later, need not inherit the token.
    unset AGENT_VAL_HUB_URL AGENT_VAL_TOKEN
}

# --- Plan, write, start

print_plan() {
    step "Plan"
    if [ "$RUNTIME" = docker ]; then
        info "  runtime:         Docker, socket $E_DOCKERSOCK"
        info "  group_add:       $SOCK_GID (the socket's group)"
        [ "$SELINUX" = 0 ] || info "  security_opt:    label=disable (SELinux enforcing)"
    else
        info "  runtime:         rootless Podman ${PODMAN_VER:-}, socket $E_PODMANSOCK"
        [ "$SELINUX" = 0 ] || info "  SELinux:         SecurityLabelDisable=true (SELinux enforcing)"
    fi
    [ "$OSRELEASE_BOUND" = 1 ] ||
        info "  host OS:         not bound (/etc/os-release missing): the agent reports no host OS"
    [ "$HOSTNAME_BOUND" = 1 ] ||
        info "  host name:       not bound (/etc/hostname missing): the agent reports the container's name"
    if [ -n "$TEMPLATE_DIR" ]; then
        info "  templates:       $TEMPLATE_DIR"
    else
        info "  templates:       deploy/agent at $REF"
    fi
    if [ -e "$COMPOSE_FILE" ]; then
        info "  write:           $COMPOSE_FILE (overwrite)"
    else
        info "  write:           $COMPOSE_FILE"
    fi
    if [ "$REUSE_ENV" = 1 ]; then
        info "  keep:            $ENV_FILE (exists; --force replaces it)"
    elif [ -e "$ENV_FILE" ]; then
        info "  write:           $ENV_FILE (replace, --force; mode 0600)"
    else
        info "  write:           $ENV_FILE (mode 0600)"
    fi
    info ""
}

# _install SRC DEST SECRET - write via a temp file and mv, so a replaced secret file is 0600 too (umask applies to
# new files only) and a failed write leaves the old file intact.
_install() {
    _in_tmp="$2.tmp.$$"
    # Known to _cleanup until the mv, so an abort mid-write leaves no stray copy of the token.
    INSTALL_TMP="$_in_tmp"
    if [ "$3" = 1 ]; then
        (umask 077 && cat "$1" >"$_in_tmp") || die "could not write $2"
    else
        cat "$1" >"$_in_tmp" || die "could not write $2"
    fi
    mv -f "$_in_tmp" "$2" || die "could not write $2"
    INSTALL_TMP=""
    WRITTEN="${WRITTEN:+$WRITTEN
}$2"
}

write_outputs() {
    if [ "$RUNTIME" = docker ]; then
        mkdir -p "$OUTPUT_DIR" || die "could not create $OUTPUT_DIR"
    else
        mkdir -p "${COMPOSE_FILE%/*}" || die "could not create ${COMPOSE_FILE%/*}"
        if [ "$REUSE_ENV" = 0 ] && [ ! -d "${ENV_FILE%/*}" ]; then
            (umask 077 && mkdir -p "${ENV_FILE%/*}") || die "could not create ${ENV_FILE%/*}"
        fi
    fi
    _install "$SCRATCH_DIR/unit" "$COMPOSE_FILE" 0
    if [ "$REUSE_ENV" = 0 ]; then
        render_env
        _install "$SCRATCH_DIR/env" "$ENV_FILE" 1
    fi
}

start_agent() {
    STARTED=0
    [ "$START" = 1 ] || return 0
    step "Start"
    if [ "$RUNTIME" = docker ]; then
        _sa_fail="could not pull the agent image, nothing was started; the files are written."
        if [ "$COMPOSE_KIND" = v1 ]; then
            docker-compose -f "$COMPOSE_FILE" pull || die "$_sa_fail"
            docker-compose -f "$COMPOSE_FILE" up -d || die "docker-compose up -d failed; the files are written."
        else
            docker compose -f "$COMPOSE_FILE" pull || die "$_sa_fail"
            docker compose -f "$COMPOSE_FILE" up -d || die "docker compose up -d failed; the files are written."
        fi
    else
        systemctl --user daemon-reload || die "systemctl --user daemon-reload failed; the files are written."
        systemctl --user start radar-agent.service ||
            die "systemctl --user start radar-agent.service failed; see journalctl --user -u radar-agent.service."
    fi
    STARTED=1
}

print_finish() {
    step "Done"
    info "  Written:"
    while IFS= read -r _pf_f; do
        [ -z "$_pf_f" ] || info "    $_pf_f"
    done <<EOF
$WRITTEN
EOF
    [ "$REUSE_ENV" = 0 ] || info "    (kept $ENV_FILE)"
    if [ -n "$NOTES" ]; then
        info ""
        info "  Warnings:"
        while IFS= read -r _pf_n; do
            info "    $_pf_n"
        done <<EOF
$NOTES
EOF
    fi
    info ""
    if [ "$RUNTIME" = docker ]; then
        _pf_c=$(compose_cmd)
        if [ "$STARTED" = 0 ]; then
            info "  Start it:"
            info "    $_pf_c -f $COMPOSE_FILE pull && $_pf_c -f $COMPOSE_FILE up -d"
        fi
        info "  Test socket access (prints one report, sends nothing):"
        info "    $_pf_c -f $COMPOSE_FILE run --rm radar-agent print"
        info "  Logs:"
        info "    $_pf_c -f $COMPOSE_FILE logs radar-agent"
    else
        if [ "$STARTED" = 0 ]; then
            info "  Start it:"
            info "    systemctl --user daemon-reload && systemctl --user start radar-agent.service"
        fi
        info "  Status and logs:"
        info "    systemctl --user status radar-agent.service"
        info "    journalctl --user -u radar-agent.service -n 20"
    fi
    info "  The agent's first report line in the log says whether the hub accepted the token"
    info "  ('first report accepted by the hub' or 'hub rejected the token')."
}

radar_main() {
    init_state
    install_traps
    init_colors
    parse_args "$@"
    check_tools
    init_paths
    if [ "${AGENT_DEBUG_PATHS:-0}" = 1 ]; then
        debug_paths
        return 0
    fi
    require_tty

    info "Radar agent setup: writes the agent's deployment files, installs nothing."
    step "Host"
    probe_os
    detect_runtime
    probe_selinux
    if [ "$RUNTIME" = docker ]; then
        probe_docker
    else
        probe_podman
    fi

    step "Configure"
    configure
    render_outputs
    print_plan
    if ! radar_ask "Write these files?" y; then
        info ""
        info "  Nothing was written."
        return 0
    fi
    write_outputs
    start_agent
    print_finish
}

[ "${AGENT_SOURCED:-0}" = 1 ] || radar_main "$@"
