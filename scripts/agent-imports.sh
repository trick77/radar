#!/bin/sh
# Server and agent share one go.mod, so nothing in the compiler stops an agent package from importing the store or
# the watchlist: it would link sqlite and yaml into the agent image and every build would stay green.
#
# Fails closed: an allowlist, not a denylist, and every step is a plain assignment set -e checks (no pipe), so a
# failing `go list` (a renamed cmd/ path) or awk aborts instead of an empty list passing. `go list -deps` reports the
# binary's imports, not test-only ones.
set -eu
cd "$(dirname "$0")/.."
deps="$(go -C backend list -deps ./cmd/radar-agent)"
bad="$(awk -v m=github.com/trick77/radar '
	/ncruces|go\.yaml\.in|github\.com\/trick77\/toolkit/ { print; next }
	$0 != m && index($0, m "/") != 1 { next }
	$0 == m "/internal/agentwire" { next }
	$0 == m "/cmd/radar-agent" || index($0, m "/cmd/radar-agent/") == 1 { next }
	$0 == m "/internal/agent" || index($0, m "/internal/agent/") == 1 { next }
	{ print }
' <<EOF
$deps
EOF
)"
if [ -n "$bad" ]; then
	echo "agent imports: the agent binary may import only internal/agent and internal/agentwire of this module," >&2
	echo "and nothing of ncruces, go.yaml.in or trick77/toolkit:" >&2
	printf '%s\n' "$bad" >&2
	exit 1
fi
