package collect

import (
	"bufio"
	"io"
	"os"
	"strings"
)

// maxOSRelease caps the os-release bytes read; the real file is well under 1 KiB.
const maxOSRelease = 64 << 10

// OSRelease reads ID and VERSION_ID from an os-release file. It parses KEY=VALUE lines and strips quotes; the file is
// never executed or sourced. Any error gives "" for both.
func OSRelease(path string) (id, version string) {
	f, err := os.Open(path) //nolint:gosec // G304: the path is the operator's configuration
	if err != nil {
		return "", ""
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(io.LimitReader(f, maxOSRelease))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "ID":
			id = unquote(val)
		case "VERSION_ID":
			version = unquote(val)
		}
	}
	if sc.Err() != nil {
		return "", ""
	}
	return id, version
}

// maxHostname caps the hostname file bytes read; a hostname is at most 253.
const maxHostname = 4 << 10

// Hostname is the first line of a hostname file (the host's /etc/hostname mounted into the container), trimmed; ""
// when the file is missing, unreadable or empty.
func Hostname(path string) string {
	f, err := os.Open(path) //nolint:gosec // G304: the path is the operator's configuration
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxHostname))
	if err != nil {
		return ""
	}
	line, _, _ := strings.Cut(string(b), "\n")
	return strings.TrimSpace(line)
}

// unquote strips one pair of matching single or double quotes.
func unquote(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		v = v[1 : len(v)-1]
	}
	return v
}
