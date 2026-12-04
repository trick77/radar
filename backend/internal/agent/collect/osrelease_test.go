package collect

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOSRelease(t *testing.T) {
	id, ver := OSRelease(filepath.Join("testdata", "os-release"))
	if id != "debian" || ver != "12" {
		t.Errorf("OSRelease = %q, %q, want debian, 12", id, ver)
	}
}

func TestOSRelease_missing(t *testing.T) {
	id, ver := OSRelease(filepath.Join(t.TempDir(), "nope"))
	if id != "" || ver != "" {
		t.Errorf("OSRelease = %q, %q, want empty", id, ver)
	}
}

func TestHostname(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hostname")
	if err := os.WriteFile(p, []byte("  web-01 \nsecond\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := Hostname(p); got != "web-01" {
		t.Errorf("Hostname = %q, want web-01", got)
	}
	if got := Hostname(filepath.Join(t.TempDir(), "nope")); got != "" {
		t.Errorf("Hostname(missing) = %q, want empty", got)
	}
}

// A shell-looking value stays text: the file is parsed, never sourced.
func TestOSRelease_noExpansion(t *testing.T) {
	p := filepath.Join(t.TempDir(), "os-release")
	if err := os.WriteFile(p, []byte("ID='alpine'\nVERSION_ID=$(touch /tmp/x)\nbroken line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	id, ver := OSRelease(p)
	if id != "alpine" || ver != "$(touch /tmp/x)" {
		t.Errorf("OSRelease = %q, %q", id, ver)
	}
}
