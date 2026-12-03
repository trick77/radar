package alert

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestToken_roundTrip(t *testing.T) {
	secret := []byte("secret")
	for _, id := range []int64{1, 42, 1 << 40} {
		tok := Token(secret, id)
		idPart, sig, _ := strings.Cut(tok, ".")
		if idPart != strconv.FormatInt(id, 36) || len(sig) != sigLen {
			t.Errorf("Token(%d) = %q", id, tok)
		}
		if got, ok := Verify(secret, tok); !ok || got != id {
			t.Errorf("Verify(Token(%d)) = %d, %v", id, got, ok)
		}
	}
}

func TestVerify_rejects(t *testing.T) {
	secret := []byte("secret")
	tok := Token(secret, 42)
	idPart, sig, _ := strings.Cut(tok, ".")
	flipped := []byte(sig)
	flipped[0] ^= 1
	for name, bad := range map[string]string{
		"tampered signature": idPart + "." + string(flipped),
		"other id":           "1b." + sig,
		"non-canonical id":   "0" + idPart + "." + sig,
		"upper-case id":      strings.ToUpper(idPart) + "x." + sig,
		"no dot":             idPart + sig,
		"short signature":    idPart + "." + sig[:10],
		"zero id":            "0." + sig,
		"negative id":        "-" + idPart + "." + sig,
		"garbage id":         "!!." + sig,
		"empty":              "",
		"other secret":       Token([]byte("another"), 42),
	} {
		if id, ok := Verify(secret, bad); ok {
			t.Errorf("%s: %q verified as %d", name, bad, id)
		}
	}
}

func TestLoadSecret_configured(t *testing.T) {
	dir := t.TempDir()
	got, err := LoadSecret("configured", dir)
	if err != nil || string(got) != "configured" {
		t.Fatalf("LoadSecret = %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, secretFile)); !os.IsNotExist(err) {
		t.Error("a key file was written although a secret is configured")
	}
}

func TestLoadSecret_createsOnceAndReuses(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	first, err := LoadSecret("", dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 32 {
		t.Errorf("secret has %d bytes", len(first))
	}
	fi, err := os.Stat(filepath.Join(dir, secretFile))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", fi.Mode().Perm())
	}
	second, err := LoadSecret("", dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Error("second load made a new secret")
	}
}

func TestLoadSecret_faults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, secretFile)
	if err := os.WriteFile(path, []byte("not hex, and secret-ish\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadSecret("", dir)
	if err == nil || strings.Contains(err.Error(), "secret-ish") {
		t.Errorf("corrupt key: %v", err)
	}

	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSecret("", filepath.Join(blocker, "data")); err == nil {
		t.Error("created a key below a regular file")
	}

	unreadable := t.TempDir()
	if err := os.Mkdir(filepath.Join(unreadable, secretFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSecret("", unreadable); err == nil {
		t.Error("read a directory as the key")
	}
}
