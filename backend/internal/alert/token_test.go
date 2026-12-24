package alert

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestToken_roundTrip(t *testing.T) {
	secret := []byte("secret")
	tok := Token(secret, 42)
	if got, ok := Verify(secret, tok); !ok || got != 42 {
		t.Errorf("Verify(%q) = %d, %v", tok, got, ok)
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
		"malformed":          idPart + sig,
		"short signature":    idPart + "." + sig[:10],
		"other secret":       Token([]byte("another"), 42),
	} {
		if id, ok := Verify(secret, bad); ok {
			t.Errorf("%s: %q verified as %d", name, bad, id)
		}
	}
}

func TestListingToken_ownSignature(t *testing.T) {
	secret := []byte("secret")
	tok := ListingToken(secret, 42)
	if got, ok := VerifyListing(secret, tok); !ok || got != 42 {
		t.Errorf("VerifyListing(%q) = %d, %v", tok, got, ok)
	}
	if id, ok := Verify(secret, tok); ok {
		t.Errorf("a listing token verified as finding %d", id)
	}
	if id, ok := VerifyListing(secret, Token(secret, 42)); ok {
		t.Errorf("a finding token verified as listing %d", id)
	}
	if id, ok := VerifyListing([]byte("another"), tok); ok {
		t.Errorf("another secret's token verified as listing %d", id)
	}
}

func TestLoadSecret(t *testing.T) {
	dir := t.TempDir()
	if got, err := LoadSecret("configured", dir); err != nil || string(got) != "configured" {
		t.Fatalf("LoadSecret = %q, %v", got, err)
	}

	data := filepath.Join(dir, "data")
	first, err := LoadSecret("", data)
	if err != nil || len(first) != 32 {
		t.Fatalf("LoadSecret = %d bytes, %v", len(first), err)
	}
	fi, err := os.Stat(filepath.Join(data, secretFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file = %v, %v", fi, err)
	}
	if second, err := LoadSecret("", data); err != nil || !bytes.Equal(first, second) {
		t.Error("second load made a new secret")
	}

	// A corrupt key file fails without echoing its content.
	if err := os.WriteFile(filepath.Join(data, secretFile), []byte("not hex, and secret-ish\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSecret("", data); err == nil || strings.Contains(err.Error(), "secret-ish") {
		t.Errorf("corrupt key: %v", err)
	}
}
