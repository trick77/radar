package alert

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// sigLen is the length of a token's signature part: 22 base64url characters, 132 bits of the HMAC.
const sigLen = 22

// secretFile is the mute secret's file in the data dir when BACKEND_MUTE_SECRET is not set.
const secretFile = "mute.key"

// sign is the signature part of a mute token.
func sign(secret []byte, findingID int64) string {
	m := hmac.New(sha256.New, secret)
	_, _ = m.Write([]byte("mute:" + strconv.FormatInt(findingID, 10)))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))[:sigLen]
}

// Token signs a finding id for a mute link: the id in base 36, a dot and the first 22 characters of the base64url
// HMAC-SHA256 of "mute:<decimal id>".
func Token(secret []byte, findingID int64) string {
	return strconv.FormatInt(findingID, 36) + "." + sign(secret, findingID)
}

// Verify returns the finding id a token signs; ok is false for a token not made by Token with secret. Only the
// canonical spelling of the id is accepted, so one finding has one token.
func Verify(secret []byte, token string) (findingID int64, ok bool) {
	idPart, sig, found := strings.Cut(token, ".")
	if !found || len(sig) != sigLen {
		return 0, false
	}
	id, err := strconv.ParseInt(idPart, 36, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 36) != idPart {
		return 0, false
	}
	if !hmac.Equal([]byte(sig), []byte(sign(secret, id))) {
		return 0, false
	}
	return id, true
}

// LoadSecret returns the configured secret, or, when it is empty, the one in <dataDir>/mute.key: 32 random bytes in
// hex, created with mode 0600 on first use. Errors name the file, never its content.
func LoadSecret(configured, dataDir string) ([]byte, error) {
	if configured != "" {
		return []byte(configured), nil
	}
	path := filepath.Join(dataDir, secretFile)
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the path is the operator's data dir
	if errors.Is(err, fs.ErrNotExist) {
		return createSecret(path)
	}
	if err != nil {
		return nil, fmt.Errorf("mute secret: %w", err)
	}
	secret, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(secret) < 16 {
		return nil, fmt.Errorf("mute secret: %s does not hold a hex key of at least 16 bytes", path)
	}
	return secret, nil
}

// createSecret writes a new random secret to path; a file that appeared meanwhile is an error, not overwritten.
func createSecret(path string) ([]byte, error) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret) // crypto/rand.Read never fails
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("mute secret: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the operator's data dir
	if err != nil {
		return nil, fmt.Errorf("mute secret: %w", err)
	}
	if _, err := f.WriteString(hex.EncodeToString(secret) + "\n"); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("mute secret: write %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("mute secret: write %s: %w", path, err)
	}
	return secret, nil
}
