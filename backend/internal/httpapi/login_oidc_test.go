package httpapi_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/trick77/radar/internal/httpapi"
)

// noRedirect keeps the 3xx so its Location and Set-Cookie can be asserted.
func noRedirect(t *testing.T) *http.Client {
	t.Helper()
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// A server without a provider should look like it has no such endpoint, not like it has a broken one.
func TestOIDCRoutesAre404WhenSignInIsNotConfigured(t *testing.T) {
	srv := httptest.NewServer(httpapi.NewLoginHandler("token", nil))
	t.Cleanup(srv.Close)
	for _, path := range []string{"/auth/login", "/auth/callback", "/auth/callback?code=x&state=y"} {
		resp, err := noRedirect(t).Get(srv.URL + path)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", path, resp.StatusCode)
		}
		for _, c := range resp.Cookies() {
			if c.Name == "radar_session" && c.Value != "" {
				t.Errorf("%s minted a session", path)
			}
		}
	}
}

func TestLoginPageOffersOnlyTheTokenFormWhenSignInIsOff(t *testing.T) {
	srv := httptest.NewServer(httpapi.NewLoginHandler("token", nil))
	t.Cleanup(srv.Close)
	resp, err := noRedirect(t).Get(srv.URL + "/login")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	body := string(raw)
	if strings.Contains(body, "/auth/login") {
		t.Error("login page offers sign-in with no provider configured")
	}
	if !strings.Contains(body, `name="token"`) {
		t.Error("login page must always offer the admin token form")
	}
	if !strings.Contains(body, "BACKEND_ADMIN_TOKEN") || !strings.Contains(body, "Radar") {
		t.Error("login page lacks its brand or the token note")
	}
}
