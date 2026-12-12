package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/trick77/radar/internal/httpapi"
)

// Signing, expiry and tamper checks are kit/auth's and tested there; these pin what Radar configures on top: the
// identity carried and the cookie's attributes.

func TestSessionCarriesTheUser(t *testing.T) {
	for _, user := range []string{"", "jan"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(httpapi.NewSessionCookieForTest("token", user))
		if got, ok := httpapi.SessionUserForTest("token", req); !ok || got != user {
			t.Errorf("user, ok = %q, %v; want %q", got, ok, user)
		}
	}
}

func TestSessionCookieAttributes(t *testing.T) {
	c := httpapi.NewSessionCookieForTest("s3cret", "")
	// Lax, not Strict: a browser withholds a Strict cookie on the navigation out of the OIDC callback.
	if c.Name != "radar_session" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie = %+v, want radar_session, HttpOnly, Secure, Lax", c)
	}
}
