package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/trick77/radar/internal/httpapi"
)

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
}

// serveAdmin runs one request through RequireAdmin("s3cret") over okHandler.
func serveAdmin(redirect bool, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	httpapi.RequireAdmin("s3cret", redirect, okHandler()).ServeHTTP(rec, req)
	return rec
}

func TestRequireAdminRejectsAMissingCredential(t *testing.T) {
	if rec := serveAdmin(false, httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil)); rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

// The fail-open case: an empty configured token would otherwise match the empty bearer of a request that sent none.
func TestRequireAdminWithNoConfiguredTokenDeniesEverything(t *testing.T) {
	h := httpapi.RequireAdmin("", false, okHandler())
	for _, header := range []string{"", "Bearer ", "Bearer anything"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		req.AddCookie(httpapi.NewSessionCookieForTest("", ""))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("Authorization %q: status = %d, want 401", header, rec.Code)
		}
	}
}

// A bare `Authorization: <token>` without "Bearer " is no credential.
func TestRequireAdminRejectsATokenWithNoBearerPrefix(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil)
	req.Header.Set("Authorization", "s3cret")
	if rec := serveAdmin(false, req); rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestRequireAdminRejectsAWrongBearer(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	if rec := serveAdmin(false, req); rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestRequireAdminAcceptsTheRightBearer(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	if rec := serveAdmin(false, req); rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
}

func TestRequireAdminAcceptsAValidSessionCookie(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil)
	req.AddCookie(httpapi.NewSessionCookieForTest("s3cret", ""))
	if rec := serveAdmin(false, req); rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 with a valid session", rec.Code)
	}
}

func TestRequireAdminRejectsASessionCookieFromAnotherToken(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil)
	req.AddCookie(httpapi.NewSessionCookieForTest("old-token", ""))
	if rec := serveAdmin(false, req); rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

// A browser handed a bare 401 on a page would see a dead end; it goes to the sign-in page and remembers where it
// was headed.
func TestRequireAdminRedirectsAPageRequestToLogin(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/m/abc?x=1", nil)
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	rec := serveAdmin(true, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/login" {
		t.Errorf("Location = %q, want /login", got)
	}
	var next *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "radar_next" {
			next = c
		}
	}
	if next == nil {
		t.Fatal("no radar_next cookie")
	}
	if v, _ := url.QueryUnescape(next.Value); v != "/m/abc?x=1" {
		t.Errorf("radar_next = %q, want /m/abc?x=1", v)
	}
	if !next.HttpOnly || !next.Secure || next.SameSite != http.SameSiteLaxMode || next.Path != "/" ||
		next.MaxAge != 600 {
		t.Errorf("radar_next attributes = %+v", next)
	}
}

// Only a GET is a page to come back to.
func TestRequireAdminRemembersOnlyAGet(t *testing.T) {
	rec := serveAdmin(true, httptest.NewRequest(http.MethodPost, "/x", nil))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Errorf("cookies = %v, want none", rec.Result().Cookies())
	}
}

// A rejection must not be cached: the next request may carry a valid credential.
func TestRequireAdminMarksRejectionsNoStore(t *testing.T) {
	for _, redirect := range []bool{false, true} {
		rec := serveAdmin(redirect, httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil))
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("redirect %v: Cache-Control = %q, want no-store", redirect, got)
		}
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/m/abc":                 "/m/abc",
		"/findings?level=now":    "/findings?level=now",
		"/":                      "/",
		"":                       "/",
		"m/abc":                  "/",
		"//evil.example":         "/",
		"//evil.example/x":       "/",
		"/\\evil.example":        "/",
		"https://evil.example/x": "/",
		"javascript:alert(1)":    "/",
		"/\t/evil.example":       "/",
		"/\n/evil.example":       "/",
	} {
		if got := httpapi.SafeNextForTest(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}
