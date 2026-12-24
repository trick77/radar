package httpapi

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/trick77/radar/internal/alert"
	"github.com/trick77/radar/internal/config"
)

// form posts values to path on h, with extra cookies and no credential.
func form(h http.Handler, path string, values url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// page asks h for path with cookies and no other credential.
func page(h http.Handler, path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "127.0.0.1:40000"
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// cookie is the response's cookie called name, nil without one.
func cookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestAuth_routing(t *testing.T) {
	fx := newFixture(t)
	if rec := page(fx.h, "/products/litellm"); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Errorf("signed out = %d %q, want 303 /login", rec.Code, rec.Header().Get("Location"))
	}
	// The container healthcheck has no token; the sign-in page must be reachable signed out.
	for _, path := range []string{"/healthz", "/login"} {
		if rec := page(fx.h, path); rec.Code != http.StatusOK {
			t.Errorf("%s signed out = %d, want 200", path, rec.Code)
		}
	}
}

func TestAuth_apiNeedsACredential(t *testing.T) {
	fx := newFixture(t)
	token := alert.Token(secret, fx.f1.ID)
	for _, path := range []string{"/api/v1/overview", "/api/v1/mute/" + token} {
		rec := fx.anon(http.MethodGet, path, nil)
		wantError(t, rec, http.StatusUnauthorized, "unauthorized")
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: 401 is cacheable", path)
		}
	}
	wantError(t, fx.anon(http.MethodPost, "/api/v1/mute/"+token, map[string]string{"action": "mute"}),
		http.StatusUnauthorized, "unauthorized")
	var st MuteState
	fx.getJSON(t, "/api/v1/mute/"+token, &st)
	if st.Muted {
		t.Error("an unauthenticated POST muted the finding")
	}
	// A session reaches the API as the Bearer does.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	req.AddCookie(NewSessionCookieForTest(adminToken, ""))
	rec := httptest.NewRecorder()
	fx.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("overview with a session = %d, want 200", rec.Code)
	}
}

// The agent authenticates by its host token alone, never by the admin credential.
func TestAuth_agentReportStaysOutside(t *testing.T) {
	fx := newFixture(t)
	if rec := fx.post("Bearer "+hostToken, "", agentReport("1.99.0")); rec.Code != http.StatusNoContent {
		t.Errorf("report with the host token = %d %s, want 204", rec.Code, rec.Body.String())
	}
	if rec := fx.post("Bearer "+adminToken, "", agentReport("1.99.0")); rec.Code != http.StatusUnauthorized {
		t.Errorf("report with the admin token = %d, want 401", rec.Code)
	}
}

func TestLogin_tokenSetsASession(t *testing.T) {
	fx := newFixture(t)
	rec := form(fx.h, "/login", url.Values{"token": {adminToken}})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("login = %d %q, want 303 /", rec.Code, rec.Header().Get("Location"))
	}
	session := cookie(rec, "radar_session")
	if session == nil {
		t.Fatal("no session cookie")
	}
	if got := page(fx.h, "/", session); got.Code != http.StatusOK {
		t.Errorf("/ with the session = %d, want 200", got.Code)
	}
}

func TestLogin_wrongTokenIsNotEchoed(t *testing.T) {
	fx := newFixture(t)
	rec := form(fx.h, "/login", url.Values{"token": {"hunter2"}})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "hunter2") {
		t.Error("the login page echoed the submitted token")
	}
	if cookie(rec, "radar_session") != nil {
		t.Error("a wrong token minted a session")
	}
}

// The access log and the login line name the same client: the peer without a trusted proxy, whatever the caller wrote
// into X-Forwarded-For, else the address the proxy appended.
func TestLogin_logsTheClientAddress(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	const forged, client, peer = "198.51.100.9", "203.0.113.7", "192.0.2.1"
	for proxies, want := range []string{peer, client} {
		var buf bytes.Buffer
		log := slog.New(slog.NewTextHandler(&buf, nil))
		slog.SetDefault(log) // the login handler logs there
		h := New(Deps{Log: log, AdminToken: adminToken, Dist: built, TrustedProxies: proxies})
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("token=wrong"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Forwarded-For", forged+", "+client)
		req.RemoteAddr = peer + ":1234"
		h.ServeHTTP(httptest.NewRecorder(), req)

		if got := strings.Count(buf.String(), "ip="+want+" ") + strings.Count(buf.String(), "ip="+want+"\n"); got != 2 {
			t.Errorf("%d proxies: %d lines with ip=%s, want the login and the access line:\n%s", proxies, got, want, buf.String())
		}
	}
}

// The CSP blocks inline scripts: the page must work without one.
func TestLogin_pageWorksUnderTheCSP(t *testing.T) {
	fx := newFixture(t)
	rec := page(fx.h, "/login")
	if rec.Header().Get("Content-Security-Policy") == "" || strings.Contains(rec.Body.String(), "<script") {
		t.Error("login page without CSP or with a script")
	}
}

// visit asks h for path signed out with the given headers (name, value pairs).
func visit(h http.Handler, path string, headers ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// The return path: a mute link opened signed out comes back to the mute page after sign-in, the sign-in page's own
// sub-requests leave it alone, and a forged cookie cannot send the browser off the host.
func TestLogin_returnPath(t *testing.T) {
	fx := newFixture(t)
	rec := visit(fx.h, "/m/abc", "Sec-Fetch-Mode", "navigate", "Accept", "text/html")
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("/m/abc signed out = %d %q, want 303 /login", rec.Code, rec.Header().Get("Location"))
	}
	next := cookie(rec, "radar_next")
	if next == nil {
		t.Fatal("no radar_next cookie")
	}
	// The browser's favicon request on the sign-in page: the remembered page stays.
	if c := cookie(visit(fx.h, "/favicon.ico", "Sec-Fetch-Mode", "no-cors", "Accept", "image/*"), "radar_next"); c != nil {
		t.Errorf("/favicon.ico set radar_next = %q", c.Value)
	}
	login := form(fx.h, "/login", url.Values{"token": {adminToken}}, next)
	if login.Code != http.StatusSeeOther || login.Header().Get("Location") != "/m/abc" {
		t.Errorf("login = %d %q, want 303 /m/abc", login.Code, login.Header().Get("Location"))
	}
	if c := cookie(login, "radar_next"); c == nil || c.MaxAge >= 0 {
		t.Error("radar_next was not cleared")
	}
	forged := &http.Cookie{Name: "radar_next", Value: url.QueryEscape("//evil.example")}
	if got := form(fx.h, "/login", url.Values{"token": {adminToken}}, forged); got.Header().Get("Location") != "/" {
		t.Errorf("forged next: Location = %q, want /", got.Header().Get("Location"))
	}
}

// The longest admin token config.Load accepts still signs in when every byte url-encodes to %XX.
func TestLogin_longestTokenFullyEncoded(t *testing.T) {
	token := strings.Repeat("/", config.MaxAdminTokenBytes)
	if rec := form(NewLoginHandler(token, nil, 0), "/login", url.Values{"token": {token}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
}

// A form on a sibling subdomain must not sign the admin out, or sign a browser in with the attacker's token.
func TestLogin_crossOriginPostsRefused(t *testing.T) {
	fx := newFixture(t)
	for _, tc := range []struct {
		path, site string
		want       int
	}{
		{"/logout", "same-site", http.StatusForbidden},
		{"/login", "cross-site", http.StatusForbidden},
		{"/logout", "same-origin", http.StatusSeeOther},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(url.Values{"token": {adminToken}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", tc.site)
		rec := httptest.NewRecorder()
		fx.h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("POST %s from %s = %d, want %d", tc.path, tc.site, rec.Code, tc.want)
		}
	}
}

func TestLogout_clearsTheSession(t *testing.T) {
	fx := newFixture(t)
	rec := form(fx.h, "/logout", url.Values{}, NewSessionCookieForTest(adminToken, ""))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("logout = %d %q, want 303 /login", rec.Code, rec.Header().Get("Location"))
	}
	if c := cookie(rec, "radar_session"); c == nil || c.MaxAge >= 0 {
		t.Error("session cookie not cleared")
	}
}
