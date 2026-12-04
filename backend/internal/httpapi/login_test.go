package httpapi

import (
	"io"
	"io/fs"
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
	for _, path := range []string{"/", "/nonexistent", "/products/litellm"} {
		rec := page(fx.h, path)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
			t.Errorf("%s signed out = %d %q, want 303 /login", path, rec.Code, rec.Header().Get("Location"))
		}
	}
	// A deep link with a credential is the shell, so a reload comes back as the app.
	if rec := fx.do(http.MethodGet, "/hosts/web1", nil); rec.Code != http.StatusOK {
		t.Errorf("/hosts/web1 with a credential = %d, want 200", rec.Code)
	}
	if rec := fx.do(http.MethodGet, "/api/v1/bogus", nil); rec.Code != http.StatusNotFound {
		t.Errorf("/api/v1/bogus = %d, want 404", rec.Code)
	}
	// The container healthcheck has no token.
	if rec := page(fx.h, "/healthz"); rec.Code != http.StatusOK {
		t.Errorf("/healthz signed out = %d, want 200", rec.Code)
	}
	for _, path := range []string{"/login", "/login-cover.webp"} {
		if rec := page(fx.h, path); rec.Code == http.StatusSeeOther {
			t.Errorf("%s is gated: a signed-out browser must reach it", path)
		}
	}
}

func TestAuth_apiNeedsACredential(t *testing.T) {
	fx := newFixture(t)
	token := alert.Token(secret, fx.f1.ID)
	for _, path := range []string{"/api/v1/overview", "/api/v1/version", "/api/v1/me", "/api/v1/mute/" + token,
		"/api/v1/events"} {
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

// The agent authenticates by its host token alone, never by a browser session.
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
	// An already valid session skips the form.
	if got := page(fx.h, "/login", session); got.Code != http.StatusSeeOther || got.Header().Get("Location") != "/" {
		t.Errorf("/login signed in = %d %q, want 303 /", got.Code, got.Header().Get("Location"))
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

func TestLogin_pageWorksUnderTheCSP(t *testing.T) {
	fx := newFixture(t)
	rec := page(fx.h, "/login")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("/login = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Error("login page without CSP")
	}
	body := rec.Body.String()
	if strings.Contains(body, "<script") {
		t.Error("login page carries a script; the CSP blocks inline scripts")
	}
	for _, want := range []string{"Radar", "Vulnerability watchlist for self-hosted services.", "BACKEND_ADMIN_TOKEN",
		"not a host agent", `action="/login"`, `rel="icon" href="data:,"`} {
		if !strings.Contains(body, want) {
			t.Errorf("login page lacks %q", want)
		}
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
	// The browser's favicon request on the sign-in page: redirected too, but the remembered page stays.
	icon := visit(fx.h, "/favicon.ico", "Sec-Fetch-Mode", "no-cors", "Accept", "image/*")
	if icon.Code != http.StatusSeeOther {
		t.Errorf("/favicon.ico signed out = %d, want 303", icon.Code)
	}
	if c := cookie(icon, "radar_next"); c != nil {
		t.Errorf("/favicon.ico set radar_next = %q", c.Value)
	}
	// Without Sec-Fetch-Mode only a request asking for HTML is a page load.
	if c := cookie(visit(fx.h, "/favicon.ico", "Accept", "image/*"), "radar_next"); c != nil {
		t.Errorf("image request without Sec-Fetch-Mode set radar_next = %q", c.Value)
	}
	if c := cookie(visit(fx.h, "/m/abc", "Accept", "text/html,application/xhtml+xml"), "radar_next"); c == nil {
		t.Error("navigation without Sec-Fetch-Mode set no radar_next")
	}
	if c := cookie(visit(fx.h, "/m/abc"), "radar_next"); c != nil {
		t.Error("request with neither header set radar_next")
	}
	login := form(fx.h, "/login", url.Values{"token": {adminToken}}, next)
	if login.Code != http.StatusSeeOther || login.Header().Get("Location") != "/m/abc" {
		t.Errorf("login = %d %q, want 303 /m/abc", login.Code, login.Header().Get("Location"))
	}
	if c := cookie(login, "radar_next"); c == nil || c.MaxAge >= 0 {
		t.Error("radar_next was not cleared")
	}
	for _, evil := range []string{"//evil.example", "https://evil.example/x", "/\\evil.example"} {
		forged := &http.Cookie{Name: "radar_next", Value: url.QueryEscape(evil)}
		got := form(fx.h, "/login", url.Values{"token": {adminToken}}, forged)
		if got.Header().Get("Location") != "/" {
			t.Errorf("next %q: Location = %q, want /", evil, got.Header().Get("Location"))
		}
	}
}

// The cover is optional: served when assets/ holds it, else 404 and the page shows its background colour.
func TestLogin_cover(t *testing.T) {
	h := NewLoginHandler("token", nil)
	rec := page(h, "/login-cover.webp")
	if _, err := fs.Stat(loginFS, coverPath); err != nil {
		if rec.Code != http.StatusNotFound {
			t.Errorf("no cover embedded: status = %d, want 404", rec.Code)
		}
		return
	}
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/webp" {
		t.Fatalf("cover = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	body := rec.Body.Bytes()
	if len(body) < 12 || string(body[:4]) != "RIFF" || string(body[8:12]) != "WEBP" {
		t.Errorf("body is not webp (%d bytes)", len(body))
	}
}

// A body that does not parse as a form is the caller's fault: the page again with a 400.
func TestLogin_unparseableForm(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("token=%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	NewLoginHandler("token", nil).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Errorf("status = %d %q, want 400 and the page", rec.Code, rec.Header().Get("Content-Type"))
	}
}

// The unauthenticated form is capped: just over the cap is a 413 with the page, before the token is looked at.
func TestLogin_oversizedForm(t *testing.T) {
	srv := httptest.NewServer(NewLoginHandler("token", nil))
	t.Cleanup(srv.Close)
	post := func(token string) *http.Response {
		resp, err := http.PostForm(srv.URL+"/login", url.Values{"token": {token}})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp
	}
	if resp := post("hunter2"); resp.StatusCode != http.StatusUnauthorized || resp.Close {
		t.Errorf("normal post = %d close %v, want 401 and the connection kept", resp.StatusCode, resp.Close)
	}
	resp := post(strings.Repeat("a", MaxLoginBodyBytesForTest))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", resp.StatusCode)
	}
	if !resp.Close {
		t.Error("the connection stays open after an oversized form")
	}
}

// The longest admin token config.Load accepts still signs in when every byte url-encodes to %XX.
func TestLogin_longestTokenFullyEncoded(t *testing.T) {
	token := strings.Repeat("/", config.MaxAdminTokenBytes)
	if rec := form(NewLoginHandler(token, nil), "/login", url.Values{"token": {token}}); rec.Code != http.StatusSeeOther {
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
		{"/logout", "cross-site", http.StatusForbidden},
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
