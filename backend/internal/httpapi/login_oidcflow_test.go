package httpapi_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	kitauth "github.com/trick77/ship/kit/auth"

	"github.com/trick77/radar/internal/httpapi"
)

// stubProvider is a minimal but genuine OpenID provider: real RSA signature, real JWKS, real discovery, so the
// handler is pinned against tokens that actually verify.
type stubProvider struct {
	server *httptest.Server
	nonce  func() string
}

func newStubProvider(t *testing.T, clientID string) *stubProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	p := &stubProvider{nonce: func() string { return "" }}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                p.server.URL,
			"authorization_endpoint":                p.server.URL + "/authorize",
			"token_endpoint":                        p.server.URL + "/token",
			"jwks_uri":                              p.server.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: key.Public(), KeyID: "k", Algorithm: "RS256", Use: "sig",
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k"))
		raw, _ := jwt.Signed(signer).Claims(jwt.Claims{
			Issuer:   p.server.URL,
			Subject:  "subject-1",
			Audience: jwt.Audience{clientID},
			Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt: jwt.NewNumericDate(time.Now()),
		}).Claims(map[string]any{"nonce": p.nonce(), "preferred_username": "jan"}).Serialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "unused", "token_type": "Bearer", "id_token": raw})
	})
	p.server = httptest.NewServer(mux)
	t.Cleanup(p.server.Close)
	return p
}

// signInServer serves a login handler wired to p over TLS: the flow and session cookies are Secure, and a cookie jar
// returns them over https only.
func signInServer(t *testing.T, p *stubProvider) *httptest.Server {
	t.Helper()
	svc, err := kitauth.NewOIDC(context.Background(), kitauth.OIDCConfig{
		Issuer: p.server.URL, ClientID: "radar", ClientSecret: "secret",
		RedirectURL:  "https://radar/auth/callback",
		Scopes:       []string{"openid", "profile", "email"},
		CookiePrefix: "radar_", Secure: true,
	})
	if err != nil {
		t.Fatalf("NewOIDC: %v", err)
	}
	srv := httptest.NewTLSServer(httpapi.NewLoginHandler("admin-token", svc))
	t.Cleanup(srv.Close)
	return srv
}

// jarClient is srv's TLS client with a cookie jar, keeping redirects unfollowed.
func jarClient(t *testing.T, srv *httptest.Server) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := srv.Client()
	c.Jar = jar
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func TestSignInStartRedirectsAndMintsFlowCookies(t *testing.T) {
	srv := signInServer(t, newStubProvider(t, "radar"))
	resp, err := jarClient(t, srv).Get(srv.URL + "/auth/login")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse location: %v", err)
	}
	if loc.Query().Get("state") == "" || loc.Query().Get("nonce") == "" {
		t.Error("authorization URL is missing state or nonce")
	}
	var state, nonce *http.Cookie
	for _, c := range resp.Cookies() {
		switch c.Name {
		case "radar_oidc_state":
			state = c
		case "radar_oidc_nonce":
			nonce = c
		}
	}
	if state == nil || nonce == nil {
		t.Fatal("flow cookies were not set")
	}
	// Lax, not Strict: the callback is a top-level navigation from the provider's origin.
	if state.SameSite != http.SameSiteLaxMode {
		t.Errorf("state cookie SameSite = %v, want Lax", state.SameSite)
	}
	if !state.HttpOnly || !state.Secure {
		t.Error("flow cookies must be HttpOnly and Secure")
	}
	if state.Value != loc.Query().Get("state") {
		t.Error("state cookie does not match the state sent to the provider")
	}
}

// signIn walks the flow with client and returns the callback's response.
func signIn(t *testing.T, p *stubProvider, srv *httptest.Server, client *http.Client) *http.Response {
	t.Helper()
	start, err := client.Get(srv.URL + "/auth/login")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	_ = start.Body.Close()
	loc, _ := url.Parse(start.Header.Get("Location"))
	// The provider echoes back the nonce it was given, as a real one does.
	p.nonce = func() string { return loc.Query().Get("nonce") }
	resp, err := client.Get(srv.URL + "/auth/callback?code=the-code&state=" + url.QueryEscape(loc.Query().Get("state")))
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestCallbackCompletesAndMintsASignedInSession(t *testing.T) {
	p := newStubProvider(t, "radar")
	srv := signInServer(t, p)
	resp := signIn(t, p, srv, jarClient(t, srv))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", resp.StatusCode)
	}
	if got := resp.Header.Get("Location"); got != "/" {
		t.Errorf("Location = %q, want /", got)
	}
	var session *http.Cookie
	for _, c := range resp.Cookies() {
		switch c.Name {
		case "radar_session":
			session = c
		case "radar_oidc_state", "radar_oidc_nonce", "radar_oidc_pkce":
			// Single-use: left set, a captured callback URL could be replayed.
			if c.MaxAge >= 0 {
				t.Errorf("%s was not cleared after the flow", c.Name)
			}
		}
	}
	if session == nil {
		t.Fatal("no session cookie was minted")
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(session)
	user, ok := httpapi.SessionUserForTest("admin-token", r)
	if !ok || user != "jan" {
		t.Errorf("session user, ok = %q, %v; want jan", user, ok)
	}
}

// A browser sent to sign-in from a mute link comes back to it after the provider.
func TestCallbackReturnsToTheRememberedPage(t *testing.T) {
	p := newStubProvider(t, "radar")
	srv := signInServer(t, p)
	client := jarClient(t, srv)
	u, _ := url.Parse(srv.URL)
	client.Jar.SetCookies(u, []*http.Cookie{{Name: "radar_next", Value: url.QueryEscape("/m/abc"), Path: "/",
		Secure: true}})
	resp := signIn(t, p, srv, client)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", resp.StatusCode)
	}
	if got := resp.Header.Get("Location"); got != "/m/abc" {
		t.Errorf("Location = %q, want /m/abc", got)
	}
	for _, c := range resp.Cookies() {
		if c.Name == "radar_next" && c.MaxAge >= 0 {
			t.Error("radar_next was not cleared")
		}
	}
}

// The state cookie proves the flow started here; a callback whose state does not match is someone else's redirect.
func TestCallbackRejectsAForgedState(t *testing.T) {
	srv := signInServer(t, newStubProvider(t, "radar"))
	client := jarClient(t, srv)
	start, err := client.Get(srv.URL + "/auth/login")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	_ = start.Body.Close()
	resp, err := client.Get(srv.URL + "/auth/callback?code=the-code&state=not-the-state")
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == "radar_session" && c.Value != "" {
			t.Fatal("a forged state minted a session")
		}
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "Sign-in did not complete.") {
		t.Error("failure page lacks the generic message")
	}
}

// access_denied is the user being told no: the sign-in page again, 401.
func TestCallbackSurfacesAProviderRefusal(t *testing.T) {
	srv := signInServer(t, newStubProvider(t, "radar"))
	resp, err := jarClient(t, srv).Get(srv.URL + "/auth/callback?error=access_denied")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
}

func TestLoginPageOffersSignInWhenConfigured(t *testing.T) {
	srv := signInServer(t, newStubProvider(t, "radar"))
	resp, err := jarClient(t, srv).Get(srv.URL + "/login")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	body := string(raw)
	if !strings.Contains(body, `href="/auth/login"`) {
		t.Error("login page does not offer sign-in")
	}
	// The token form stays: it is the way back in when the provider is down.
	if !strings.Contains(body, `name="token"`) {
		t.Error("login page must keep the admin token form")
	}
}
