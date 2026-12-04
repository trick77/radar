package registry

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	secretToken  = "s3cr3t-login-token"
	secretBearer = "bearer-s3cr3t"
	wantDigest   = "sha256:aaaa"
	otherDigest  = "sha256:bbbb"
)

// fakeRegistry serves tags/list and manifests for one repository.
type fakeRegistry struct {
	tags       []string
	digests    map[string]string // tag → digest
	pageSize   int               // >0: paginate tags/list with Link
	realm      string            // Bearer realm; "" with !basic: no auth
	basic      bool              // challenge with Basic
	token      *tokenState       // bearer tokens accepted: the token server's current one
	refuseHead bool
	status     int // tags/list answers this status when set
	missing    bool
	redirect   string // manifests answer 307 to this base URL

	mu      sync.Mutex
	asked   []string // manifest tags, in order
	methods []string
	accepts []string
	pages   int
}

func (f *fakeRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case f.basic:
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="fake"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	case f.realm != "":
		if f.token == nil || r.Header.Get("Authorization") != "Bearer "+f.token.current() {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+f.realm+`",service="fake",scope="repository:x:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}
	if f.missing {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/tags/list"):
		f.serveTags(w, r)
	case strings.Contains(r.URL.Path, "/manifests/"):
		f.serveManifest(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeRegistry) serveTags(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.pages++
	f.mu.Unlock()
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	tags := f.tags
	if f.pageSize > 0 {
		start := 0
		if last := r.URL.Query().Get("last"); last != "" {
			start = slices.Index(f.tags, last) + 1
		}
		end := min(start+f.pageSize, len(f.tags))
		tags = f.tags[start:end]
		if end < len(f.tags) {
			w.Header().Set("Link", fmt.Sprintf(`<%s?n=%d&last=%s>; rel="next"`, r.URL.Path, f.pageSize, f.tags[end-1]))
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"name": "x", "tags": tags})
	if f.token != nil {
		f.token.rotateIfArmed()
	}
}

func (f *fakeRegistry) serveManifest(w http.ResponseWriter, r *http.Request) {
	tag := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	f.mu.Lock()
	f.asked = append(f.asked, tag)
	f.methods = append(f.methods, r.Method)
	f.accepts = append(f.accepts, r.Header.Get("Accept"))
	f.mu.Unlock()
	if f.redirect != "" {
		http.Redirect(w, r, f.redirect+r.URL.Path, http.StatusTemporaryRedirect)
		return
	}
	if f.refuseHead && r.Method == http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	d, ok := f.digests[tag]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Docker-Content-Digest", d)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte("{}"))
	}
}

// tokenState is the bearer token a fake token server issues and the fake registry accepts.
type tokenState struct {
	mu    sync.Mutex
	tok   string
	armed bool // next tags/list rotates the token, so the cached one turns stale
}

func (s *tokenState) current() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tok
}

func (s *tokenState) rotateIfArmed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.armed {
		s.armed = false
		s.tok += "-2"
	}
}

// fakeToken is a token endpoint recording what it was sent.
type fakeToken struct {
	state  *tokenState
	status int
	// rejectLogin answers a request with Authorization this status (401 or 403), an anonymous one with the token.
	rejectLogin int

	mu      sync.Mutex
	authz   []string
	queries []url.Values
}

func (f *fakeToken) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.authz = append(f.authz, r.Header.Get("Authorization"))
	f.queries = append(f.queries, r.URL.Query())
	f.mu.Unlock()
	if f.rejectLogin != 0 && r.Header.Get("Authorization") != "" {
		w.WriteHeader(f.rejectLogin)
		return
	}
	if f.status != 0 {
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(`{"token":"` + f.state.current() + `"}`))
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"token": f.state.current()})
}

func (f *fakeToken) hits() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.authz)
}

// validTag accepts v?MAJOR.MINOR.PATCH with an optional -variant, normalised to the numeric part.
func validTag(tag string) (string, bool) {
	v, _, _ := strings.Cut(strings.TrimPrefix(tag, "v"), "-")
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return "", false
	}
	for _, p := range parts {
		if _, err := strconv.Atoi(p); err != nil {
			return "", false
		}
	}
	return v, true
}

func olderVersion(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := range pa {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			return x < y
		}
	}
	return false
}

func hostOf(srv *httptest.Server) string {
	u, _ := url.Parse(srv.URL)
	return u.Host
}

func newPlainClient(hc *http.Client, creds Creds) *Client {
	c := New(hc, creds, "radar-test")
	c.scheme = "http"
	return c
}

func serve(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func resolve(t *testing.T, c *Client, reg *httptest.Server) (string, error) {
	t.Helper()
	return c.Resolve(context.Background(), hostOf(reg)+"/library/app", wantDigest, validTag, olderVersion)
}

func TestResolveAnonymousToken(t *testing.T) {
	state := &tokenState{tok: secretBearer}
	tok := &fakeToken{state: state}
	tokSrv := serve(t, tok)
	reg := &fakeRegistry{
		tags:    []string{"1.0.0", "1.1.0", "latest"},
		digests: map[string]string{"1.0.0": otherDigest, "1.1.0": wantDigest, "latest": wantDigest},
		realm:   tokSrv.URL + "/token",
		token:   state,
	}
	regSrv := serve(t, reg)

	got, err := resolve(t, newPlainClient(nil, nil), regSrv)
	if err != nil || got != "1.1.0" {
		t.Fatalf("Resolve = %q, %v; want 1.1.0", got, err)
	}
	if tok.hits() != 1 {
		t.Errorf("token fetched %d times, want 1 (cached)", tok.hits())
	}
	if tok.authz[0] != "" {
		t.Errorf("anonymous token request sent Authorization")
	}
	q := tok.queries[0]
	if q.Get("scope") != "repository:library/app:pull" || q.Get("service") != "fake" {
		t.Errorf("token query = %v", q)
	}
	for _, a := range reg.accepts {
		if a != manifestAccept {
			t.Errorf("manifest Accept = %q", a)
		}
	}
	if !strings.Contains(manifestAccept, "application/vnd.oci.image.index.v1+json") ||
		!strings.Contains(manifestAccept, "application/vnd.docker.distribution.manifest.list.v2+json") {
		t.Errorf("Accept lacks the index types: %q", manifestAccept)
	}
}

func TestResolveTokenRefetchedOnLater401(t *testing.T) {
	state := &tokenState{tok: secretBearer, armed: true}
	tok := &fakeToken{state: state}
	tokSrv := serve(t, tok)
	reg := &fakeRegistry{
		tags:    []string{"2.0.0"},
		digests: map[string]string{"2.0.0": wantDigest},
		realm:   tokSrv.URL + "/token",
		token:   state,
	}
	got, err := resolve(t, newPlainClient(nil, nil), serve(t, reg))
	if err != nil || got != "2.0.0" {
		t.Fatalf("Resolve = %q, %v; want 2.0.0", got, err)
	}
	if tok.hits() != 2 {
		t.Errorf("token fetched %d times, want 2", tok.hits())
	}
}

func TestResolveBareTagWhileNewerVariantDiffers(t *testing.T) {
	reg := &fakeRegistry{
		tags: []string{"7.1.5-php8.3-fpm-alpine", "7.1.5", "7.2.0-php8.3-fpm", "7.2.0-php8.3", "v7.0.0", "7.0.0-fpm", "latest", "nightly"},
		digests: map[string]string{
			"7.1.5": wantDigest, "latest": wantDigest, "7.1.5-php8.3-fpm-alpine": otherDigest,
			"7.2.0-php8.3": otherDigest, "7.2.0-php8.3-fpm": otherDigest, "v7.0.0": otherDigest,
		},
	}
	got, err := resolve(t, newPlainClient(nil, nil), serve(t, reg))
	if err != nil || got != "7.1.5" {
		t.Fatalf("Resolve = %q, %v; want 7.1.5", got, err)
	}
	if want := []string{"7.2.0-php8.3", "7.1.5"}; !slices.Equal(reg.asked, want) {
		t.Errorf("asked %v, want %v", reg.asked, want)
	}
	if !slices.Equal(reg.methods, []string{http.MethodHead, http.MethodHead}) {
		t.Errorf("methods %v, want HEAD only", reg.methods)
	}
}

func TestCandidatesPreferVPrefixedBare(t *testing.T) {
	got := candidates([]string{"7.0.0-fpm", "v7.0.0", "../7.0.1", "7.0.1-a", "7.0.1-ab"}, validTag, olderVersion)
	want := []candidate{{"7.0.1", "7.0.1-a"}, {"7.0.0", "v7.0.0"}}
	if !slices.Equal(got, want) {
		t.Errorf("candidates = %v, want %v", got, want)
	}
}

func TestResolveNewest25(t *testing.T) {
	reg := &fakeRegistry{digests: map[string]string{"1.0.0": wantDigest}}
	for i := range 26 {
		tag := fmt.Sprintf("1.%d.0", i)
		reg.tags = append(reg.tags, tag)
		if i > 0 {
			reg.digests[tag] = otherDigest
		}
	}
	got, err := resolve(t, newPlainClient(nil, nil), serve(t, reg))
	if err != nil || got != "" {
		t.Fatalf("Resolve = %q, %v; want \"\", nil", got, err)
	}
	if len(reg.asked) != maxVersions || reg.asked[0] != "1.25.0" || slices.Contains(reg.asked, "1.0.0") {
		t.Errorf("asked %d tags, first %q, 1.0.0 asked: %v", len(reg.asked), reg.asked[0], slices.Contains(reg.asked, "1.0.0"))
	}
}

func TestResolvePagination(t *testing.T) {
	reg := &fakeRegistry{
		tags:     []string{"0.1.0", "0.2.0", "0.3.0", "0.4.0", "1.0.0"},
		digests:  map[string]string{"1.0.0": wantDigest},
		pageSize: 2,
	}
	got, err := resolve(t, newPlainClient(nil, nil), serve(t, reg))
	if err != nil || got != "1.0.0" {
		t.Fatalf("Resolve = %q, %v; want 1.0.0", got, err)
	}
	if reg.pages != 3 {
		t.Errorf("pages = %d, want 3", reg.pages)
	}
}

func TestNextLinkStaysOnRegistry(t *testing.T) {
	cur, _ := url.Parse("https://reg.example/v2/a/tags/list?n=1000")
	if u := nextLink(cur, `<https://evil.example/v2/a/tags/list?last=x>; rel="next"`); u != nil {
		t.Errorf("followed a link to another host: %v", u)
	}
	if u := nextLink(cur, `</v2/a/tags/list?last=x>; rel="prev"`); u != nil {
		t.Errorf("followed rel=prev: %v", u)
	}
	u := nextLink(cur, `</v2/a/tags/list?last=x&n=1000>; rel="next"`)
	if u == nil || u.String() != "https://reg.example/v2/a/tags/list?last=x&n=1000" {
		t.Errorf("next = %v", u)
	}
}

func TestResolveHead405FallsBackToGet(t *testing.T) {
	reg := &fakeRegistry{tags: []string{"3.0.0"}, digests: map[string]string{"3.0.0": wantDigest}, refuseHead: true}
	got, err := resolve(t, newPlainClient(nil, nil), serve(t, reg))
	if err != nil || got != "3.0.0" {
		t.Fatalf("Resolve = %q, %v; want 3.0.0", got, err)
	}
	if !slices.Equal(reg.methods, []string{http.MethodHead, http.MethodGet}) {
		t.Errorf("methods %v, want HEAD then GET", reg.methods)
	}
	if reg.accepts[1] != manifestAccept {
		t.Errorf("GET Accept = %q", reg.accepts[1])
	}
}

func TestResolveNoMatch(t *testing.T) {
	reg := &fakeRegistry{tags: []string{"1.0.0", "1.1.0"}, digests: map[string]string{"1.0.0": otherDigest}}
	got, err := resolve(t, newPlainClient(nil, nil), serve(t, reg))
	if err != nil || got != "" {
		t.Fatalf("Resolve = %q, %v; want \"\", nil", got, err)
	}
	if len(reg.asked) != 2 {
		t.Errorf("asked %v: a missing tag must not stop the resolve", reg.asked)
	}
}

func TestResolveMissingRepository(t *testing.T) {
	got, err := resolve(t, newPlainClient(nil, nil), serve(t, &fakeRegistry{missing: true}))
	if err != nil || got != "" {
		t.Fatalf("Resolve = %q, %v; want \"\", nil", got, err)
	}
}

func TestResolveRateLimited(t *testing.T) {
	reg := &fakeRegistry{status: http.StatusTooManyRequests}
	regSrv := serve(t, reg)
	_, err := resolve(t, newPlainClient(nil, nil), regSrv)
	if err == nil || !strings.Contains(err.Error(), "429") || !strings.Contains(err.Error(), hostOf(regSrv)) {
		t.Fatalf("err = %v, want a 429 naming the host", err)
	}
	if reg.pages != 1 {
		t.Errorf("tags asked %d times, want 1 (no retry)", reg.pages)
	}
}

func TestResolveBadInput(t *testing.T) {
	c := newPlainClient(nil, nil)
	for _, repo := range []string{"", "docker.io", "/library/x", "docker.io/"} {
		if _, err := c.Resolve(context.Background(), repo, wantDigest, validTag, olderVersion); err == nil {
			t.Errorf("Resolve(%q) succeeded", repo)
		}
	}
	if _, err := c.Resolve(context.Background(), "ghcr.io/a/b", "", validTag, olderVersion); err == nil {
		t.Errorf("empty digest accepted")
	}
}

func TestDockerHubEndpoint(t *testing.T) {
	r, err := parseRepository("docker.io/library/wordpress")
	if err != nil || r.endpoint != "registry-1.docker.io" || r.host != "docker.io" || r.path != "library/wordpress" {
		t.Errorf("parseRepository = %+v, %v", r, err)
	}
	r, _ = parseRepository("ghcr.io/berriai/litellm")
	if r.endpoint != "ghcr.io" {
		t.Errorf("ghcr endpoint = %q", r.endpoint)
	}
}

// tlsTokenClient returns a client that reaches every :443 host at the TLS token server, verifying its certificate as
// example.com, and every other address directly.
func tlsTokenClient(t *testing.T, tokSrv *httptest.Server) *http.Client {
	t.Helper()
	tr, ok := tokSrv.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatal("httptest transport is not *http.Transport")
	}
	tr = tr.Clone()
	tr.TLSClientConfig.ServerName = "example.com"
	tokAddr := tokSrv.Listener.Addr().String()
	var d net.Dialer
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasSuffix(addr, ":443") {
			addr = tokAddr
		}
		return d.DialContext(ctx, network, addr)
	}
	return &http.Client{Transport: tr}
}

func TestTokenLoginOnlyToConfiguredRealmHost(t *testing.T) {
	login := Login{User: "bot", Token: secretToken}
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("bot:"+secretToken))
	cases := []struct {
		name      string
		realm     string
		creds     Creds
		wantLogin bool
	}{
		{"configured realm host", "https://ghcr.io/token", Creds{"ghcr.io": login}, true},
		{"docker.io alias", "https://auth.docker.io/token", Creds{"docker.io": login}, true},
		{"foreign realm host", "https://evil.example/token", Creds{"ghcr.io": login}, false},
		{"login for the registry, realm elsewhere", "https://evil.example/token", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := &tokenState{tok: secretBearer}
			tok := &fakeToken{state: state}
			tokSrv := httptest.NewTLSServer(tok)
			t.Cleanup(tokSrv.Close)
			reg := &fakeRegistry{
				tags: []string{"1.0.0"}, digests: map[string]string{"1.0.0": wantDigest},
				realm: tc.realm, token: state,
			}
			regSrv := serve(t, reg)
			creds := Creds{}
			for k, v := range tc.creds {
				creds[k] = v
			}
			if tc.creds == nil {
				creds[hostOf(regSrv)] = login // the registry's own host has a login; the realm's has none
			}
			got, err := resolve(t, newPlainClient(tlsTokenClient(t, tokSrv), creds), regSrv)
			if err != nil || got != "1.0.0" {
				t.Fatalf("Resolve = %q, %v", got, err)
			}
			sent := tok.authz[0]
			if tc.wantLogin && sent != wantBasic {
				t.Errorf("token request Authorization = %q, want the login", sent)
			}
			if !tc.wantLogin && sent != "" {
				t.Errorf("token request to an unconfigured realm sent Authorization")
			}
		})
	}
}

func TestTokenLoginNeverOverPlainHTTP(t *testing.T) {
	state := &tokenState{tok: secretBearer}
	tok := &fakeToken{state: state}
	tokSrv := serve(t, tok)
	reg := &fakeRegistry{
		tags: []string{"1.0.0"}, digests: map[string]string{"1.0.0": wantDigest},
		realm: tokSrv.URL + "/token", token: state,
	}
	creds := Creds{hostOf(tokSrv): {User: "bot", Token: secretToken}}
	got, err := resolve(t, newPlainClient(nil, creds), serve(t, reg))
	if err != nil || got != "1.0.0" {
		t.Fatalf("Resolve = %q, %v", got, err)
	}
	if tok.authz[0] != "" {
		t.Errorf("login sent to an http realm")
	}
}

func TestLoginForRealm(t *testing.T) {
	c := New(nil, Creds{"GHCR.io": {User: "u", Token: "t"}, "docker.io": {User: "d", Token: "t"}}, "")
	for host, want := range map[string]string{"ghcr.io": "u", "ghcr.io:443": "u", "auth.docker.io": "d", "docker.io": "d", "lscr.io": ""} {
		l, _ := c.loginForRealm(host)
		if l.User != want {
			t.Errorf("loginForRealm(%q) = %q, want %q", host, l.User, want)
		}
	}
}

func TestRedirectDropsAuthorization(t *testing.T) {
	var gotAuth []string
	var mu sync.Mutex
	blob := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Docker-Content-Digest", wantDigest)
	}))
	_, port, _ := net.SplitHostPort(hostOf(blob))
	state := &tokenState{tok: secretBearer}
	tokSrv := serve(t, &fakeToken{state: state})
	reg := &fakeRegistry{
		tags: []string{"1.0.0"}, realm: tokSrv.URL + "/token", token: state,
		redirect: "http://localhost:" + port, // another host name than 127.0.0.1
	}
	got, err := resolve(t, newPlainClient(nil, nil), serve(t, reg))
	if err != nil || got != "1.0.0" {
		t.Fatalf("Resolve = %q, %v", got, err)
	}
	if len(gotAuth) != 1 || gotAuth[0] != "" {
		t.Errorf("redirect target got Authorization %q", gotAuth)
	}
}

func TestErrorsCarryNoSecrets(t *testing.T) {
	login := Login{User: "bot", Token: secretToken}
	basic := base64.StdEncoding.EncodeToString([]byte("bot:" + secretToken))
	check := func(t *testing.T, err error, wantSub string) {
		t.Helper()
		if err == nil {
			t.Fatal("no error")
		}
		msg := err.Error()
		for _, s := range []string{secretToken, secretBearer, basic, "Bearer", "Basic "} {
			if strings.Contains(msg, s) {
				t.Errorf("error %q contains %q", msg, s)
			}
		}
		if !strings.Contains(msg, wantSub) {
			t.Errorf("error %q lacks %q", msg, wantSub)
		}
	}

	t.Run("401 after token", func(t *testing.T) {
		tokSrv := httptest.NewTLSServer(&fakeToken{state: &tokenState{tok: secretBearer}})
		t.Cleanup(tokSrv.Close)
		reg := &fakeRegistry{realm: "https://ghcr.io/token", token: &tokenState{tok: "other"}}
		regSrv := serve(t, reg)
		_, err := resolve(t, newPlainClient(tlsTokenClient(t, tokSrv), Creds{"ghcr.io": login}), regSrv)
		check(t, err, hostOf(regSrv)+": library/app: status 401")
	})
	t.Run("token endpoint refuses", func(t *testing.T) {
		state := &tokenState{tok: secretBearer}
		tokSrv := httptest.NewTLSServer(&fakeToken{state: state, status: http.StatusUnauthorized})
		t.Cleanup(tokSrv.Close)
		reg := &fakeRegistry{realm: "https://ghcr.io/token", token: state}
		_, err := resolve(t, newPlainClient(tlsTokenClient(t, tokSrv), Creds{"ghcr.io": login}), serve(t, reg))
		check(t, err, "token endpoint ghcr.io: status 401")
	})
	t.Run("token endpoint garbage", func(t *testing.T) {
		tokSrv := serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"token":"` + secretBearer + `"`))
		}))
		reg := &fakeRegistry{realm: tokSrv.URL + "/token", token: &tokenState{tok: secretBearer}}
		_, err := resolve(t, newPlainClient(nil, nil), serve(t, reg))
		check(t, err, "unreadable response")
	})
	t.Run("rate limited", func(t *testing.T) {
		state := &tokenState{tok: secretBearer}
		tokSrv := serve(t, &fakeToken{state: state})
		reg := &fakeRegistry{realm: tokSrv.URL + "/token", token: state, status: http.StatusTooManyRequests}
		_, err := resolve(t, newPlainClient(nil, nil), serve(t, reg))
		check(t, err, "429")
	})
	t.Run("basic over plain http", func(t *testing.T) {
		regSrv := serve(t, &fakeRegistry{basic: true})
		_, err := resolve(t, newPlainClient(nil, Creds{hostOf(regSrv): login}), regSrv)
		check(t, err, "plain http")
	})
	t.Run("basic without login", func(t *testing.T) {
		_, err := resolve(t, newPlainClient(nil, nil), serve(t, &fakeRegistry{basic: true}))
		check(t, err, "none configured")
	})
	t.Run("transport error", func(t *testing.T) {
		regSrv := httptest.NewServer(http.NotFoundHandler())
		regSrv.Close()
		_, err := resolve(t, newPlainClient(nil, Creds{hostOf(regSrv): login}), regSrv)
		check(t, err, hostOf(regSrv))
	})
}

func TestParseCreds(t *testing.T) {
	got, err := ParseCreds("  ghcr.io=bot:" + secretToken + "\tDocker.io=me:tok:with:colons ")
	if err != nil {
		t.Fatal(err)
	}
	want := Creds{"ghcr.io": {User: "bot", Token: secretToken}, "docker.io": {User: "me", Token: "tok:with:colons"}}
	if len(got) != len(want) || got["ghcr.io"] != want["ghcr.io"] || got["docker.io"] != want["docker.io"] {
		t.Errorf("ParseCreds = %v", got)
	}

	empty, err := ParseCreds("  ")
	if err != nil || empty == nil || len(empty) != 0 {
		t.Errorf("ParseCreds(blank) = %v, %v; want an empty map", empty, err)
	}

	for in, wantSub := range map[string]string{
		"ghcr.io" + secretToken:   "entry 1",
		"ghcr.io=" + secretToken:  "ghcr.io",
		"=bot:" + secretToken:     "entry 1",
		"ghcr.io=:" + secretToken: "ghcr.io",
		"ghcr.io=bot:" + secretToken + " GHCR.io=bot:" + secretToken: "ghcr.io: configured twice",
	} {
		_, err := ParseCreds(in)
		if err == nil {
			t.Errorf("ParseCreds(%q) succeeded", in)
			continue
		}
		if strings.Contains(err.Error(), secretToken) {
			t.Errorf("ParseCreds fault %q echoes the token", err)
		}
		if !strings.Contains(err.Error(), wantSub) {
			t.Errorf("ParseCreds fault %q lacks %q", err, wantSub)
		}
	}
}

func TestParseChallenge(t *testing.T) {
	scheme, p := parseChallenge(`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:a/b:pull,push", error=insufficient_scope`)
	if scheme != "Bearer" || p["realm"] != "https://auth.docker.io/token" || p["service"] != "registry.docker.io" ||
		p["scope"] != "repository:a/b:pull,push" || p["error"] != "insufficient_scope" {
		t.Errorf("parseChallenge = %q %v", scheme, p)
	}
	if s, p := parseChallenge(`Basic realm="x\"y"`); s != "Basic" || p["realm"] != `x"y` {
		t.Errorf("parseChallenge basic = %q %v", s, p)
	}
}

// captureLog sends slog's default logger into a buffer for the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func TestRejectedLoginFallsBackToAnonymous(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			logs := captureLog(t)
			login := Login{User: "bot", Token: secretToken}
			state := &tokenState{tok: secretBearer}
			tok := &fakeToken{state: state, rejectLogin: status}
			tokSrv := httptest.NewTLSServer(tok)
			t.Cleanup(tokSrv.Close)
			reg := &fakeRegistry{tags: []string{"1.0.0"}, digests: map[string]string{"1.0.0": wantDigest},
				realm: "https://ghcr.io/token", token: state}
			regSrv := serve(t, reg)
			c := newPlainClient(tlsTokenClient(t, tokSrv), Creds{"ghcr.io": login})

			// Two repositories: each needs its own token, so the login is rejected twice.
			for _, repo := range []string{"/library/app", "/library/other"} {
				got, err := c.Resolve(context.Background(), hostOf(regSrv)+repo, wantDigest, validTag, olderVersion)
				if err != nil || got != "1.0.0" {
					t.Fatalf("Resolve %s = %q, %v", repo, got, err)
				}
			}
			basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("bot:"+secretToken))
			if want := []string{basic, "", basic, ""}; !slices.Equal(tok.authz, want) {
				t.Errorf("token requests = %q, want login then anonymous, twice", tok.authz)
			}
			out := logs.String()
			if n := strings.Count(out, "registry login rejected, continuing anonymously"); n != 1 {
				t.Errorf("warnings = %d, want 1: %q", n, out)
			}
			if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "registry="+hostOf(regSrv)) {
				t.Errorf("log = %q", out)
			}
			for _, s := range []string{secretToken, secretBearer, basic, "bot"} {
				if strings.Contains(out, s) {
					t.Errorf("log %q contains %q", out, s)
				}
			}
		})
	}
}

func TestAcceptedLoginNoFallback(t *testing.T) {
	logs := captureLog(t)
	login := Login{User: "bot", Token: secretToken}
	state := &tokenState{tok: secretBearer}
	tok := &fakeToken{state: state}
	tokSrv := httptest.NewTLSServer(tok)
	t.Cleanup(tokSrv.Close)
	reg := &fakeRegistry{tags: []string{"1.0.0"}, digests: map[string]string{"1.0.0": wantDigest},
		realm: "https://ghcr.io/token", token: state}
	got, err := resolve(t, newPlainClient(tlsTokenClient(t, tokSrv), Creds{"ghcr.io": login}), serve(t, reg))
	if err != nil || got != "1.0.0" {
		t.Fatalf("Resolve = %q, %v", got, err)
	}
	if len(tok.authz) != 1 || !strings.HasPrefix(tok.authz[0], "Basic ") {
		t.Errorf("token requests = %q, want one with the login", tok.authz)
	}
	if logs.Len() != 0 {
		t.Errorf("log = %q, want nothing", logs.String())
	}
}

func TestBasicRegistryRejectedLoginStaysAnError(t *testing.T) {
	logs := captureLog(t)
	var mu sync.Mutex
	var authz []string
	regSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authz = append(authz, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("WWW-Authenticate", `Basic realm="fake"`)
		w.WriteHeader(http.StatusUnauthorized) // every login is rejected
	}))
	t.Cleanup(regSrv.Close)
	c := New(regSrv.Client(), Creds{hostOf(regSrv): {User: "bot", Token: secretToken}}, "")
	_, err := resolve(t, c, regSrv)
	if err == nil || !strings.Contains(err.Error(), "status 401") {
		t.Fatalf("err = %v, want the rejected login's 401", err)
	}
	if len(authz) != 2 || authz[0] != "" || !strings.HasPrefix(authz[1], "Basic ") {
		t.Errorf("requests = %q, want one anonymous challenge, one login, no anonymous retry", authz)
	}
	if logs.Len() != 0 {
		t.Errorf("log = %q, want no anonymous fallback", logs.String())
	}
}
