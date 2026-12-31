package registry

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	tags     []string
	digests  map[string]string // tag → digest
	pageSize int               // >0: paginate tags/list with Link
	realm    string            // Bearer realm; "" with !basic: no auth
	basic    bool              // challenge with Basic
	token    *tokenState       // bearer tokens accepted: the token server's current one
	missing  bool
	redirect string // manifests answer 307 to this base URL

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
	mu  sync.Mutex
	tok string
}

func (s *tokenState) current() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tok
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

// loopbackDNS answers every name with 127.0.0.1: a test names hosts ghcr.io or lscr.io and reaches its fakes by port.
func loopbackDNS(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// relax lets c reach the test's loopback fakes, with every name resolving to 127.0.0.1.
func relax(c *Client) *Client {
	c.allowLoopback = true
	c.lookup = loopbackDNS
	return c
}

// newPlainClient talks plain http to loopback fakes.
func newPlainClient(hc *http.Client, creds Creds) *Client {
	c := relax(New(hc, creds, "radar-test"))
	c.scheme = "http"
	return c
}

// named is name:port of srv: a host name the loopback resolver sends to srv.
func named(name string, srv *httptest.Server) string {
	_, port, _ := net.SplitHostPort(hostOf(srv))
	return name + ":" + port
}

func serve(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func resolve(t *testing.T, c *Client, reg *httptest.Server) (string, error) {
	t.Helper()
	return resolveRepo(t, c, hostOf(reg)+"/library/app")
}

// resolveRepo resolves wantDigest in repository from the newest version on.
func resolveRepo(t *testing.T, c *Client, repository string) (string, error) {
	t.Helper()
	v, next, err := c.Resolve(context.Background(), repository, wantDigest, 0, validTag, olderVersion)
	if v != "" && next != 0 {
		t.Errorf("Resolve found %q with next %d, want 0", v, next)
	}
	return v, err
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
	if tok.hits() != 1 || tok.authz[0] != "" {
		t.Errorf("token requests = %q, want one anonymous (cached)", tok.authz)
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

func TestResolveNoMatch(t *testing.T) {
	reg := &fakeRegistry{tags: []string{"1.0.0", "1.1.0"}, digests: map[string]string{"1.0.0": otherDigest}}
	got, err := resolve(t, newPlainClient(nil, nil), serve(t, reg))
	if err != nil || got != "" {
		t.Fatalf("Resolve = %q, %v; want \"\", nil", got, err)
	}
	if len(reg.asked) != 2 {
		t.Errorf("asked %v: a missing tag must not stop the resolve", reg.asked)
	}
	got, err = resolve(t, newPlainClient(nil, nil), serve(t, &fakeRegistry{missing: true}))
	if err != nil || got != "" {
		t.Fatalf("missing repository: Resolve = %q, %v; want \"\", nil", got, err)
	}
}

func TestDigest(t *testing.T) {
	srv := serve(t, &fakeRegistry{tags: []string{"latest"}, digests: map[string]string{"latest": wantDigest}})
	for tag, want := range map[string]string{"latest": wantDigest, "gone": ""} {
		if got, err := newPlainClient(nil, nil).Digest(context.Background(), hostOf(srv)+"/a/b", tag); err != nil ||
			got != want {
			t.Errorf("Digest(%s) = %q, %v; want %q", tag, got, err, want)
		}
	}
}

func TestVersions(t *testing.T) {
	reg := &fakeRegistry{
		tags:     []string{"1.110.4", "v1.110.4", "0.9.0", "sha256-abc.sig", "1.2.0-lts", "latest", "1.111.0"},
		pageSize: 3,
	}
	srv := serve(t, reg)
	got, found, err := newPlainClient(nil, nil).Versions(context.Background(), hostOf(srv)+"/berriai/app",
		validTag, olderVersion)
	if err != nil || !found {
		t.Fatalf("Versions: found %v, err %v", found, err)
	}
	if want := []string{"1.111.0", "1.110.4", "1.2.0", "0.9.0"}; !slices.Equal(got, want) {
		t.Errorf("Versions = %v, want %v", got, want)
	}
	if reg.pages != 3 || len(reg.asked) != 0 {
		t.Errorf("pages = %d, manifests %v; want 3 pages, no manifest", reg.pages, reg.asked)
	}
}

func TestValidRepository(t *testing.T) {
	for _, s := range []string{"ghcr.io/berriai/litellm-non_root", "docker.io/library/nginx", "harbor.corp:5000/a/b"} {
		if err := ValidRepository(s); err != nil {
			t.Errorf("ValidRepository(%q) = %v", s, err)
		}
	}
	for _, s := range []string{"ghcr.io", "ghcr.io/berriai/*", "ghcr.io/a/b:1.0", "ghcr.io/a/../b"} {
		if err := ValidRepository(s); err == nil {
			t.Errorf("ValidRepository(%q) accepted", s)
		}
	}
}

func TestDockerHubEndpoint(t *testing.T) {
	r, err := parseRepository("docker.io/library/wordpress")
	if err != nil || r.endpoint != "registry-1.docker.io" || r.host != "docker.io" || r.path != "library/wordpress" {
		t.Errorf("parseRepository = %+v, %v", r, err)
	}
}

// tlsClient trusts the httptest TLS certificate, verified as example.com: the test's TLS fakes go by other names.
func tlsClient(t *testing.T, srv *httptest.Server) *http.Client {
	t.Helper()
	tr, ok := srv.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatal("httptest transport is not *http.Transport")
	}
	tr = tr.Clone()
	tr.TLSClientConfig.ServerName = "example.com"
	return &http.Client{Transport: tr}
}

// fakeNet gives each host name a loopback address of its own and routes a dial to that address and a port to a test
// server, so a test names hosts ghcr.io or lscr.io on their standard ports (80 for plain http, 443 for https).
type fakeNet struct {
	mu     sync.Mutex
	ips    map[string]netip.Addr
	routes map[string]string // "ip:port" → server address
	tlsSrv *httptest.Server  // a TLS server whose certificate the client trusts; nil when none
}

func newFakeNet() *fakeNet {
	return &fakeNet{ips: map[string]netip.Addr{}, routes: map[string]string{}}
}

// route sends dials to name:port to srv.
func (n *fakeNet) route(name, port string, srv *httptest.Server) {
	n.mu.Lock()
	defer n.mu.Unlock()
	ip, ok := n.ips[name]
	if !ok {
		ip = netip.AddrFrom4([4]byte{127, 0, 0, byte(len(n.ips) + 2)})
		n.ips[name] = ip
	}
	n.routes[net.JoinHostPort(ip.String(), port)] = srv.Listener.Addr().String()
	if srv.TLS != nil {
		n.tlsSrv = srv
	}
}

func (n *fakeNet) lookup(_ context.Context, host string) ([]netip.Addr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if ip, ok := n.ips[host]; ok {
		return []netip.Addr{ip}, nil
	}
	return nil, fmt.Errorf("no such host %s", host)
}

// client is a plain-http Client on the fake network with creds.
func (n *fakeNet) client(t *testing.T, creds Creds) *Client {
	t.Helper()
	tr, _ := http.DefaultTransport.(*http.Transport)
	tr = tr.Clone()
	if n.tlsSrv != nil {
		tr, _ = tlsClient(t, n.tlsSrv).Transport.(*http.Transport)
	}
	var d net.Dialer
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		n.mu.Lock()
		if to, ok := n.routes[addr]; ok {
			addr = to
		}
		n.mu.Unlock()
		return d.DialContext(ctx, network, addr)
	}
	c := New(&http.Client{Transport: tr}, creds, "radar-test")
	c.allowLoopback, c.lookup, c.scheme = true, n.lookup, "http"
	return c
}

// tokenSetup is a plain-http registry regName and a TLS token server realmName on the fake network, the token server
// the registry's realm.
func tokenSetup(t *testing.T, regName, realmName string, tok *fakeToken) (n *fakeNet, repository, realm string) {
	t.Helper()
	tokSrv := httptest.NewTLSServer(tok)
	t.Cleanup(tokSrv.Close)
	realm = "https://" + realmName + "/token"
	reg := &fakeRegistry{tags: []string{"1.0.0"}, digests: map[string]string{"1.0.0": wantDigest},
		realm: realm, token: tok.state}
	n = newFakeNet()
	n.route(realmName, "443", tokSrv)
	n.route(regName, "80", serve(t, reg))
	return n, regName + "/library/app", realm
}

func TestTokenLogin(t *testing.T) {
	login := Login{User: "bot", Token: secretToken}
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("bot:"+secretToken))
	cases := []struct {
		name, registry, realm string
		creds                 Creds
		wantLogin             bool
	}{
		{"the registry's own login", "ghcr.io", "ghcr.io", Creds{"ghcr.io": login}, true},
		{"docker hub endpoint takes docker.io's", "registry-1.docker.io", "auth.docker.io", Creds{"docker.io": login}, true},
		{"lscr.io takes ghcr.io's", "lscr.io", "ghcr.io", Creds{"ghcr.io": login}, true},
		// An alias login goes to the alias target's token host only, never to a realm of the alias host's own.
		{"alias login, realm on the alias host", "lscr.io", "lscr.io", Creds{"ghcr.io": login}, false},
		{"realm on the parent domain", "registry.gitlab.com", "gitlab.com", Creds{"registry.gitlab.com": login}, true},
		{"unconfigured child of a configured realm", "evil.ghcr.io", "ghcr.io", Creds{"ghcr.io": login}, false},
		{"entry on another port", "registry.example", "registry.example", Creds{"registry.example:8443": login}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := &fakeToken{state: &tokenState{tok: secretBearer}}
			n, repository, _ := tokenSetup(t, tc.registry, tc.realm, tok)
			got, err := resolveRepo(t, n.client(t, tc.creds), repository)
			if err != nil || got != "1.0.0" {
				t.Fatalf("Resolve = %q, %v", got, err)
			}
			sent := tok.authz[0]
			if tc.wantLogin && sent != wantBasic {
				t.Errorf("token request Authorization = %q, want the login", sent)
			}
			if !tc.wantLogin && sent != "" {
				t.Errorf("token request sent Authorization for a registry nobody configured")
			}
		})
	}
}

func TestTokenRealmRefused(t *testing.T) {
	login := Login{User: "bot", Token: secretToken}
	cases := []struct {
		name, registry, realm string
		creds                 Creds
	}{
		// The image names evil.example, whose realm points at ghcr.io to collect the configured login.
		{"configured realm of an unconfigured registry", "evil.example", "ghcr.io", Creds{"ghcr.io": login}},
		{"foreign realm", "ghcr.io", "evil.example", Creds{"ghcr.io": login}},
		{"bare top-level parent", "evil.example", "example", nil},
		{"lookalike suffix", "evilghcr.io", "ghcr.io", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := &fakeToken{state: &tokenState{tok: secretBearer}}
			n, repository, realm := tokenSetup(t, tc.registry, tc.realm, tok)
			_, err := resolveRepo(t, n.client(t, tc.creds), repository)
			if err == nil || !strings.Contains(err.Error(), "token realm on "+tc.realm+" refused") {
				t.Fatalf("err = %v, want the realm refused", err)
			}
			if strings.Contains(err.Error(), realm) {
				t.Errorf("error %q quotes the realm URL", err)
			}
			if tok.hits() != 0 {
				t.Errorf("token server asked %d times, want 0", tok.hits())
			}
		})
	}
}

func TestTokenRealmPlainHTTPRefused(t *testing.T) {
	var mu sync.Mutex
	var dialled []string
	regSrv := httptest.NewTLSServer(&fakeRegistry{
		tags: []string{"1.0.0"}, digests: map[string]string{"1.0.0": wantDigest},
		realm: "http://169.254.169.254/latest/meta-data/token", token: &tokenState{tok: secretBearer},
	})
	t.Cleanup(regSrv.Close)
	hc := tlsClient(t, regSrv)
	tr := hc.Transport.(*http.Transport)
	var d net.Dialer
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialled = append(dialled, addr)
		mu.Unlock()
		return d.DialContext(ctx, network, addr)
	}
	c := relax(New(hc, Creds{"registry.example": {User: "bot", Token: secretToken}}, ""))
	_, err := resolveRepo(t, c, named("registry.example", regSrv)+"/library/app")
	if err == nil || !strings.Contains(err.Error(), "token realm on 169.254.169.254 refused: not https") {
		t.Fatalf("err = %v, want the http realm refused", err)
	}
	for _, a := range dialled {
		if strings.HasPrefix(a, "169.254.") {
			t.Errorf("dialled %s", a)
		}
	}
}

func TestLoginFor(t *testing.T) {
	c := New(nil, Creds{"GHCR.io": {User: "u", Token: "t"}, "docker.io": {User: "d", Token: "t"},
		"harbor.corp": {User: "h", Token: "t"}, "other.corp:8443": {User: "o", Token: "t"}}, "")
	for host, want := range map[string]struct {
		user  string
		alias bool
	}{
		"ghcr.io": {"u", false}, "lscr.io": {"u", true}, "registry-1.docker.io": {"d", true},
		"HARBOR.corp:443": {"h", false}, "harbor.corp:8443": {}, "other.corp:8443": {"o", false}, "other.corp": {},
		"auth.docker.io": {}, "evil.ghcr.io": {},
	} {
		l, alias, ok := c.loginFor(host)
		if l.User != want.user || alias != want.alias || ok != (want.user != "") {
			t.Errorf("loginFor(%q) = %q, alias %v, %v; want %q, alias %v", host, l.User, alias, ok, want.user, want.alias)
		}
	}
	if r, err := parseRepository("Harbor.corp:443/team/app"); err != nil || r.host != "harbor.corp" ||
		r.endpoint != "harbor.corp" {
		t.Errorf("parseRepository with :443 = %+v, %v", r, err)
	}
}

// An alias login answers no Basic challenge: it is for the alias target's token host only.
func TestAliasLoginAnswersNoBasicChallenge(t *testing.T) {
	var mu sync.Mutex
	var authz []string
	regSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authz = append(authz, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("WWW-Authenticate", `Basic realm="fake"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(regSrv.Close)
	n := newFakeNet()
	n.route("lscr.io", "443", regSrv)
	c := n.client(t, Creds{"ghcr.io": {User: "bot", Token: secretToken}})
	c.scheme = "https"
	_, err := resolveRepo(t, c, "lscr.io/team/app")
	if err == nil || !strings.Contains(err.Error(), "none configured") || len(authz) != 1 {
		t.Errorf("err = %v, requests = %q; want no login sent", err, authz)
	}
}

func TestInternalAddresses(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"127.0.0.1", true}, {"::1", true}, {"10.0.0.1", true}, {"172.16.0.1", true}, {"192.168.1.1", true},
		{"169.254.169.254", true}, {"fe80::1", true}, {"fc00::1", true}, {"fd12::1", true},
		{"100.64.0.1", true}, {"100.127.255.254", true}, {"0.0.0.0", true}, {"::", true}, {"0.1.2.3", true},
		{"::ffff:10.0.0.1", true}, {"::ffff:127.0.0.1", true}, {"::ffff:169.254.169.254", true},
		// Reserved and documentation IPv4, multicast, broadcast.
		{"198.18.0.1", true}, {"198.19.255.254", true}, {"192.0.0.8", true}, {"192.0.2.1", true},
		{"198.51.100.7", true}, {"203.0.113.9", true}, {"240.0.0.1", true}, {"255.255.255.255", true},
		{"224.0.0.1", true}, {"239.1.2.3", true}, {"ff02::1", true}, {"ff0e::1", true},
		// IPv6 site-local, documentation, and the ranges carrying an IPv4 address.
		{"fec0::1", true}, {"2001:db8::1", true}, {"64:ff9b::a9fe:a9fe", true}, {"64:ff9b::8c52:7021", true},
		{"64:ff9b:1::1", true}, {"2002:a9fe:a9fe::1", true}, {"2002:8c52:7021::1", true},
		{"2001:0:4136:e378:8000:63bf:3fff:fdd2", true},
		{"140.82.112.33", false}, {"100.128.0.1", false}, {"198.20.0.1", false}, {"2606:4700::1", false},
		{"::ffff:140.82.112.33", false}, {"2001:4860::8888", false}, {"223.255.255.255", false},
	} {
		if got := internal(netip.MustParseAddr(tc.addr)); got != tc.want {
			t.Errorf("internal(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestStrictClientRefusesInternalRegistry(t *testing.T) {
	reg := &fakeRegistry{tags: []string{"1.0.0"}, digests: map[string]string{"1.0.0": wantDigest}}
	regSrv := httptest.NewTLSServer(reg)
	t.Cleanup(regSrv.Close)

	t.Run("IP literal, before any request", func(t *testing.T) {
		_, err := resolve(t, New(regSrv.Client(), nil, ""), regSrv)
		if !errors.Is(err, errRefusedAddress) {
			t.Fatalf("err = %v, want refused", err)
		}
		if reg.pages != 0 {
			t.Errorf("registry asked %d times, want 0", reg.pages)
		}
	})
	t.Run("name resolving to loopback, at dial time", func(t *testing.T) {
		c := New(tlsClient(t, regSrv), nil, "")
		c.lookup = loopbackDNS
		_, err := resolveRepo(t, c, named("registry.example", regSrv)+"/library/app")
		if !errors.Is(err, errRefusedAddress) {
			t.Fatalf("err = %v, want refused", err)
		}
		if reg.pages != 0 {
			t.Errorf("registry asked %d times, want 0", reg.pages)
		}
	})
	// A configured registry may be internal. Ports are exact: an entry without one is port 443 only.
	login := Login{User: "bot", Token: secretToken}
	n := newFakeNet()
	n.route("harbor.corp", "443", regSrv)
	n.route("harbor.corp", "8443", regSrv)
	for _, tc := range []struct {
		name, repository string
		creds            Creds
		ok               bool
	}{
		{"portless entry, image on 443", "harbor.corp/library/app", Creds{"harbor.corp": login}, true},
		{"portless entry, image on 8443", "harbor.corp:8443/library/app", Creds{"harbor.corp": login}, false},
		{"8443 entry, image on 8443", "harbor.corp:8443/library/app", Creds{"harbor.corp:8443": login}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := n.client(t, tc.creds)
			c.allowLoopback, c.scheme = false, "https"
			got, err := resolveRepo(t, c, tc.repository)
			if tc.ok && (err != nil || got != "1.0.0") {
				t.Errorf("Resolve = %q, %v; want 1.0.0", got, err)
			}
			if !tc.ok && !errors.Is(err, errRefusedAddress) {
				t.Errorf("err = %v, want refused", err)
			}
		})
	}
}

func TestRedirectToPlainHTTPRefused(t *testing.T) {
	target := serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Docker-Content-Digest", wantDigest)
	}))
	regSrv := httptest.NewTLSServer(&fakeRegistry{tags: []string{"1.0.0"}, redirect: target.URL})
	t.Cleanup(regSrv.Close)
	c := relax(New(regSrv.Client(), nil, ""))
	_, err := resolve(t, c, regSrv)
	if err == nil || !strings.Contains(err.Error(), "plain http") {
		t.Fatalf("err = %v, want the redirect refused", err)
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
		tok := &fakeToken{state: &tokenState{tok: secretBearer}}
		n, repository, _ := tokenSetup(t, "ghcr.io", "ghcr.io", tok)
		n.route("ghcr.io", "80", serve(t, &fakeRegistry{realm: "https://ghcr.io/token",
			token: &tokenState{tok: "other"}})) // accepts no token the token server issues
		_, err := resolveRepo(t, n.client(t, Creds{"ghcr.io": login}), repository)
		check(t, err, "ghcr.io: library/app: status 401")
		if len(tok.authz) == 0 || !strings.HasPrefix(tok.authz[0], "Basic ") {
			t.Errorf("token requests = %q, want the login sent", tok.authz)
		}
	})
	t.Run("token endpoint refuses", func(t *testing.T) {
		tok := &fakeToken{state: &tokenState{tok: secretBearer}, status: http.StatusUnauthorized}
		n, repository, _ := tokenSetup(t, "ghcr.io", "ghcr.io", tok)
		_, err := resolveRepo(t, n.client(t, Creds{"ghcr.io": login}), repository)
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
	t.Run("basic over plain http", func(t *testing.T) {
		regSrv := serve(t, &fakeRegistry{basic: true})
		_, err := resolve(t, newPlainClient(nil, Creds{hostOf(regSrv): login}), regSrv)
		check(t, err, "plain http")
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

	for in, wantSub := range map[string]string{
		"ghcr.io=" + secretToken: "ghcr.io",
		"ghcr.io=bot:" + secretToken + " GHCR.io:443=bot:" + secretToken: "configured twice",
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

func TestParseCredsNeverEchoesRightOfEquals(t *testing.T) {
	// A login pasted without its host: the token's base64 padding is the only "=".
	for _, in := range []string{"user:dG9rZW4=", "User:dG9rZW4=more"} {
		_, err := ParseCreds(in)
		if err == nil {
			t.Fatalf("ParseCreds(%q) succeeded", in)
		}
		if !strings.Contains(err.Error(), "entry ") {
			t.Errorf("ParseCreds(%q) = %q, want the entry's position", in, err)
		}
		for _, s := range []string{"dG9rZW4", "dg9yzw4", "more"} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("ParseCreds(%q) = %q, contains %q", in, err, s)
			}
		}
	}
}

// A repository nobody may read without a login is ErrLoginRequired on its way out of Inspect, and only that: a broken
// token endpoint, one that forbids everyone or a registry refusing the token it asked for is not. With a configured
// login refused before, it is ErrLoginRejected too.
func TestLoginRequired(t *testing.T) {
	creds := Creds{"ghcr.io": {User: "bot", Token: secretToken}}
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name               string
		login              int // the token endpoint's answer to a login; 0 with no login configured
		status             int // its answer to an anonymous request, 0 a token the registry does not accept
		required, rejected bool
		wantErr            string
	}{
		{"anonymous 401", 0, 401, true, false, "registry ghcr.io: team/app: token endpoint ghcr.io: status 401"},
		{"anonymous 403", 0, 403, false, false, "registry ghcr.io: team/app: token endpoint ghcr.io: status 403"},
		{"login 401, anonymous 401", 401, 401, true, true, "registry ghcr.io: team/app: token endpoint ghcr.io: status 401"},
		{"login 403, anonymous 401", 403, 401, true, true, "registry ghcr.io: team/app: token endpoint ghcr.io: status 401"},
		{"login 403, anonymous 403", 403, 403, false, false, "registry ghcr.io: team/app: token endpoint ghcr.io: status 403"},
		{"token endpoint down", 0, 500, false, false, "registry ghcr.io: team/app: token endpoint ghcr.io: status 500"},
		{"manifest 401", 0, 0, false, false, "registry ghcr.io: team/app: status 401"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tok := &fakeToken{state: &tokenState{tok: secretBearer}, status: tc.status, rejectLogin: tc.login}
			n, _, realm := tokenSetup(t, "ghcr.io", "ghcr.io", tok)
			n.route("ghcr.io", "80", serve(t, &fakeRegistry{realm: realm, token: &tokenState{tok: "other"}}))
			var c *Client
			asked := 1
			if tc.login != 0 {
				c, asked = n.client(t, creds), 2
			} else {
				c = n.client(t, nil)
			}
			c.SetLogger(slog.New(slog.DiscardHandler))
			_, err := c.Inspect(t.Context(), "ghcr.io/team/app", digest, "")
			if err == nil || err.Error() != tc.wantErr {
				t.Errorf("err = %v, want %q", err, tc.wantErr)
			}
			if req, rej := errors.Is(err, ErrLoginRequired), errors.Is(err, ErrLoginRejected); req != tc.required ||
				rej != tc.rejected {
				t.Errorf("required %v, rejected %v; want %v, %v", req, rej, tc.required, tc.rejected)
			}
			if tok.hits() != asked {
				t.Errorf("token endpoint asked %d times, want %d", tok.hits(), asked)
			}
		})
	}
	t.Run("basic, none configured", func(t *testing.T) {
		n := newFakeNet()
		n.route("harbor.corp", "80", serve(t, &fakeRegistry{basic: true}))
		_, err := n.client(t, nil).Inspect(t.Context(), "harbor.corp/team/app", digest, "")
		if !errors.Is(err, ErrLoginRequired) || errors.Is(err, ErrLoginRejected) ||
			err.Error() != "registry harbor.corp: team/app: basic login required, none configured" {
			t.Errorf("err = %v, want login required", err)
		}
	})
}

func TestRejectedLoginFallsBackToAnonymous(t *testing.T) {
	login := Login{User: "bot", Token: secretToken}
	tok := &fakeToken{state: &tokenState{tok: secretBearer}, rejectLogin: http.StatusUnauthorized}
	n, repository, _ := tokenSetup(t, "ghcr.io", "ghcr.io", tok)
	c := n.client(t, Creds{"ghcr.io": login})
	var logs bytes.Buffer
	c.SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))

	got, err := resolveRepo(t, c, repository)
	if err != nil || got != "1.0.0" {
		t.Fatalf("Resolve = %q, %v", got, err)
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("bot:"+secretToken))
	if want := []string{basic, ""}; !slices.Equal(tok.authz, want) {
		t.Errorf("token requests = %q, want login then anonymous", tok.authz)
	}
	out := logs.String()
	if !strings.Contains(out, "level=WARN") {
		t.Errorf("log = %q, want a warning", out)
	}
	for _, s := range []string{secretToken, secretBearer, basic} {
		if strings.Contains(out, s) {
			t.Errorf("log %q contains %q", out, s)
		}
	}
}
