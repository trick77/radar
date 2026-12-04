// Package registry resolves a container image digest to the version tag that carries the same digest, by asking the
// image's registry over the OCI distribution API v2.
package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// maxPages caps the tags/list pagination. Docker Hub returns every tag on one page (library/wordpress: 6144
	// tags, 2026-12-04); paginating registries answer n=1000 per page.
	maxPages = 20
	pageSize = "1000"
	// maxBody caps one response body read: a tags page, a discarded manifest.
	maxBody = 8 << 20
	// maxVersions is how many distinct versions one Resolve asks, newest first after its skip.
	maxVersions = 25

	// manifestAccept must list the index types: without them a registry answers a multi-arch tag with the digest
	// of one platform's manifest, and a reported repo digest (the index's) never matches.
	manifestAccept = "application/vnd.oci.image.index.v1+json, " +
		"application/vnd.docker.distribution.manifest.list.v2+json, " +
		"application/vnd.oci.image.manifest.v1+json, " +
		"application/vnd.docker.distribution.manifest.v2+json"
)

// tagPattern is the OCI distribution tag grammar. A registry's tag list is untrusted: a tag outside it (a "/" or
// "..") would change the manifest request's path.
var tagPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)

// Client asks registries. Zero value is not usable; use New.
//
// The registry host of a lookup comes from an image name an agent reported, and a "**/name" pattern matches any host:
// one enrolled host could make the hub connect wherever it likes. So every connection (registry, token realm,
// redirect) is dialled only to an address checked at dial time: never loopback, private, link-local, CGNAT or
// unspecified (IPv4-mapped included), except for a host the operator configured a login for (their own Harbor).
type Client struct {
	hc        *http.Client
	creds     Creds
	userAgent string
	scheme    string       // "https"; tests talk to plain-http fakes
	log       *slog.Logger // nil = slog.Default(); see SetLogger
	// allowLoopback lets tests reach 127.0.0.1 httptest servers; false in production.
	allowLoopback bool
	// lookup resolves a host name; nil = the system resolver. Tests point every name at 127.0.0.1.
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)

	mu       sync.Mutex
	auth     map[authKey]string // Authorization value per registry host and repository
	rejected map[string]bool    // registry hosts whose rejected login was logged
}

// errRefusedAddress is a connection the address check refused.
var errRefusedAddress = errors.New("refusing to connect to a loopback, private or link-local address")

// cgnat and thisNetwork are the IPv4 ranges netip has no predicate for.
var (
	cgnat       = netip.MustParsePrefix("100.64.0.0/10")
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
)

// internal reports whether ip is an address the hub must not be talked into: loopback, private, link-local, CGNAT,
// unspecified (an IPv4-mapped IPv6 address is judged as its IPv4 address).
func internal(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || cgnat.Contains(ip) || thisNetwork.Contains(ip)
}

// hostname is a host[:port] without its port and brackets, lowercased.
func hostname(hostport string) string {
	return strings.ToLower((&url.URL{Host: hostport}).Hostname())
}

// configured reports whether the operator configured a login for host (by name, any port): only such a host may
// sit on an internal address.
func (c *Client) configured(host string) bool {
	for k := range c.creds {
		if hostname(k) == host {
			return true
		}
	}
	return false
}

// allowed reports whether the hub may connect to ip for host.
func (c *Client) allowed(host string, ip netip.Addr) bool {
	ip = ip.Unmap()
	return !internal(ip) || c.allowLoopback && ip.IsLoopback() || c.configured(host)
}

// checkLiteral refuses a registry host that is an internal IP literal before any request.
func (c *Client) checkLiteral(r repo) error {
	h := hostname(r.endpoint)
	if ip, err := netip.ParseAddr(h); err == nil && !c.allowed(h, ip) {
		return fmt.Errorf("registry %s: %s: %w", r.host, r.path, errRefusedAddress)
	}
	return nil
}

// resolve is host's addresses: the literal itself, else what lookup answers.
func (c *Client) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	if c.lookup != nil {
		return c.lookup(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// guardedDial resolves the host, refuses it when any of its addresses is not allowed, and dials the checked addresses
// themselves through inner, so neither DNS rebinding nor a redirect can reach an address the check did not see.
func (c *Client) guardedDial(inner func(ctx context.Context, network, addr string) (net.Conn, error)) func(
	ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		host := strings.ToLower(h)
		ips, err := c.resolve(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%s: no address", host)
		}
		for _, ip := range ips {
			if !c.allowed(host, ip) {
				return nil, fmt.Errorf("%s: %w", host, errRefusedAddress)
			}
		}
		var lastErr error
		for _, ip := range ips {
			conn, err := inner(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

// guard is hc with its transport's dial behind guardedDial. hc's Transport is used when it is an *http.Transport (a
// clone), else the default transport is. No proxy: it would connect for the hub, past the address check. A redirect
// must stay on https.
func (c *Client) guard(hc *http.Client) *http.Client {
	cl := http.Client{Timeout: 30 * time.Second}
	if hc != nil {
		cl = *hc
	}
	var tr *http.Transport
	if t, ok := cl.Transport.(*http.Transport); ok {
		tr = t.Clone()
	} else {
		tr = http.DefaultTransport.(*http.Transport).Clone()
	}
	inner := tr.DialContext
	if inner == nil {
		d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		inner = d.DialContext
	}
	tr.DialContext = c.guardedDial(inner)
	tr.DialTLSContext = nil
	tr.Proxy = nil
	cl.Transport = tr
	prev := cl.CheckRedirect
	cl.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" && req.URL.Scheme != c.scheme {
			return errors.New("redirect to plain http refused")
		}
		if prev != nil {
			return prev(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &cl
}

// SetLogger sends the Client's warnings to l instead of slog's default logger. Call it before the first Resolve.
func (c *Client) SetLogger(l *slog.Logger) { c.log = l }

// logger is the logger SetLogger set, else slog's default.
func (c *Client) logger() *slog.Logger {
	if c.log != nil {
		return c.log
	}
	return slog.Default()
}

type authKey struct{ host, path string }

// New returns a Client sending its requests through a copy of hc (nil: a client with a 30 s timeout) whose dial
// checks every address (see Client). creds holds the logins per registry host; userAgent ("" for none) goes with
// every request.
func New(hc *http.Client, creds Creds, userAgent string) *Client {
	cp := make(Creds, len(creds))
	for host, l := range creds {
		cp[strings.ToLower(host)] = l
	}
	c := &Client{creds: cp, userAgent: userAgent, scheme: "https", auth: map[authKey]string{},
		rejected: map[string]bool{}}
	c.hc = c.guard(hc)
	return c
}

// repo is a parsed repository: host as configured ("docker.io"), path below it, endpoint the host asked.
type repo struct{ host, path, endpoint string }

func parseRepository(s string) (repo, error) {
	host, path, ok := strings.Cut(s, "/")
	if !ok || host == "" || path == "" || strings.Contains(path, "..") {
		return repo{}, fmt.Errorf("registry: repository %q is not host/path", s)
	}
	host = strings.ToLower(host)
	endpoint := host
	if host == "docker.io" {
		endpoint = "registry-1.docker.io"
	}
	return repo{host: host, path: path, endpoint: endpoint}, nil
}

// Resolve returns the version among candidates whose tag has the digest, "" when none has.
//
// repository is the normalised form (docker.io/library/wordpress, ghcr.io/berriai/litellm), digest the image's repo
// digest (sha256:..., the index's for a multi-arch image). valid reports whether a tag is a version of the product and
// returns it normalised (the rule the caller uses for tags elsewhere); tags of one version are grouped. less reports
// whether version a is older than version b. The distinct versions are ordered newest first; skip of them are passed
// over and the next 25 are asked, one tag each: the bare tag (the version itself or "v" + version), else the
// version's shortest tag. next is the skip that continues the search with older versions, 0 when none remain (always 0
// with a version found). A missing repository or tag is no error; a refused login, a rate limit (429), a refused
// address or another unexpected status is.
func (c *Client) Resolve(ctx context.Context, repository, digest string, skip int,
	valid func(tag string) (version string, ok bool), less func(a, b string) bool) (version string, next int, err error) {
	r, err := parseRepository(repository)
	if err != nil {
		return "", 0, err
	}
	if digest == "" {
		return "", 0, fmt.Errorf("registry %s: %s: empty digest", r.host, r.path)
	}
	if err := c.checkLiteral(r); err != nil {
		return "", 0, err
	}
	tags, found, err := c.tags(ctx, r)
	if err != nil || !found {
		return "", 0, err
	}
	all := candidates(tags, valid, less)
	skip = max(skip, 0)
	if skip >= len(all) {
		return "", 0, nil
	}
	end := min(skip+maxVersions, len(all))
	for _, cand := range all[skip:end] {
		d, err := c.manifestDigest(ctx, r, cand.tag)
		if err != nil {
			return "", 0, err
		}
		if d == digest {
			return cand.version, 0, nil
		}
	}
	if end < len(all) {
		return "", end, nil
	}
	return "", 0, nil
}

type candidate struct{ version, tag string }

// candidates picks one tag per valid version, every version newest first. Variant tags (7.1.5-php8.3-fpm-alpine)
// carry other digests than the bare tag, which "latest" shares.
func candidates(tags []string, valid func(string) (string, bool), less func(a, b string) bool) []candidate {
	byVersion := map[string]string{}
	for _, tag := range tags {
		if !tagPattern.MatchString(tag) {
			continue
		}
		v, ok := valid(tag)
		if !ok || v == "" {
			continue
		}
		cur, seen := byVersion[v]
		switch {
		case !seen:
			byVersion[v] = tag
		case bare(cur, v):
		case bare(tag, v), len(tag) < len(cur), len(tag) == len(cur) && tag < cur:
			byVersion[v] = tag
		}
	}
	versions := make([]string, 0, len(byVersion))
	for v := range byVersion {
		versions = append(versions, v)
	}
	slices.Sort(versions) // a deterministic order among versions less ranks equal
	slices.SortStableFunc(versions, func(a, b string) int {
		switch {
		case less(b, a):
			return -1
		case less(a, b):
			return 1
		}
		return 0
	})
	out := make([]candidate, len(versions))
	for i, v := range versions {
		out[i] = candidate{version: v, tag: byVersion[v]}
	}
	return out
}

func bare(tag, version string) bool { return tag == version || tag == "v"+version }

// tags reads the repository's tag list, following Link pagination. found is false for a missing repository.
func (c *Client) tags(ctx context.Context, r repo) (tags []string, found bool, err error) {
	u := c.url(r, "/v2/"+r.path+"/tags/list")
	u.RawQuery = "n=" + pageSize
	for page := 0; page < maxPages && u != nil; page++ {
		resp, err := c.do(ctx, r, http.MethodGet, u, "")
		if err != nil {
			return nil, false, err
		}
		switch resp.StatusCode {
		case http.StatusOK:
		case http.StatusNotFound:
			discard(resp)
			return nil, false, nil
		default:
			discard(resp)
			return nil, false, statusErr(r, resp.StatusCode)
		}
		var body struct {
			Tags []string `json:"tags"`
		}
		err = readJSON(resp.Body, maxBody, &body)
		_ = resp.Body.Close()
		if err != nil {
			return nil, false, fmt.Errorf("registry %s: %s: tags list: %w", r.host, r.path, err)
		}
		tags = append(tags, body.Tags...)
		u = nextLink(u, resp.Header.Get("Link"))
	}
	return tags, true, nil
}

// nextLink returns the rel="next" target of a Link header, nil when there is none or it leaves the registry (the
// cached Authorization would go along).
func nextLink(cur *url.URL, header string) *url.URL {
	for part := range strings.SplitSeq(header, ",") {
		part = strings.TrimSpace(part)
		if !strings.HasPrefix(part, "<") {
			continue
		}
		end := strings.Index(part, ">")
		if end < 0 {
			continue
		}
		next := false
		for param := range strings.SplitSeq(part[end+1:], ";") {
			k, v, _ := strings.Cut(strings.TrimSpace(param), "=")
			if strings.EqualFold(k, "rel") && strings.EqualFold(strings.Trim(v, `"`), "next") {
				next = true
			}
		}
		if !next {
			continue
		}
		u, err := cur.Parse(part[1:end])
		if err != nil || u.Scheme != cur.Scheme || u.Host != cur.Host {
			return nil
		}
		return u
	}
	return nil
}

// manifestDigest returns the digest a tag points at, "" for a missing tag or a response without digest.
func (c *Client) manifestDigest(ctx context.Context, r repo, tag string) (string, error) {
	u := c.url(r, "/v2/"+r.path+"/manifests/"+tag)
	code, d, err := c.manifestHeader(ctx, r, http.MethodHead, u)
	if err == nil && code == http.StatusMethodNotAllowed {
		code, d, err = c.manifestHeader(ctx, r, http.MethodGet, u)
	}
	if err != nil {
		return "", err
	}
	switch code {
	case http.StatusOK:
		return d, nil
	case http.StatusNotFound:
		return "", nil
	}
	return "", statusErr(r, code)
}

// manifestHeader sends one manifest request and returns its status and Docker-Content-Digest; a GET body is
// discarded.
func (c *Client) manifestHeader(ctx context.Context, r repo, method string, u *url.URL) (code int, digest string, err error) {
	resp, err := c.do(ctx, r, method, u, manifestAccept)
	if err != nil {
		return 0, "", err
	}
	discard(resp)
	return resp.StatusCode, resp.Header.Get("Docker-Content-Digest"), nil
}

func (c *Client) url(r repo, path string) *url.URL {
	return &url.URL{Scheme: c.scheme, Host: r.endpoint, Path: path}
}

// do sends a request with the repository's cached Authorization. A 401 runs the challenge once (a fresh token, or
// Basic) and retries; a 401 or 403 after that is an error. The caller closes the body.
func (c *Client) do(ctx context.Context, r repo, method string, u *url.URL, accept string) (*http.Response, error) {
	key := authKey{r.host, r.path}
	c.mu.Lock()
	auth := c.auth[key]
	c.mu.Unlock()

	resp, err := c.send(ctx, r, method, u, accept, auth)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	challenge := resp.Header.Get("WWW-Authenticate")
	discard(resp)
	if auth, err = c.authorize(ctx, r, challenge); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.auth[key] = auth
	c.mu.Unlock()

	if resp, err = c.send(ctx, r, method, u, accept, auth); err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		discard(resp)
		return nil, statusErr(r, resp.StatusCode)
	}
	return resp, nil
}

func (c *Client) send(ctx context.Context, r repo, method string, u *url.URL, accept, auth string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("registry %s: %s: build request", r.host, r.path)
	}
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, transportErr(r, err)
	}
	return resp, nil
}

// transportErr drops the *url.Error wrapper: it quotes the request URL.
func transportErr(r repo, err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return fmt.Errorf("registry %s: %s: %w", r.host, r.path, err)
}

func statusErr(r repo, code int) error {
	if code == http.StatusTooManyRequests {
		return fmt.Errorf("registry %s: %s: rate limited (status 429)", r.host, r.path)
	}
	return fmt.Errorf("registry %s: %s: status %d", r.host, r.path, code)
}

var errTooLarge = errors.New("response body too large")

// readJSON decodes at most limit bytes of body into v.
func readJSON(body io.Reader, limit int64, v any) error {
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return errTooLarge
	}
	return json.Unmarshal(data, v)
}

// discard reads up to maxBody of a body, so the connection can be reused, and closes it.
func discard(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
	_ = resp.Body.Close()
}
