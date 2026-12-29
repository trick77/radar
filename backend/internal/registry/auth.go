package registry

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// maxTokenBody caps a token endpoint's response.
const maxTokenBody = 1 << 20

// Creds maps a registry host ("ghcr.io", "docker.io") to its login.
type Creds map[string]Login

// Login is a registry account: user name and a token or password.
type Login struct{ User, Token string }

// realmAliases are the token realm hosts a registry host may name besides itself and its parent and child domains.
var realmAliases = map[string][]string{
	"docker.io":            {"auth.docker.io"},
	"registry-1.docker.io": {"auth.docker.io"},
	"lscr.io":              {"ghcr.io"},
}

// loginAliases are the registry hosts that take another configured host's login: the alias table read the other way.
var loginAliases = map[string]string{
	"registry-1.docker.io": "docker.io",
	"index.docker.io":      "docker.io",
	"lscr.io":              "ghcr.io",
}

// aliasRealms are the only realm hosts a login taken through loginAliases goes to: the alias target's own token
// host. A realm the alias host merely fits (lscr.io's own domain) is not the target's and gets no login.
var aliasRealms = map[string][]string{
	"docker.io": {"auth.docker.io"},
	"ghcr.io":   {"ghcr.io"},
}

// plausibleHost is what a configured host looks like: letters, digits, dots and dashes, an optional port.
var plausibleHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]+)?$`)

// ParseCreds reads "host=user:token host=user:token" (space separated). An empty string gives an empty map. A host
// without a port stands for port 443 only (harbor.corp:443 is the same entry); harbor.corp:8443 is another.
// A fault names the entry's host when it looks like one, else the entry's position; never anything right of "=".
func ParseCreds(s string) (Creds, error) {
	creds := Creds{}
	for i, entry := range strings.Fields(s) {
		host, login, ok := strings.Cut(entry, "=")
		host = strings.ToLower(host)
		if !ok || !plausibleHost.MatchString(host) {
			return nil, fmt.Errorf("registry creds: entry %d: want host=user:token", i+1)
		}
		host = canonHost(host)
		user, token, ok := strings.Cut(login, ":")
		if !ok {
			return nil, fmt.Errorf("registry creds: %s: want user:token", host)
		}
		if user == "" || token == "" {
			return nil, fmt.Errorf("registry creds: %s: empty user or token", host)
		}
		if _, dup := creds[host]; dup {
			return nil, fmt.Errorf("registry creds: %s: configured twice", host)
		}
		creds[host] = Login{User: user, Token: token}
	}
	return creds, nil
}

// authorize answers a 401's WWW-Authenticate challenge with an Authorization value.
func (c *Client) authorize(ctx context.Context, r repo, challenge string) (string, error) {
	scheme, params := parseChallenge(challenge)
	switch strings.ToLower(scheme) {
	case "bearer":
		return c.fetchToken(ctx, r, params)
	case "basic":
		// The challenge comes from the registry itself: only a login configured for exactly that host and port.
		l, viaAlias, ok := c.loginFor(r.host)
		if !ok || viaAlias {
			return "", &loginRequiredError{msg: fmt.Sprintf("registry %s: %s: basic login required, none configured",
				r.host, r.path)}
		}
		if c.scheme != "https" {
			return "", fmt.Errorf("registry %s: %s: basic login refused over plain http", r.host, r.path)
		}
		return basicAuth(l), nil
	}
	return "", statusErr(r, http.StatusUnauthorized)
}

// fetchToken gets a pull token for r from the challenge's realm. The realm must be https and belong to the registry
// (realmFits): the challenge comes from a host an agent named, and the hub must not be sent to fetch from anywhere
// else. The login goes along only when the operator configured one for the registry host itself (loginFor): a
// registry nobody configured asks its realm anonymously, even when that realm is a configured host's. A login taken
// through the alias table (lscr.io → ghcr.io) goes only to the alias target's token host (aliasRealms).
func (c *Client) fetchToken(ctx context.Context, r repo, params map[string]string) (string, error) {
	realm, err := url.Parse(params["realm"])
	if err != nil || realm.Host == "" {
		return "", fmt.Errorf("registry %s: %s: unusable token realm", r.host, r.path)
	}
	realmHost := hostname(realm.Host)
	if realm.Scheme != "https" && realm.Scheme != c.scheme {
		return "", fmt.Errorf("registry %s: %s: token realm on %s refused: not https", r.host, r.path, realmHost)
	}
	if !realmFits(r, realmHost) {
		return "", fmt.Errorf("registry %s: %s: token realm on %s refused: not the registry's", r.host, r.path,
			realmHost)
	}
	q := realm.Query()
	if s := params["service"]; s != "" {
		q.Set("service", s)
	}
	q.Set("scope", "repository:"+r.path+":pull")
	realm.RawQuery = q.Encode()

	l, viaAlias, withLogin := c.loginFor(r.host)
	if viaAlias {
		withLogin = slices.Contains(aliasRealms[loginAliases[canonHost(r.host)]], realmHost)
	}
	withLogin = withLogin && realm.Scheme == "https"
	auth := ""
	if withLogin {
		auth = basicAuth(l)
	}
	tok, err := c.requestToken(ctx, r, realm, realmHost, auth)
	var rejected *loginRejectedError
	if withLogin && errors.As(err, &rejected) {
		// A wrong or wrong-typed token (a fine-grained GitHub token on ghcr.io) must not be worse than none: public
		// images still resolve anonymously.
		c.warnRejected(r.host)
		tok, err = c.requestToken(ctx, r, realm, realmHost, "")
		var required *loginRequiredError
		if errors.As(err, &required) {
			required.rejected = true
		}
	}
	return tok, err
}

var (
	// ErrLoginRequired is in the chain of an error saying that a repository is not served anonymously and no
	// configured login opens it: the token endpoint answered the anonymous request 401, or the registry wants a Basic
	// login and none is configured. The registry itself answers, so other repositories on it may be fine. An anonymous
	// 403 is not one: a host that forbids everyone (an IP block, a WAF) says nothing about the repository.
	ErrLoginRequired = errors.New("registry login required")
	// ErrLoginRejected is in the chain of an ErrLoginRequired whose configured login the token endpoint refused before
	// it refused the anonymous request.
	ErrLoginRejected = errors.New("registry login rejected")
)

// loginRequiredError is an ErrLoginRequired with the text of what was refused, an ErrLoginRejected too when rejected.
type loginRequiredError struct {
	msg      string
	rejected bool
}

func (e *loginRequiredError) Error() string { return e.msg }

func (e *loginRequiredError) Unwrap() []error {
	if e.rejected {
		return []error{ErrLoginRequired, ErrLoginRejected}
	}
	return []error{ErrLoginRequired}
}

// loginRejectedError is a token endpoint answering 401 or 403 to a login.
type loginRejectedError struct{ msg string }

func (e *loginRejectedError) Error() string { return e.msg }

// warnRejected logs a rejected login once per registry host for the Client's lifetime; host only, never the login.
func (c *Client) warnRejected(host string) {
	c.mu.Lock()
	first := !c.rejected[host]
	if first && len(c.rejected) >= maxCached {
		clear(c.rejected)
	}
	c.rejected[host] = true
	c.mu.Unlock()
	if first {
		c.logger().Warn("registry login rejected, continuing anonymously", "registry", host)
	}
}

// requestToken asks the token endpoint once, with auth as Authorization unless "". A 401 or 403 to a login is a
// *loginRejectedError, a 401 to an anonymous request a *loginRequiredError.
func (c *Client) requestToken(ctx context.Context, r repo, realm *url.URL, realmHost, auth string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return "", fmt.Errorf("registry %s: %s: build token request", r.host, r.path)
	}
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return "", transportErr(r, err)
	}
	defer discard(resp)
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("registry %s: %s: token endpoint %s: status %d", r.host, r.path, realmHost, resp.StatusCode)
		switch {
		case auth == "" && resp.StatusCode == http.StatusUnauthorized:
			return "", &loginRequiredError{msg: msg}
		case auth != "" && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden):
			return "", &loginRejectedError{msg: msg}
		}
		return "", errors.New(msg)
	}
	// Keys are matched exactly: encoding/json would also read "Token" (a cloud metadata answer's field) into token.
	// The decode error is dropped: it can quote the body, which holds the token.
	var body map[string]json.RawMessage
	if readJSON(resp.Body, maxTokenBody, &body) != nil {
		return "", fmt.Errorf("registry %s: %s: token endpoint %s: unreadable response", r.host, r.path, realmHost)
	}
	tok := jsonString(body["token"])
	if tok == "" {
		tok = jsonString(body["access_token"])
	}
	if tok == "" {
		return "", fmt.Errorf("registry %s: %s: token endpoint %s: no token", r.host, r.path, realmHost)
	}
	return "Bearer " + tok, nil
}

// jsonString is raw as a JSON string, "" when it is none.
func jsonString(raw json.RawMessage) string {
	var s string
	if len(raw) == 0 || json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

// realmFits reports whether a token realm on realmHost belongs to registry r: the registry host (or the host asked,
// registry-1.docker.io for docker.io) itself, a parent or child domain of it on a dot boundary (registry.gitlab.com
// and gitlab.com), or a realm the alias table names (auth.docker.io for Docker Hub, ghcr.io for lscr.io).
func realmFits(r repo, realmHost string) bool {
	for _, h := range []string{hostname(r.host), hostname(r.endpoint)} {
		if related(h, realmHost) || slices.Contains(realmAliases[h], realmHost) {
			return true
		}
	}
	return false
}

// related reports whether two host names are equal or one is a parent domain of the other on a dot boundary. An IP
// literal is related only to itself, and a bare top-level name ("com") is no parent.
func related(a, b string) bool {
	if a == b {
		return true
	}
	if _, err := netip.ParseAddr(a); err == nil {
		return false
	}
	if _, err := netip.ParseAddr(b); err == nil {
		return false
	}
	return strings.HasSuffix(a, "."+b) && strings.Contains(b, ".") ||
		strings.HasSuffix(b, "."+a) && strings.Contains(a, ".")
}

// loginFor is the login for a registry host: the one configured for exactly that host and port (canonHost), else,
// for a host on port 443, the one of the host it is an alias of (lscr.io takes ghcr.io's, registry-1.docker.io
// docker.io's; viaAlias true, see aliasRealms).
func (c *Client) loginFor(host string) (l Login, viaAlias, ok bool) {
	key := canonHost(host)
	if l, ok := c.creds[key]; ok {
		return l, false, true
	}
	if target, found := loginAliases[key]; found {
		l, ok := c.creds[target]
		return l, ok, ok
	}
	return Login{}, false, false
}

func basicAuth(l Login) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(l.User+":"+l.Token))
}

// parseChallenge splits a WWW-Authenticate value into its scheme and lower-cased parameters.
func parseChallenge(h string) (scheme string, params map[string]string) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(h), " ")
	params = map[string]string{}
	for {
		rest = strings.TrimLeft(rest, " ,")
		key, after, ok := strings.Cut(rest, "=")
		if !ok {
			return scheme, params
		}
		key = strings.ToLower(strings.TrimSpace(key))
		var val string
		if strings.HasPrefix(after, `"`) {
			var b strings.Builder
			i := 1
			for ; i < len(after) && after[i] != '"'; i++ {
				if after[i] == '\\' && i+1 < len(after) {
					i++
				}
				b.WriteByte(after[i])
			}
			val, rest = b.String(), after[min(i+1, len(after)):]
		} else {
			val, rest, _ = strings.Cut(after, ",")
			val = strings.TrimSpace(val)
		}
		params[key] = val
	}
}
