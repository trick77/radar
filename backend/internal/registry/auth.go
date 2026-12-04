package registry

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
)

// maxTokenBody caps a token endpoint's response.
const maxTokenBody = 1 << 20

// Creds maps a registry host ("ghcr.io", "docker.io") to its login.
type Creds map[string]Login

// Login is a registry account: user name and a token or password.
type Login struct{ User, Token string }

// realmAliases maps a token realm host to the registry host whose login it takes.
var realmAliases = map[string]string{"auth.docker.io": "docker.io"}

// ParseCreds reads "host=user:token host=user:token" (space separated). An empty string gives an empty map.
// Faults name the entry's host only, never the secret.
func ParseCreds(s string) (Creds, error) {
	creds := Creds{}
	for i, entry := range strings.Fields(s) {
		host, login, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("registry creds: entry %d: want host=user:token", i+1)
		}
		host = strings.ToLower(host)
		if host == "" {
			return nil, fmt.Errorf("registry creds: entry %d: empty host", i+1)
		}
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
		l, ok := c.creds[r.host]
		if !ok {
			return "", fmt.Errorf("registry %s: %s: basic login required, none configured", r.host, r.path)
		}
		if c.scheme != "https" {
			return "", fmt.Errorf("registry %s: %s: basic login refused over plain http", r.host, r.path)
		}
		return basicAuth(l), nil
	}
	return "", statusErr(r, http.StatusUnauthorized)
}

// fetchToken gets a pull token for r from the challenge's realm. The login goes along only to an https realm whose
// host has one configured: a registry pointing its realm at a foreign host never receives a login.
func (c *Client) fetchToken(ctx context.Context, r repo, params map[string]string) (string, error) {
	realm, err := url.Parse(params["realm"])
	if err != nil || (realm.Scheme != "https" && realm.Scheme != "http") || realm.Host == "" {
		return "", fmt.Errorf("registry %s: %s: unusable token realm", r.host, r.path)
	}
	q := realm.Query()
	if s := params["service"]; s != "" {
		q.Set("service", s)
	}
	q.Set("scope", "repository:"+r.path+":pull")
	realm.RawQuery = q.Encode()
	realmHost := strings.ToLower(realm.Host)

	l, withLogin := c.loginForRealm(realmHost)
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
	}
	return tok, err
}

// loginRejectedError is a token endpoint answering 401 or 403.
type loginRejectedError struct{ msg string }

func (e *loginRejectedError) Error() string { return e.msg }

// rejectedMark is the c.auth value marking a host whose rejected login was logged. Its key has an empty path, which
// no repository has (parseRepository), so it never stands in for an Authorization value.
const rejectedMark = "login-rejected"

// warnRejected logs a rejected login once per registry host for the Client's lifetime, through slog's default logger;
// host only, never the login.
func (c *Client) warnRejected(host string) {
	key := authKey{host: host}
	c.mu.Lock()
	first := c.auth[key] != rejectedMark
	c.auth[key] = rejectedMark
	c.mu.Unlock()
	if first {
		slog.Warn("registry login rejected, continuing anonymously", "registry", host)
	}
}

// requestToken asks the token endpoint once, with auth as Authorization unless "". A 401 or 403 is a
// *loginRejectedError.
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
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return "", &loginRejectedError{msg: msg}
		}
		return "", errors.New(msg)
	}
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	// The decode error is dropped: it can quote the body, which holds the token.
	if readJSON(resp.Body, maxTokenBody, &body) != nil {
		return "", fmt.Errorf("registry %s: %s: token endpoint %s: unreadable response", r.host, r.path, realmHost)
	}
	tok := body.Token
	if tok == "" {
		tok = body.AccessToken
	}
	if tok == "" {
		return "", fmt.Errorf("registry %s: %s: token endpoint %s: no token", r.host, r.path, realmHost)
	}
	return "Bearer " + tok, nil
}

// loginForRealm looks a login up by the realm's host, auth.docker.io standing for docker.io. Keyed by the realm, not
// the registry: lscr.io answers with realm https://ghcr.io/token and takes the ghcr.io login.
func (c *Client) loginForRealm(host string) (Login, bool) {
	host = strings.TrimSuffix(host, ":443")
	if alias, ok := realmAliases[host]; ok {
		host = alias
	}
	l, ok := c.creds[host]
	return l, ok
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
