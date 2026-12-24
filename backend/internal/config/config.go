// Package config reads the hub's configuration from BACKEND_* environment variables.
package config

import (
	"net/url"
	"strings"
	"time"

	"github.com/trick77/ship/kit/env"

	"github.com/trick77/radar/internal/registry"
)

// Poll interval defaults and floor.
const (
	DefaultPollFast  = 15 * time.Minute
	DefaultPollSlow  = time.Hour
	DefaultPollDaily = 24 * time.Hour
	// MinPoll is the shortest accepted poll interval: the sources rate-limit, a typo like "1s" must not hammer them.
	MinPoll = time.Minute
)

// Host silence defaults and floor.
const (
	DefaultHostDropAfter = 7 * 24 * time.Hour
	// MinHostDropAfter keeps an agent that reports a few times a day from dropping out between two reports. It must
	// not be below the inventory's absence grace (a container stopped or a socket failing for up to a day keeps its
	// version): a report deletes every row older than the drop age, so a shorter one would resolve findings that
	// reopen and alert again when the container is back.
	MinHostDropAfter = 24 * time.Hour
)

// MaxAdminTokenBytes bounds BACKEND_ADMIN_TOKEN. The login form caps its body at four times this, so a token this
// long still fits with every byte url-encoded as %XX. `openssl rand -hex 32`, the documented way to make one, is 64.
const MaxAdminTokenBytes = 2 << 10

// MinAdminTokenBytes is the shortest accepted BACKEND_ADMIN_TOKEN: it signs every session cookie and opens /api/v1 as
// Bearer, so a guessable one hands out the whole UI.
const MinAdminTokenBytes = 32

// OIDCConfig holds the OpenID Connect settings for browser sign-in. No group or role field: everyone who gets in is
// an admin; who may reach Radar at all is the identity provider's authorization policy on this client.
type OIDCConfig struct {
	// Issuer is kept byte for byte: go-oidc compares it exactly with the discovery document, and Authentik's ends in
	// "/".
	Issuer       string
	ClientID     string
	ClientSecret string
}

// Enabled reports whether browser sign-in is configured. The issuer alone is the switch: setting it and forgetting a
// credential is a misconfiguration Load rejects, not a silent fallback to token-only sign-in.
func (c OIDCConfig) Enabled() bool { return c.Issuer != "" }

// Config holds the hub's runtime settings.
type Config struct {
	// AdminToken is the fallback sign-in, the Bearer token of /api/v1 and the session cookie's signing key. Required
	// even with OIDC: it is the way back in when the identity provider is down. Never log it.
	AdminToken string
	// OIDC is the optional browser sign-in; zero value = the admin token is the only credential.
	OIDC OIDCConfig
	// Addr is the HTTP listen address, host:port (":8080" for every interface).
	Addr string
	// DataDir holds the hub's state.
	DataDir string
	// ConfDir holds the operator's configuration files.
	ConfDir string
	// GitHubToken authenticates the GitHub advisory API; "" = unauthenticated (60 requests per hour).
	GitHubToken string
	// NVDKey is the NVD API key; "" = anonymous (5 requests per 30 seconds).
	NVDKey string
	// PollFast, PollSlow and PollDaily are the poller's three intervals.
	PollFast, PollSlow, PollDaily time.Duration
	// Offline keeps the poller from starting, for local UI work on a prepared database.
	Offline bool
	// NotifyURLs are the shoutrrr URLs of the notification channels; none = alerts are stored, not sent. They hold
	// credentials: never log them.
	NotifyURLs []string
	// PublicURL is where Radar is reached from outside, "https://radar.example.org" without a trailing slash; ""
	// leaves the links out of the alerts.
	PublicURL string
	// MuteSecret signs the mute links; "" = a key generated into the data dir.
	MuteSecret string
	// LLMModel is the llmwire model id that writes the vuln texts; "" = no texts. Its endpoint and key come from
	// llmwire's own LLMWIRE_* variables.
	LLMModel string
	// HostDropAfter is how long a host may stay silent before what its agent reported stops counting as running.
	HostDropAfter time.Duration
	// RegistryAuth holds the registry logins for resolving image digests to versions, by registry host; nil =
	// anonymous everywhere. They hold credentials: never log them.
	RegistryAuth registry.Creds
	// MCPToken is the Bearer token of the read-only MCP server at /mcp; "" serves no /mcp. It opens nothing else and
	// must differ from AdminToken, so handing it to an agent hands out no sign-in. Never log it.
	MCPToken string
	// HookURL is where a new patchable finding of an own image is POSTed, with HookToken as Bearer; both or neither,
	// "" sends nothing. The token is a credential: never log it.
	HookURL, HookToken string
	// TrustedProxies is how many proxies in front append to X-Forwarded-For; 0 = the header is ignored.
	TrustedProxies int
}

// Load reads the configuration through lookup (os.Getenv in production, a map in tests) and reports every fault at
// once.
func Load(lookup func(string) string) (Config, error) {
	r := env.New(lookup)
	cfg := Config{
		Addr:        r.String("BACKEND_ADDR", ":8080"),
		DataDir:     r.String("BACKEND_DATA_DIR", "data"),
		ConfDir:     r.String("BACKEND_CONF_DIR", "conf"),
		GitHubToken: r.String("BACKEND_GITHUB_TOKEN", ""),
		NVDKey:      r.String("BACKEND_NVD_API_KEY", ""),
		PollFast:    pollInterval(r, "BACKEND_POLL_FAST", DefaultPollFast),
		PollSlow:    pollInterval(r, "BACKEND_POLL_SLOW", DefaultPollSlow),
		PollDaily:   pollInterval(r, "BACKEND_POLL_DAILY", DefaultPollDaily),
		Offline:     r.Bool("BACKEND_OFFLINE", false),
		NotifyURLs:  notifyURLs(r.String("BACKEND_NOTIFY_URLS", "")),
		PublicURL:   publicURL(r, "BACKEND_PUBLIC_URL"),
		MuteSecret:  r.String("BACKEND_MUTE_SECRET", ""),
		LLMModel:    r.String("BACKEND_LLM_MODEL", ""),
		HostDropAfter: minDuration(r, "BACKEND_HOST_DROP_AFTER", DefaultHostDropAfter,
			MinHostDropAfter),
		RegistryAuth: registryAuth(r, "BACKEND_REGISTRY_AUTH"),
		AdminToken:   r.Required("BACKEND_ADMIN_TOKEN"),
		MCPToken:     r.String("BACKEND_MCP_TOKEN", ""),
		HookURL:      hookURL(r, "BACKEND_HOOK_URL"),
		HookToken:    r.String("BACKEND_HOOK_TOKEN", ""),
		OIDC: OIDCConfig{
			Issuer:       r.String("BACKEND_OIDC_ISSUER", ""),
			ClientID:     r.String("BACKEND_OIDC_CLIENT_ID", ""),
			ClientSecret: r.String("BACKEND_OIDC_CLIENT_SECRET", ""),
		},
		TrustedProxies: r.Int("BACKEND_TRUSTED_PROXIES", 0),
	}
	if cfg.TrustedProxies < 0 {
		r.Fail("BACKEND_TRUSTED_PROXIES: %d is negative", cfg.TrustedProxies)
	}
	// Longer would start a hub whose login form answers every attempt 413.
	if len(cfg.AdminToken) > MaxAdminTokenBytes {
		r.Fail("BACKEND_ADMIN_TOKEN is longer than %d bytes", MaxAdminTokenBytes)
	}
	// Unset is already Required's fault.
	if cfg.AdminToken != "" && len(cfg.AdminToken) < MinAdminTokenBytes {
		r.Fail("BACKEND_ADMIN_TOKEN must be at least %d bytes", MinAdminTokenBytes)
	}
	if cfg.MCPToken != "" {
		if len(cfg.MCPToken) < MinAdminTokenBytes {
			r.Fail("BACKEND_MCP_TOKEN must be at least %d bytes", MinAdminTokenBytes)
		}
		if cfg.MCPToken == cfg.AdminToken {
			r.Fail("BACKEND_MCP_TOKEN must differ from BACKEND_ADMIN_TOKEN")
		}
	}
	// A URL that failed hookURL's check is reported there; its token alone is no second fault.
	if (r.String("BACKEND_HOOK_URL", "") == "") != (cfg.HookToken == "") {
		r.Fail("BACKEND_HOOK_URL and BACKEND_HOOK_TOKEN are set together or not at all")
	}
	if cfg.OIDC.Enabled() {
		if cfg.OIDC.ClientID == "" {
			r.Fail("BACKEND_OIDC_CLIENT_ID is required when BACKEND_OIDC_ISSUER is set")
		}
		if cfg.OIDC.ClientSecret == "" {
			r.Fail("BACKEND_OIDC_CLIENT_SECRET is required when BACKEND_OIDC_ISSUER is set")
		}
		// The redirect URI is derived from PublicURL; without it the provider would be sent to a bare "/auth/callback".
		// Only when unset: a malformed value is publicURL's fault already and is reported once.
		if r.String("BACKEND_PUBLIC_URL", "") == "" {
			r.Fail("BACKEND_PUBLIC_URL is required when BACKEND_OIDC_ISSUER is set (the OIDC redirect URI is derived from it)")
		}
	}
	return cfg, r.Err()
}

// RedirectURL is the OIDC redirect URI, derived from PublicURL. It must match the redirect URI registered for this
// client at the provider exactly.
func (c Config) RedirectURL() string { return c.PublicURL + "/auth/callback" }

// notifyURLs splits the channel URLs on spaces and newlines, not commas: a shoutrrr URL may hold one (smtp's
// to=a,b). Nil when there are none.
func notifyURLs(s string) []string {
	urls := strings.Fields(s)
	if len(urls) == 0 {
		return nil
	}
	return urls
}

// registryAuth reads "host=user:token host=user:token"; nil when unset. A fault names the entry's host only, never
// the value.
func registryAuth(r *env.Reader, name string) registry.Creds {
	creds, err := registry.ParseCreds(r.String(name, ""))
	if err != nil {
		r.Fail("%s: %v", name, err)
		return nil
	}
	if len(creds) == 0 {
		return nil
	}
	return creds
}

// publicURL reads an absolute http(s) URL without a path, query or fragment; a trailing slash is dropped.
func publicURL(r *env.Reader, name string) string {
	u := r.URL(name, "")
	if u == nil {
		return ""
	}
	if strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		r.Fail("%s: %q must be scheme and host only, without a path", name, u.Redacted())
		return ""
	}
	u.Path, u.RawPath, u.ForceQuery = "", "", false
	return u.String()
}

// hookURL reads an absolute https URL with a host and without userinfo. A fault never quotes the value: it may carry
// a credential in its path or query.
func hookURL(r *env.Reader, name string) string {
	v := r.String(name, "")
	if v == "" {
		return ""
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		r.Fail("%s must be an absolute https URL with a host and without credentials", name)
		return ""
	}
	return v
}

// pollInterval reads a poll interval and faults one below MinPoll.
func pollInterval(r *env.Reader, name string, def time.Duration) time.Duration {
	return minDuration(r, name, def, MinPoll)
}

// minDuration reads a duration and faults one below lowest.
func minDuration(r *env.Reader, name string, def, lowest time.Duration) time.Duration {
	d := r.Duration(name, def)
	if d < lowest {
		r.Fail("%s: %s is below the minimum of %s", name, d, lowest)
		return def
	}
	return d
}
