// Package config reads the agent's configuration from AGENT_* environment variables.
package config

import (
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/trick77/ship/kit/env"
	"github.com/trick77/ship/kit/logging"
)

// Defaults and bounds.
const (
	DefaultSocket   = "/var/run/docker.sock"
	DefaultInterval = time.Hour
	// DefaultOSRelease is the host's os-release as mounted into the agent container; /etc/os-release would be the
	// agent image's own.
	DefaultOSRelease = "/host/etc/os-release"
	// DefaultHostnameFile is the host's /etc/hostname as mounted into the agent container: inside it, os.Hostname()
	// is the container id.
	DefaultHostnameFile = "/host/etc/hostname"
	MinInterval         = 5 * time.Minute
	MaxInterval         = time.Hour
	// TokenPrefix starts every agent token.
	TokenPrefix = "rda_"
)

// Config holds the agent's runtime settings.
type Config struct {
	// HubURL is the Radar server, scheme and host without a trailing slash.
	HubURL string
	// Token authenticates the agent at the hub. A credential: never log it.
	Token string
	// Sockets are the Docker-compatible API sockets to collect from, as configured.
	Sockets []string
	// Interval is the time between two reports.
	Interval time.Duration
	// OSRelease is the host's os-release file; a missing file leaves the OS fields empty.
	OSRelease string
	// HostnameFile holds the host's name; a missing or empty file falls back to os.Hostname().
	HostnameFile string
	// LogLevel is debug, info, warn or error.
	LogLevel string
}

// Load reads the configuration through lookup (os.Getenv in production, a map in tests) and reports every fault at
// once. DOCKER_HOST is deliberately not read: the sockets are AGENT_SOCKETS alone.
func Load(lookup func(string) string) (Config, error) {
	r := env.New(lookup)
	cfg := Config{
		HubURL:       hubURL(r, "AGENT_HUB_URL"),
		Token:        token(r, "AGENT_TOKEN"),
		Sockets:      sockets(r, "AGENT_SOCKETS"),
		Interval:     interval(r, "AGENT_INTERVAL"),
		OSRelease:    r.String("AGENT_OS_RELEASE", DefaultOSRelease),
		HostnameFile: r.String("AGENT_HOSTNAME_FILE", DefaultHostnameFile),
		LogLevel:     logLevel(r, "AGENT_LOG_LEVEL"),
	}
	return cfg, r.Err()
}

// hubURL reads the required hub URL: http(s), a host, no path beyond "/", no query; a trailing slash is dropped.
func hubURL(r *env.Reader, name string) string {
	if r.String(name, "") == "" {
		r.Fail("%s is required", name)
		return ""
	}
	u := r.URL(name, "")
	if u == nil {
		return ""
	}
	if strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil {
		r.Fail("%s: %q must be scheme and host only, without a path", name, u.Redacted())
		return ""
	}
	u.Path, u.RawPath = "", ""
	return u.String()
}

// token reads the required agent token; the value never appears in a fault.
func token(r *env.Reader, name string) string {
	t := r.Required(name)
	if t != "" && !strings.HasPrefix(t, TokenPrefix) {
		r.Fail("%s: must start with %s", name, TokenPrefix)
		return ""
	}
	return t
}

// sockets reads the comma list of absolute unix socket paths, without duplicates.
func sockets(r *env.Reader, name string) []string {
	list := r.List(name, []string{DefaultSocket})
	if len(list) == 0 {
		r.Fail("%s: no socket given", name)
		return nil
	}
	out := make([]string, 0, len(list))
	ok := true
	for _, s := range list {
		switch {
		case !filepath.IsAbs(s):
			r.Fail("%s: %q is not an absolute path", name, s)
			ok = false
		case slices.Contains(out, s):
			r.Fail("%s: %q is listed twice", name, s)
			ok = false
		default:
			out = append(out, s)
		}
	}
	if !ok {
		return nil
	}
	return out
}

// interval reads the report interval and faults one outside [MinInterval, MaxInterval].
func interval(r *env.Reader, name string) time.Duration {
	d := r.Duration(name, DefaultInterval)
	if d < MinInterval || d > MaxInterval {
		r.Fail("%s: %s is outside %s to %s", name, d, MinInterval, MaxInterval)
		return DefaultInterval
	}
	return d
}

// logLevel reads the log level as logging.Setup takes it.
func logLevel(r *env.Reader, name string) string {
	v := r.String(name, "info")
	if _, err := logging.ParseLevel(v); err != nil {
		r.Fail("%s: %v", name, err)
		return "info"
	}
	return v
}
