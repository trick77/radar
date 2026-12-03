// Package config reads the server's configuration from BACKEND_* environment variables.
package config

import (
	"time"

	"github.com/trick77/ship/kit/env"
)

// Poll interval defaults and floor.
const (
	DefaultPollFast  = 15 * time.Minute
	DefaultPollSlow  = time.Hour
	DefaultPollDaily = 24 * time.Hour
	// MinPoll is the shortest accepted poll interval: the sources rate-limit, a typo like "1s" must not hammer them.
	MinPoll = time.Minute
)

// Config holds the server's runtime settings.
type Config struct {
	// Addr is the HTTP listen address, host:port (":8080" for every interface).
	Addr string
	// DataDir holds the server's state.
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
	}
	return cfg, r.Err()
}

// pollInterval reads a poll interval and faults one below MinPoll.
func pollInterval(r *env.Reader, name string, def time.Duration) time.Duration {
	d := r.Duration(name, def)
	if d < MinPoll {
		r.Fail("%s: %s is below the minimum of %s", name, d, MinPoll)
		return def
	}
	return d
}
