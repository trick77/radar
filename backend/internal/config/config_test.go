package config

import (
	"strings"
	"testing"
	"time"
)

func lookup(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoad_defaults(t *testing.T) {
	cfg, err := Load(lookup(nil))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := Config{Addr: ":8080", DataDir: "data", ConfDir: "conf",
		PollFast: 15 * time.Minute, PollSlow: time.Hour, PollDaily: 24 * time.Hour}
	if cfg != want {
		t.Errorf("Load = %+v, want %+v", cfg, want)
	}
}

func TestLoad_fromEnv(t *testing.T) {
	cfg, err := Load(lookup(map[string]string{
		"BACKEND_ADDR":         "127.0.0.1:9000",
		"BACKEND_DATA_DIR":     "/data",
		"BACKEND_CONF_DIR":     "/conf",
		"BACKEND_GITHUB_TOKEN": "ghp_x",
		"BACKEND_NVD_API_KEY":  "nvd-key",
		"BACKEND_POLL_FAST":    "5m",
		"BACKEND_POLL_SLOW":    "2h",
		"BACKEND_POLL_DAILY":   "2d",
		"BACKEND_OFFLINE":      "true",
	}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := Config{Addr: "127.0.0.1:9000", DataDir: "/data", ConfDir: "/conf", GitHubToken: "ghp_x",
		NVDKey: "nvd-key", PollFast: 5 * time.Minute, PollSlow: 2 * time.Hour, PollDaily: 48 * time.Hour, Offline: true}
	if cfg != want {
		t.Errorf("Load = %+v, want %+v", cfg, want)
	}
}

// A blank value counts as unset: an unfilled .env line falls back to the default.
func TestLoad_blankIsDefault(t *testing.T) {
	cfg, err := Load(lookup(map[string]string{"BACKEND_ADDR": "  "}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Addr != ":8080" {
		t.Errorf("Addr = %q, want :8080", cfg.Addr)
	}
}

func TestLoad_badPoll(t *testing.T) {
	_, err := Load(lookup(map[string]string{
		"BACKEND_POLL_FAST":  "30s",
		"BACKEND_POLL_SLOW":  "soon",
		"BACKEND_POLL_DAILY": "-1h",
		"BACKEND_OFFLINE":    "maybe",
	}))
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{"BACKEND_POLL_FAST", "BACKEND_POLL_SLOW", "BACKEND_POLL_DAILY", "BACKEND_OFFLINE"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %s", err, want)
		}
	}
}
