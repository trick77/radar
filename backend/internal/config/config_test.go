package config

import (
	"reflect"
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
		PollFast: 15 * time.Minute, PollSlow: time.Hour, PollDaily: 24 * time.Hour, HostDropAfter: 7 * 24 * time.Hour}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("Load = %+v, want %+v", cfg, want)
	}
}

func TestLoad_fromEnv(t *testing.T) {
	cfg, err := Load(lookup(map[string]string{
		"BACKEND_ADDR":            "127.0.0.1:9000",
		"BACKEND_DATA_DIR":        "/data",
		"BACKEND_CONF_DIR":        "/conf",
		"BACKEND_GITHUB_TOKEN":    "ghp_x",
		"BACKEND_NVD_API_KEY":     "nvd-key",
		"BACKEND_POLL_FAST":       "5m",
		"BACKEND_POLL_SLOW":       "2h",
		"BACKEND_POLL_DAILY":      "2d",
		"BACKEND_OFFLINE":         "true",
		"BACKEND_LLM_MODEL":       "glm-5.3-flash",
		"BACKEND_HOST_DROP_AFTER": "3d",
	}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := Config{Addr: "127.0.0.1:9000", DataDir: "/data", ConfDir: "/conf", GitHubToken: "ghp_x",
		NVDKey: "nvd-key", PollFast: 5 * time.Minute, PollSlow: 2 * time.Hour, PollDaily: 48 * time.Hour, Offline: true,
		LLMModel: "glm-5.3-flash", HostDropAfter: 72 * time.Hour}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("Load = %+v, want %+v", cfg, want)
	}
}

func TestLoad_hostDropAfterBelowMinimum(t *testing.T) {
	_, err := Load(lookup(map[string]string{"BACKEND_HOST_DROP_AFTER": "23h"}))
	if err == nil || !strings.Contains(err.Error(), "BACKEND_HOST_DROP_AFTER") ||
		!strings.Contains(err.Error(), "below the minimum of 24h0m0s") {
		t.Errorf("error %v", err)
	}
	cfg, err := Load(lookup(map[string]string{"BACKEND_HOST_DROP_AFTER": "24h"}))
	if err != nil || cfg.HostDropAfter != MinHostDropAfter {
		t.Errorf("24h: HostDropAfter = %s, err %v", cfg.HostDropAfter, err)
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

func TestLoad_notify(t *testing.T) {
	cfg, err := Load(lookup(map[string]string{
		"BACKEND_NOTIFY_URLS": " ntfy://ntfy.sh/topic\n\tpushover://shoutrrr:tok@user/  smtp://u:p@h:587/?to=a@b,c@d ",
		"BACKEND_PUBLIC_URL":  "https://radar.example.org/",
		"BACKEND_MUTE_SECRET": "s3cret",
	}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	wantURLs := []string{"ntfy://ntfy.sh/topic", "pushover://shoutrrr:tok@user/", "smtp://u:p@h:587/?to=a@b,c@d"}
	if !reflect.DeepEqual(cfg.NotifyURLs, wantURLs) {
		t.Errorf("NotifyURLs = %q, want %q", cfg.NotifyURLs, wantURLs)
	}
	if cfg.PublicURL != "https://radar.example.org" {
		t.Errorf("PublicURL = %q", cfg.PublicURL)
	}
	if cfg.MuteSecret != "s3cret" {
		t.Errorf("MuteSecret = %q", cfg.MuteSecret)
	}
}

func TestLoad_badPublicURL(t *testing.T) {
	for _, v := range []string{"radar.example.org", "ftp://radar.example.org", "https://radar.example.org/radar",
		"https://radar.example.org/?x=1", "https://radar.example.org/#top", "https://u:p@radar.example.org"} {
		_, err := Load(lookup(map[string]string{"BACKEND_PUBLIC_URL": v}))
		if err == nil || !strings.Contains(err.Error(), "BACKEND_PUBLIC_URL") {
			t.Errorf("%q: error %v", v, err)
		}
		if err != nil && strings.Contains(err.Error(), "u:p@") {
			t.Errorf("%q: error %q quotes the credentials", v, err)
		}
	}
	cfg, err := Load(lookup(map[string]string{"BACKEND_PUBLIC_URL": "http://localhost:8080"}))
	if err != nil || cfg.PublicURL != "http://localhost:8080" {
		t.Errorf("PublicURL = %q, err %v", cfg.PublicURL, err)
	}
}
