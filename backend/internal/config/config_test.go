package config

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/trick77/radar/internal/registry"
)

const testToken = "admin-token-admin-token-admin-token"

// lookup serves m with BACKEND_ADMIN_TOKEN set to testToken unless m names it.
func lookup(m map[string]string) func(string) string {
	return func(k string) string {
		if v, ok := m[k]; ok {
			return v
		}
		if k == "BACKEND_ADMIN_TOKEN" {
			return testToken
		}
		return ""
	}
}

func TestLoad_defaults(t *testing.T) {
	cfg, err := Load(lookup(nil))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := Config{AdminToken: testToken, Addr: ":8080", DataDir: "data", ConfDir: "conf",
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
	want := Config{AdminToken: testToken, Addr: "127.0.0.1:9000", DataDir: "/data", ConfDir: "/conf", GitHubToken: "ghp_x",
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

func TestLoad_adminTokenRequired(t *testing.T) {
	for _, v := range []string{"", "   "} {
		_, err := Load(lookup(map[string]string{"BACKEND_ADMIN_TOKEN": v}))
		if err == nil || !strings.Contains(err.Error(), "BACKEND_ADMIN_TOKEN") {
			t.Errorf("%q: error %v", v, err)
		}
	}
}

func TestLoad_adminTokenTooLong(t *testing.T) {
	long := strings.Repeat("x", MaxAdminTokenBytes+1)
	_, err := Load(lookup(map[string]string{"BACKEND_ADMIN_TOKEN": long}))
	if err == nil || !strings.Contains(err.Error(), "BACKEND_ADMIN_TOKEN") {
		t.Fatalf("error %v", err)
	}
	if strings.Contains(err.Error(), long) {
		t.Error("error quotes the token")
	}
	cfg, err := Load(lookup(map[string]string{"BACKEND_ADMIN_TOKEN": long[1:]}))
	if err != nil || cfg.AdminToken != long[1:] {
		t.Errorf("token of MaxAdminTokenBytes: err %v", err)
	}
}

func TestLoad_adminTokenTooShort(t *testing.T) {
	short := strings.Repeat("x", MinAdminTokenBytes-1)
	_, err := Load(lookup(map[string]string{"BACKEND_ADMIN_TOKEN": short}))
	if err == nil || !strings.Contains(err.Error(), "BACKEND_ADMIN_TOKEN must be at least 32 bytes") {
		t.Fatalf("error %v", err)
	}
	if strings.Contains(err.Error(), short) {
		t.Error("error quotes the token")
	}
	cfg, err := Load(lookup(map[string]string{"BACKEND_ADMIN_TOKEN": short + "x"}))
	if err != nil || cfg.AdminToken != short+"x" {
		t.Errorf("token of MinAdminTokenBytes: err %v", err)
	}
	// Unset is reported as required, not also as too short.
	_, err = Load(lookup(map[string]string{"BACKEND_ADMIN_TOKEN": ""}))
	if err == nil || strings.Contains(err.Error(), "at least") {
		t.Errorf("unset: error %v", err)
	}
}

func TestLoad_oidcOffByDefault(t *testing.T) {
	cfg, err := Load(lookup(nil))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.OIDC.Enabled() || cfg.OIDC != (OIDCConfig{}) {
		t.Errorf("OIDC = %+v, want zero", cfg.OIDC)
	}
}

func oidcEnv() map[string]string {
	return map[string]string{
		"BACKEND_OIDC_ISSUER":        "https://auth.example.org/application/o/radar/",
		"BACKEND_OIDC_CLIENT_ID":     "radar",
		"BACKEND_OIDC_CLIENT_SECRET": "oidc-secret",
		"BACKEND_PUBLIC_URL":         "https://radar.example.org",
	}
}

func TestLoad_oidcIncomplete(t *testing.T) {
	for _, missing := range []string{"BACKEND_OIDC_CLIENT_ID", "BACKEND_OIDC_CLIENT_SECRET", "BACKEND_PUBLIC_URL"} {
		m := oidcEnv()
		delete(m, missing)
		_, err := Load(lookup(m))
		if err == nil || !strings.Contains(err.Error(), missing+" is required when BACKEND_OIDC_ISSUER is set") {
			t.Errorf("without %s: error %v", missing, err)
		}
	}
	// One fault each, reported together.
	_, err := Load(lookup(map[string]string{"BACKEND_OIDC_ISSUER": "https://auth.example.org"}))
	for _, want := range []string{"BACKEND_OIDC_CLIENT_ID", "BACKEND_OIDC_CLIENT_SECRET", "BACKEND_PUBLIC_URL"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("issuer alone: error %v does not name %s", err, want)
		}
	}
}

// A malformed BACKEND_PUBLIC_URL is one fault: publicURL's, not also "required when BACKEND_OIDC_ISSUER is set".
func TestLoad_oidcMalformedPublicURL(t *testing.T) {
	m := oidcEnv()
	m["BACKEND_PUBLIC_URL"] = "https://radar.example.org/sub"
	_, err := Load(lookup(m))
	if err == nil || !strings.Contains(err.Error(), "BACKEND_PUBLIC_URL") {
		t.Fatalf("error %v", err)
	}
	if strings.Contains(err.Error(), "required when BACKEND_OIDC_ISSUER is set") {
		t.Errorf("error %v also reports the URL as missing", err)
	}
}

func TestLoad_oidc(t *testing.T) {
	cfg, err := Load(lookup(oidcEnv()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := OIDCConfig{Issuer: "https://auth.example.org/application/o/radar/", ClientID: "radar",
		ClientSecret: "oidc-secret"}
	if cfg.OIDC != want {
		t.Errorf("OIDC = %+v, want %+v", cfg.OIDC, want)
	}
	if !cfg.OIDC.Enabled() {
		t.Error("Enabled = false")
	}
}

// go-oidc compares the issuer exactly, and Authentik's ends in "/": the slash must survive.
func TestLoad_oidcIssuerTrailingSlashKept(t *testing.T) {
	cfg, err := Load(lookup(oidcEnv()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !strings.HasSuffix(cfg.OIDC.Issuer, "/") {
		t.Errorf("Issuer = %q, trailing slash dropped", cfg.OIDC.Issuer)
	}
}

func TestConfig_RedirectURL(t *testing.T) {
	m := oidcEnv()
	m["BACKEND_PUBLIC_URL"] = "https://radar.example.org/"
	cfg, err := Load(lookup(m))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.RedirectURL(); got != "https://radar.example.org/auth/callback" {
		t.Errorf("RedirectURL = %q", got)
	}
}

func TestLoad_registryAuth(t *testing.T) {
	cfg, err := Load(lookup(map[string]string{"BACKEND_REGISTRY_AUTH": "ghcr.io=bot:ghp_secret docker.io=me:dckr_pat"}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := registry.Creds{"ghcr.io": {User: "bot", Token: "ghp_secret"}, "docker.io": {User: "me", Token: "dckr_pat"}}
	if !reflect.DeepEqual(cfg.RegistryAuth, want) {
		t.Errorf("RegistryAuth = %v", cfg.RegistryAuth)
	}
}

func TestLoad_registryAuthFaultHidesToken(t *testing.T) {
	for _, v := range []string{"ghcr.io=ghp_secret", "ghcr.io=bot:ghp_secret ghcr.io=bot:ghp_secret", "ghp_secret"} {
		_, err := Load(lookup(map[string]string{"BACKEND_REGISTRY_AUTH": v}))
		if err == nil || !strings.Contains(err.Error(), "BACKEND_REGISTRY_AUTH") {
			t.Errorf("%q: err = %v, want a BACKEND_REGISTRY_AUTH fault", v, err)
			continue
		}
		if strings.Contains(err.Error(), "ghp_secret") {
			t.Errorf("fault %q echoes the token", err)
		}
	}
}
