package config

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/trick77/radar/internal/registry"
)

const (
	testToken = "admin-token-admin-token-admin-token"
	mcpToken  = "mcp-token-mcp-token-mcp-token-mcp-token"
)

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
		"BACKEND_NOTIFY_URLS":     " ntfy://ntfy.sh/topic\n\tsmtp://u:p@h:587/?to=a@b,c@d ",
		"BACKEND_PUBLIC_URL":      "https://radar.example.org/",
		"BACKEND_MUTE_SECRET":     "s3cret",
		"BACKEND_REGISTRY_AUTH":   "ghcr.io=bot:ghp_secret docker.io=me:dckr_pat",
		"BACKEND_MCP_TOKEN":       mcpToken,
		"BACKEND_HOOK_URL":        "https://flow.example.org/hooks/radar?x=1",
		"BACKEND_HOOK_TOKEN":      "hook-token",
		"BACKEND_TRUSTED_PROXIES": "1",
	}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := Config{AdminToken: testToken, Addr: "127.0.0.1:9000", DataDir: "/data", ConfDir: "/conf", GitHubToken: "ghp_x",
		NVDKey: "nvd-key", PollFast: 5 * time.Minute, PollSlow: 2 * time.Hour, PollDaily: 48 * time.Hour, Offline: true,
		LLMModel: "glm-5.3-flash", HostDropAfter: 72 * time.Hour,
		NotifyURLs: []string{"ntfy://ntfy.sh/topic", "smtp://u:p@h:587/?to=a@b,c@d"},
		PublicURL:  "https://radar.example.org", MuteSecret: "s3cret",
		RegistryAuth: registry.Creds{"ghcr.io": {User: "bot", Token: "ghp_secret"},
			"docker.io": {User: "me", Token: "dckr_pat"}},
		MCPToken: mcpToken, HookURL: "https://flow.example.org/hooks/radar?x=1", HookToken: "hook-token",
		TrustedProxies: 1}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("Load = %+v, want %+v", cfg, want)
	}
}

// secret holds what the error must never quote.
func TestLoad_faults(t *testing.T) {
	for _, tc := range []struct {
		name   string
		env    map[string]string
		want   []string
		secret string
	}{
		{"bad durations and flags, reported together", map[string]string{"BACKEND_POLL_FAST": "30s",
			"BACKEND_POLL_SLOW": "soon", "BACKEND_OFFLINE": "maybe"},
			[]string{"BACKEND_POLL_FAST", "BACKEND_POLL_SLOW", "BACKEND_OFFLINE"}, ""},
		{"drop age below minimum", map[string]string{"BACKEND_HOST_DROP_AFTER": "23h"},
			[]string{"BACKEND_HOST_DROP_AFTER"}, ""},
		{"negative trusted proxies", map[string]string{"BACKEND_TRUSTED_PROXIES": "-1"},
			[]string{"BACKEND_TRUSTED_PROXIES"}, ""},
		{"public URL with a path", map[string]string{"BACKEND_PUBLIC_URL": "https://radar.example.org/radar"},
			[]string{"BACKEND_PUBLIC_URL"}, ""},
		{"public URL with credentials", map[string]string{"BACKEND_PUBLIC_URL": "https://u:p@radar.example.org"},
			[]string{"BACKEND_PUBLIC_URL"}, "u:p@"},
		{"admin token unset", map[string]string{"BACKEND_ADMIN_TOKEN": " "}, []string{"BACKEND_ADMIN_TOKEN"}, ""},
		{"admin token too short", map[string]string{"BACKEND_ADMIN_TOKEN": strings.Repeat("s", MinAdminTokenBytes-1)},
			[]string{"BACKEND_ADMIN_TOKEN"}, strings.Repeat("s", MinAdminTokenBytes-1)},
		{"admin token too long", map[string]string{"BACKEND_ADMIN_TOKEN": strings.Repeat("l", MaxAdminTokenBytes+1)},
			[]string{"BACKEND_ADMIN_TOKEN"}, strings.Repeat("l", MaxAdminTokenBytes+1)},
		{"OIDC issuer alone", map[string]string{"BACKEND_OIDC_ISSUER": "https://auth.example.org"},
			[]string{"BACKEND_OIDC_CLIENT_ID", "BACKEND_OIDC_CLIENT_SECRET", "BACKEND_PUBLIC_URL"}, ""},
		{"registry auth without user", map[string]string{"BACKEND_REGISTRY_AUTH": "ghcr.io=ghp_secret"},
			[]string{"BACKEND_REGISTRY_AUTH"}, "ghp_secret"},
		{"registry auth twice", map[string]string{"BACKEND_REGISTRY_AUTH": "ghcr.io=bot:ghp_secret ghcr.io=bot:ghp_secret"},
			[]string{"BACKEND_REGISTRY_AUTH"}, "ghp_secret"},
		{"MCP token too short", map[string]string{"BACKEND_MCP_TOKEN": strings.Repeat("m", MinAdminTokenBytes-1)},
			[]string{"BACKEND_MCP_TOKEN"}, strings.Repeat("m", MinAdminTokenBytes-1)},
		{"MCP token is the admin token", map[string]string{"BACKEND_MCP_TOKEN": testToken},
			[]string{"BACKEND_MCP_TOKEN", "BACKEND_ADMIN_TOKEN"}, testToken},
		{"hook URL without token", map[string]string{"BACKEND_HOOK_URL": "https://flow.example.org/in"},
			[]string{"BACKEND_HOOK_URL", "BACKEND_HOOK_TOKEN"}, ""},
		{"hook token without URL", map[string]string{"BACKEND_HOOK_TOKEN": "hook-secret"},
			[]string{"BACKEND_HOOK_URL", "BACKEND_HOOK_TOKEN"}, "hook-secret"},
		{"hook URL over http", map[string]string{"BACKEND_HOOK_URL": "http://flow.example.org/in?k=hook-secret",
			"BACKEND_HOOK_TOKEN": "t"}, []string{"BACKEND_HOOK_URL"}, "hook-secret"},
		{"hook URL relative", map[string]string{"BACKEND_HOOK_URL": "/in", "BACKEND_HOOK_TOKEN": "t"},
			[]string{"BACKEND_HOOK_URL"}, ""},
		{"hook URL without host", map[string]string{"BACKEND_HOOK_URL": "https:///in", "BACKEND_HOOK_TOKEN": "t"},
			[]string{"BACKEND_HOOK_URL"}, ""},
		{"hook URL with credentials", map[string]string{"BACKEND_HOOK_URL": "https://u:hook-secret@flow.example.org/in",
			"BACKEND_HOOK_TOKEN": "t"}, []string{"BACKEND_HOOK_URL"}, "hook-secret"},
	} {
		_, err := Load(lookup(tc.env))
		if err == nil {
			t.Errorf("%s: no error", tc.name)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: error %q does not name %s", tc.name, err, w)
			}
		}
		if tc.secret != "" && strings.Contains(err.Error(), tc.secret) {
			t.Errorf("%s: error %q quotes the secret", tc.name, err)
		}
	}
}

// go-oidc compares the issuer exactly, and Authentik's ends in "/": the slash must survive.
func TestLoad_oidc(t *testing.T) {
	cfg, err := Load(lookup(map[string]string{
		"BACKEND_OIDC_ISSUER":        "https://auth.example.org/application/o/radar/",
		"BACKEND_OIDC_CLIENT_ID":     "radar",
		"BACKEND_OIDC_CLIENT_SECRET": "oidc-secret",
		"BACKEND_PUBLIC_URL":         "https://radar.example.org/",
	}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := OIDCConfig{Issuer: "https://auth.example.org/application/o/radar/", ClientID: "radar",
		ClientSecret: "oidc-secret"}
	if cfg.OIDC != want || !cfg.OIDC.Enabled() {
		t.Errorf("OIDC = %+v, want %+v", cfg.OIDC, want)
	}
	if got := cfg.RedirectURL(); got != "https://radar.example.org/auth/callback" {
		t.Errorf("RedirectURL = %q", got)
	}
}
