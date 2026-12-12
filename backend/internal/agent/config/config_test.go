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

func base() map[string]string {
	return map[string]string{"AGENT_HUB_URL": "https://radar.example.org", "AGENT_TOKEN": "rda_secret"}
}

func TestLoad_fromEnv(t *testing.T) {
	m := base()
	m["AGENT_HUB_URL"] = "http://radar:8080/"
	m["AGENT_SOCKETS"] = " /run/podman/podman.sock , /var/run/docker.sock,"
	m["AGENT_INTERVAL"] = "5m"
	m["AGENT_OS_RELEASE"] = "/etc/os-release"
	m["AGENT_HOSTNAME_FILE"] = "/etc/hostname"
	m["AGENT_LOG_LEVEL"] = "debug"
	m["DOCKER_HOST"] = "tcp://elsewhere:2375"
	cfg, err := Load(lookup(m))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := Config{HubURL: "http://radar:8080", Token: "rda_secret",
		Sockets:  []string{"/run/podman/podman.sock", "/var/run/docker.sock"},
		Interval: 5 * time.Minute, OSRelease: "/etc/os-release", HostnameFile: "/etc/hostname", LogLevel: "debug"}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("Load = %+v, want %+v", cfg, want)
	}
}

func TestLoad_faults(t *testing.T) {
	cases := map[string]struct {
		key, val, want string
	}{
		"hub required":    {"AGENT_HUB_URL", "", "AGENT_HUB_URL is required"},
		"hub path":        {"AGENT_HUB_URL", "https://radar/api", "without a path"},
		"token prefix":    {"AGENT_TOKEN", "abc_secret", "must start with rda_"},
		"socket relative": {"AGENT_SOCKETS", "docker.sock", "not an absolute path"},
		"interval low":    {"AGENT_INTERVAL", "4m", "outside"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			m := base()
			m[c.key] = c.val
			_, err := Load(lookup(m))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Load err = %v, want one containing %q", err, c.want)
			}
		})
	}
}

// The token is a credential: no fault may quote it.
func TestLoad_tokenNotInFault(t *testing.T) {
	m := base()
	m["AGENT_TOKEN"] = "wrong-secret-value"
	_, err := Load(lookup(m))
	if err == nil || strings.Contains(err.Error(), "wrong-secret-value") {
		t.Errorf("Load err = %v, want a fault without the token", err)
	}
}
