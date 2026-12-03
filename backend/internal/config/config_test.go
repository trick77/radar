package config

import "testing"

func lookup(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoad_defaults(t *testing.T) {
	cfg, err := Load(lookup(nil))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := Config{Addr: ":8080", DataDir: "data", ConfDir: "conf"}
	if cfg != want {
		t.Errorf("Load = %+v, want %+v", cfg, want)
	}
}

func TestLoad_fromEnv(t *testing.T) {
	cfg, err := Load(lookup(map[string]string{
		"BACKEND_ADDR":     "127.0.0.1:9000",
		"BACKEND_DATA_DIR": "/data",
		"BACKEND_CONF_DIR": "/conf",
	}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := Config{Addr: "127.0.0.1:9000", DataDir: "/data", ConfDir: "/conf"}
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
