// Package config reads the server's configuration from BACKEND_* environment variables.
package config

import "github.com/trick77/ship/kit/env"

// Config holds the server's runtime settings.
type Config struct {
	// Addr is the HTTP listen address, host:port (":8080" for every interface).
	Addr string
	// DataDir holds the server's state.
	DataDir string
	// ConfDir holds the operator's configuration files.
	ConfDir string
}

// Load reads the configuration through lookup (os.Getenv in production, a map in tests) and reports every fault at
// once.
func Load(lookup func(string) string) (Config, error) {
	r := env.New(lookup)
	cfg := Config{
		Addr:    r.String("BACKEND_ADDR", ":8080"),
		DataDir: r.String("BACKEND_DATA_DIR", "data"),
		ConfDir: r.String("BACKEND_CONF_DIR", "conf"),
	}
	return cfg, r.Err()
}
