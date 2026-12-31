// Package agentwire is the JSON document an agent posts to the hub.
package agentwire

// Path is where an agent posts its Report.
const Path = "/api/agent/v1/report"

// Schema is the Report version this package describes.
const Schema = 1

// MaxBody is the largest Report body the hub reads, in bytes.
const MaxBody = 1 << 20

// Report is one agent run on one host.
type Report struct {
	Schema        int         `json:"schema"`
	AgentVersion  string      `json:"agent_version"`
	Host          Host        `json:"host"`
	Containers    []Container `json:"containers"`               // nil = not collected, the hub keeps what it has; empty = none
	Packages      []Package   `json:"packages"`                 // same rule
	Errors        []string    `json:"errors,omitempty"`         // collection faults, shown on the host
	FailedSockets []string    `json:"failed_sockets,omitempty"` // sockets that did not answer: the hub keeps their containers
}

// Host describes the machine the agent runs on.
type Host struct {
	Hostname  string `json:"hostname"`   // display only, never identity
	OSID      string `json:"os_id"`      // os-release ID
	OSVersion string `json:"os_version"` // os-release VERSION_ID
	Arch      string `json:"arch"`       // GOARCH names
}

// Container is one container the agent found on a runtime socket.
type Container struct {
	Runtime      string   `json:"runtime"` // docker | podman
	Socket       string   `json:"socket"`  // socket path as configured
	Name         string   `json:"name"`
	Image        string   `json:"image"` // ref the container was created with; may be a bare sha256 id
	RepoDigests  []string `json:"repo_digests,omitempty"`
	ImageID      string   `json:"image_id"`
	VersionLabel string   `json:"version_label,omitempty"` // org.opencontainers.image.version
	// VersionEnv holds the variables of the image's configuration whose name ends in _VERSION (e.g.
	// NGINX_VERSION=1.31.10); never the container's own environment, that holds secrets. Optional, so Schema stays 1:
	// an old hub ignores it, an old agent omits it.
	VersionEnv map[string]string `json:"version_env,omitempty"`
	// ComposeProject is the container's label com.docker.compose.project, "" when it was not started by compose.
	// Optional, so Schema stays 1: an old hub ignores it, an old agent omits it.
	ComposeProject string `json:"compose_project,omitempty"`
}

// Package is one installed package the agent found.
type Package struct {
	Ecosystem string `json:"ecosystem"` // advisory ecosystem as in component_package, e.g. "PyPI" or "Go"
	Name      string `json:"name"`
	Version   string `json:"version"`
}
