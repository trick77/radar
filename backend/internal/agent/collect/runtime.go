// Package collect reads what runs on the host: the containers of Docker-compatible API sockets and the host's
// os-release.
package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/trick77/radar/internal/agentwire"
)

const (
	// apiBase is the unversioned Docker Engine API, served at the daemon's own version: a pinned version breaks on
	// newer daemons (Docker 29 refuses anything below 1.44). The host part is a placeholder, the transport dials the
	// socket.
	apiBase = "http://docker"
	// podmanPing answers 200 only on Podman's compat API.
	podmanPing = "http://docker/libpod/_ping"
	// requestTimeout bounds one call to the socket.
	requestTimeout = 10 * time.Second
	// maxBody caps a response body read from the socket.
	maxBody = 32 << 20
	// versionLabel is the OCI image version annotation.
	versionLabel = "org.opencontainers.image.version"
)

// Runtime talks to one Docker-compatible API socket (Docker, or Podman's compat API).
type Runtime struct {
	socket string
	hc     *http.Client
}

// New builds the Runtime for socket. Its one http.Client lives as long as the Runtime: a transport per call would
// leak a connection each time.
func New(socket string) *Runtime {
	var d net.Dialer
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns:    2,
		IdleConnTimeout: 30 * time.Second,
	}
	return &Runtime{socket: socket, hc: &http.Client{Transport: tr, Timeout: requestTimeout}}
}

// Socket is the socket path as configured.
func (r *Runtime) Socket() string { return r.socket }

type apiContainer struct {
	Names   []string          `json:"Names"`
	Image   string            `json:"Image"`
	ImageID string            `json:"ImageID"`
	Labels  map[string]string `json:"Labels"`
}

type apiImage struct {
	ID          string            `json:"Id"`
	RepoDigests []string          `json:"RepoDigests"`
	Labels      map[string]string `json:"Labels"`
}

// Containers lists the running containers, sorted by name; one without a name is left out, the hub refuses it.
// Errors name the socket.
func (r *Runtime) Containers(ctx context.Context) ([]agentwire.Container, error) {
	var cs []apiContainer
	if err := r.get(ctx, apiBase+"/containers/json", &cs); err != nil {
		return nil, err
	}
	var imgs []apiImage
	if err := r.get(ctx, apiBase+"/images/json", &imgs); err != nil {
		return nil, err
	}
	byID := make(map[string]apiImage, len(imgs))
	for _, im := range imgs {
		byID[im.ID] = im
	}
	kind := r.kind(ctx)
	out := make([]agentwire.Container, 0, len(cs))
	for _, c := range cs {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		if name == "" {
			continue
		}
		im := byID[c.ImageID]
		ver := c.Labels[versionLabel]
		if ver == "" {
			ver = im.Labels[versionLabel]
		}
		out = append(out, agentwire.Container{
			Runtime:      kind,
			Socket:       r.socket,
			Name:         name,
			Image:        c.Image,
			RepoDigests:  im.RepoDigests,
			ImageID:      c.ImageID,
			VersionLabel: ver,
		})
	}
	slices.SortStableFunc(out, func(a, b agentwire.Container) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// kind is "podman" when the libpod ping answers 200, else "docker"; a ping fault reads as docker.
func (r *Runtime) kind(ctx context.Context) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, podmanPing, nil)
	if err != nil {
		return "docker"
	}
	resp, err := r.hc.Do(req)
	if err != nil {
		return "docker"
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusOK {
		return "podman"
	}
	return "docker"
}

// get decodes the JSON answer of a GET into v.
func (r *Runtime) get(ctx context.Context, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("socket %s: %w", r.socket, err)
	}
	resp, err := r.hc.Do(req)
	if err != nil {
		return fmt.Errorf("socket %s: %w", r.socket, err)
	}
	defer func() { _ = resp.Body.Close() }()
	path := strings.TrimPrefix(url, apiBase)
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("socket %s: GET %s: status %d", r.socket, path, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(v); err != nil {
		return fmt.Errorf("socket %s: GET %s: decode: %w", r.socket, path, err)
	}
	return nil
}
