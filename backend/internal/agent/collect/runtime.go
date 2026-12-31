// Package collect reads what runs on the host: the containers of Docker-compatible API sockets and the host's
// os-release.
package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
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
	// composeLabel is the project name compose sets on the containers it starts.
	composeLabel = "com.docker.compose.project"
)

// Runtime talks to one Docker-compatible API socket (Docker, or Podman's compat API).
type Runtime struct {
	socket string
	hc     *http.Client

	log *slog.Logger // nil: slog.Default(), which the agent's logging setup sets

	mu   sync.Mutex
	envs map[string]map[string]string // image id → filtered version variables of a successful inspect
}

func (r *Runtime) logger() *slog.Logger {
	if r.log != nil {
		return r.log
	}
	return slog.Default()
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
	return &Runtime{socket: socket, hc: &http.Client{Transport: tr, Timeout: requestTimeout},
		envs: map[string]map[string]string{}}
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

// apiImageInspect is the part of an image inspect the agent reads: the image's configured environment, never a
// container's.
type apiImageInspect struct {
	Config struct {
		Env []string `json:"Env"`
	} `json:"Config"`
}

// Containers lists the running containers, sorted by name; one without a name is left out, the hub refuses it.
// The error names the socket and means the socket failed. Warnings are faults that cost only part of the data (an
// image inspect that failed leaves that image's containers without VersionEnv), one line per image.
func (r *Runtime) Containers(ctx context.Context) ([]agentwire.Container, []string, error) {
	var cs []apiContainer
	if err := r.get(ctx, apiBase+"/containers/json", &cs); err != nil {
		return nil, nil, err
	}
	var imgs []apiImage
	if err := r.get(ctx, apiBase+"/images/json", &imgs); err != nil {
		return nil, nil, err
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
			Runtime:        kind,
			Socket:         r.socket,
			Name:           name,
			Image:          c.Image,
			RepoDigests:    im.RepoDigests,
			ImageID:        c.ImageID,
			VersionLabel:   ver,
			ComposeProject: c.Labels[composeLabel], // never the image's label
		})
	}
	warnings := r.addVersionEnv(ctx, out)
	slices.SortStableFunc(out, func(a, b agentwire.Container) int { return strings.Compare(a.Name, b.Name) })
	return out, warnings, nil
}

// addVersionEnv inspects each distinct image of cs once and sets the containers' VersionEnv from the image's
// configured environment. An image's configuration never changes under its id, so a successful inspect is kept for
// as long as a listed container uses the image; a failed one leaves its containers without VersionEnv, adds one
// warning and is retried next collection. An image whose list was cut is logged once, when it is inspected: nothing
// failed, so it is no warning.
func (r *Runtime) addVersionEnv(ctx context.Context, cs []agentwire.Container) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	used := map[string]bool{}
	var warnings []string
	for i := range cs {
		id := cs[i].ImageID
		if id == "" {
			continue
		}
		first := !used[id]
		used[id] = true
		env, cached := r.envs[id]
		if !cached {
			if !first {
				continue // inspect failed earlier in this collection
			}
			var ins apiImageInspect
			if err := r.get(ctx, apiBase+"/images/"+url.PathEscape(id)+"/json", &ins); err != nil {
				warnings = append(warnings, fmt.Sprintf("image %s: %v", shortID(id), err))
				continue
			}
			var valid int
			env, valid = versionEnv(ins.Config.Env)
			r.envs[id] = env
			if valid > maxVersionEnv {
				r.logger().Warn("version variables cut", "socket", r.socket, "image_id", shortID(id),
					"found", valid, "reported", maxVersionEnv)
			}
		}
		cs[i].VersionEnv = env
	}
	maps.DeleteFunc(r.envs, func(id string, _ map[string]string) bool { return !used[id] })
	return warnings
}

const (
	// maxVersionEnv caps the VersionEnv entries of one image.
	maxVersionEnv = 16
	// maxVersionValue is the longest VersionEnv value kept, in bytes.
	maxVersionValue = 64
	// maxVersionKey is the longest VersionEnv key kept, in bytes.
	maxVersionKey = 64
)

var (
	versionKey   = regexp.MustCompile(`^[A-Z][A-Z0-9_]*_VERSION$`)
	versionValue = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]*$`)
)

// versionEnv keeps the KEY=value entries of env that read as a version: an upper-case key ending in _VERSION and a
// short value that is no URL or path. At most maxVersionEnv entries, the first by key; nil when none is left. valid
// counts the entries before the cap.
func versionEnv(env []string) (kept map[string]string, valid int) {
	kept = map[string]string{}
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || len(k) > maxVersionKey || !versionKey.MatchString(k) ||
			v == "" || len(v) > maxVersionValue || !versionValue.MatchString(v) {
			continue
		}
		kept[k] = v
	}
	valid = len(kept)
	if valid == 0 {
		return nil, 0
	}
	keys := slices.Sorted(maps.Keys(kept))
	for _, k := range keys[min(len(keys), maxVersionEnv):] {
		delete(kept, k)
	}
	return kept, valid
}

// shortID is an image id as docker prints it: without the digest algorithm, 12 hex digits.
func shortID(id string) string {
	_, hex, ok := strings.Cut(id, ":")
	if !ok {
		hex = id
	}
	if len(hex) > 12 {
		hex = hex[:12]
	}
	return hex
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
