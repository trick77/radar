package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trick77/radar/internal/agentwire"
)

// serve runs h on a real unix socket and returns its path. The dir comes from os.MkdirTemp with a short pattern:
// unix socket paths are length-limited, t.TempDir()'s are too long on macOS.
func serve(t *testing.T, h http.Handler) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ra")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

// inspects counts the image inspect requests per image id.
type inspects struct {
	mu sync.Mutex
	n  map[string]int
}

func (c *inspects) add(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n[id]++
}

func (c *inspects) counts() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.n)
}

// fakeAPI answers the container and image lists from testdata/<prefix>-*.json and image inspects from
// testdata/<prefix>-inspect.json (id → inspect, an unknown id is a 404); podman also answers the libpod ping.
func fakeAPI(t *testing.T, prefix string, podman bool) (http.Handler, *inspects) {
	t.Helper()
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", prefix+"-"+name+".json")) //nolint:gosec // G304: test fixture path
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	containers, images := read("containers"), read("images")
	var byID map[string]json.RawMessage
	if err := json.Unmarshal(read("inspect"), &byID); err != nil {
		t.Fatal(err)
	}
	seen := &inspects{n: map[string]int{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("all") {
			t.Errorf("containers/json asked for all containers")
		}
		_, _ = w.Write(containers)
	})
	mux.HandleFunc("GET /images/json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(images) })
	mux.HandleFunc("GET /images/{id}/json", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		seen.add(id)
		b, ok := byID[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	})
	if podman {
		mux.HandleFunc("GET /libpod/_ping", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("OK")) })
	}
	return mux, seen
}

func TestContainers_docker(t *testing.T) {
	h, seen := fakeAPI(t, "docker", false)
	sock := serve(t, h)
	got, warnings, err := New(sock).Containers(context.Background())
	if err != nil || warnings != nil {
		t.Fatalf("Containers: %v, warnings %q", err, warnings)
	}
	want := []agentwire.Container{
		{Runtime: "docker", Socket: sock, Name: "app", Image: "ghcr.io/acme/app:2.1", ImageID: "sha256:bbb",
			RepoDigests: []string{"ghcr.io/acme/app@sha256:2222"}, VersionLabel: "2.1.0-container",
			VersionEnv: map[string]string{"GO_VERSION": "1.27.4"}, ComposeProject: "acme"},
		{Runtime: "docker", Socket: sock, Name: "db", Image: "sha256:ccc", ImageID: "sha256:ccc"},
		{Runtime: "docker", Socket: sock, Name: "web", Image: "nginx:1.27", ImageID: "sha256:aaa",
			RepoDigests: []string{"nginx@sha256:1111"}, VersionLabel: "1.27.3",
			VersionEnv: map[string]string{"NGINX_VERSION": "1.31.10", "NJS_VERSION": "1.0.2"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Containers =\n%+v\nwant\n%+v", got, want)
	}
	// db and the two nameless containers share sha256:ccc; only db is reported, and its image is asked once.
	if c := seen.counts(); !reflect.DeepEqual(c, map[string]int{"sha256:aaa": 1, "sha256:bbb": 1, "sha256:ccc": 1}) {
		t.Errorf("inspects = %v, want one per image", c)
	}
}

func TestContainers_podman(t *testing.T) {
	h, _ := fakeAPI(t, "podman", true)
	sock := serve(t, h)
	got, warnings, err := New(sock).Containers(context.Background())
	if err != nil || warnings != nil {
		t.Fatalf("Containers: %v, warnings %q", err, warnings)
	}
	want := []agentwire.Container{
		{Runtime: "podman", Socket: sock, Name: "cache", Image: "docker.io/library/redis:7", ImageID: "sha256:ddd",
			RepoDigests: []string{"docker.io/library/redis@sha256:3333"}, VersionLabel: "7.4.1",
			VersionEnv: map[string]string{"REDIS_VERSION": "7.4.1"}, ComposeProject: "shop"},
		{Runtime: "podman", Socket: sock, Name: "redis", Image: "docker.io/library/redis:7", ImageID: "sha256:ddd",
			RepoDigests: []string{"docker.io/library/redis@sha256:3333"}, VersionLabel: "7.4.1",
			VersionEnv: map[string]string{"REDIS_VERSION": "7.4.1"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Containers =\n%+v\nwant\n%+v", got, want)
	}
}

// A container not started by compose goes out without the compose_project key.
func TestContainers_composeProjectOnWire(t *testing.T) {
	h, _ := fakeAPI(t, "docker", false)
	got, _, err := New(serve(t, h)).Containers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	projects := map[string]any{} // container name → compose_project, only where the key is there
	for _, c := range got {
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		var keys map[string]any
		if err := json.Unmarshal(b, &keys); err != nil {
			t.Fatal(err)
		}
		if p, ok := keys["compose_project"]; ok {
			projects[c.Name] = p
		}
	}
	if len(got) != 3 || !reflect.DeepEqual(projects, map[string]any{"app": "acme"}) {
		t.Errorf("compose_project of %d containers = %v, want app's alone", len(got), projects)
	}
}

func TestVersionEnv(t *testing.T) {
	env := []string{"lower_VERSION=1", "SLASH_VERSION=/opt/x", "LONG_VERSION=" + strings.Repeat("1", 65),
		"OK_VERSION=1.2.3", "PATH=/bin"}
	if got, valid := versionEnv(env); !reflect.DeepEqual(got, map[string]string{"OK_VERSION": "1.2.3"}) || valid != 1 {
		t.Errorf("versionEnv = %v, %d, want OK_VERSION alone", got, valid)
	}
}

// envAPI lists one container of image sha256:0123456789abcdef; inspect answers the scripted statuses in turn (200
// with env after the script ends) and counts the requests.
func envAPI(t *testing.T, env string, statuses ...int) (sock string, n *atomic.Int32) {
	t.Helper()
	n = &atomic.Int32{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"Names":["/a"],"Image":"nginx","ImageID":"sha256:0123456789abcdef"}]`))
	})
	mux.HandleFunc("GET /images/json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("[]")) })
	mux.HandleFunc("GET /images/{id}/json", func(w http.ResponseWriter, _ *http.Request) {
		i := int(n.Add(1)) - 1
		if i < len(statuses) && statuses[i] != http.StatusOK {
			http.Error(w, "boom", statuses[i])
			return
		}
		_, _ = w.Write([]byte(`{"Config":{"Env":` + env + `}}`))
	})
	return serve(t, mux), n
}

// A failed inspect does not fail the socket and is not kept: the container goes out without VersionEnv and one
// warning, the next collection asks again, and its success is kept.
func TestContainers_inspectRetriedThenCached(t *testing.T) {
	sock, n := envAPI(t, `["NGINX_VERSION=1.31.10"]`, http.StatusInternalServerError)
	rt := New(sock)
	want := map[string]string{"NGINX_VERSION": "1.31.10"}
	for i, tc := range []struct {
		warn bool
		env  map[string]string
	}{{true, nil}, {false, want}, {false, want}} {
		got, warnings, err := rt.Containers(context.Background())
		if err != nil || len(got) != 1 {
			t.Fatalf("collection %d: %v, %+v", i, err, got)
		}
		if (len(warnings) == 1) != tc.warn || !reflect.DeepEqual(got[0].VersionEnv, tc.env) {
			t.Errorf("collection %d: VersionEnv %v, warnings %q", i, got[0].VersionEnv, warnings)
		}
	}
	if n.Load() != 2 {
		t.Errorf("inspects = %d, want 2", n.Load())
	}
}

// An image with too many version variables is logged once, not with every collection.
func TestContainers_cutVersionEnvLoggedOnce(t *testing.T) {
	vars := make([]string, maxVersionEnv+1)
	for i := range vars {
		vars[i] = fmt.Sprintf("V%02d_VERSION=1.0", i)
	}
	env, err := json.Marshal(vars)
	if err != nil {
		t.Fatal(err)
	}
	sock, _ := envAPI(t, string(env))
	rt := New(sock)
	var logs bytes.Buffer
	rt.log = slog.New(slog.NewTextHandler(&logs, nil))
	for range 2 {
		got, warnings, err := rt.Containers(context.Background())
		if err != nil || len(warnings) != 0 || len(got) != 1 || len(got[0].VersionEnv) != maxVersionEnv {
			t.Fatalf("Containers = %+v, %q, %v", got, warnings, err)
		}
	}
	if out := logs.String(); strings.Count(out, "version variables cut") != 1 || !strings.Contains(out, "found=17") {
		t.Errorf("log = %q, want one line with found=17", out)
	}
}

func TestContainers_non200(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	sock := serve(t, mux)
	_, _, err := New(sock).Containers(context.Background())
	if err == nil || !strings.Contains(err.Error(), "500") || !strings.Contains(err.Error(), sock) {
		t.Errorf("Containers err = %v, want a 500 naming the socket", err)
	}
}
