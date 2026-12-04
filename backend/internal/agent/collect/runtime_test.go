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
			VersionEnv: map[string]string{"GO_VERSION": "1.27.4"}},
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
	want := []agentwire.Container{{Runtime: "podman", Socket: sock, Name: "redis", Image: "docker.io/library/redis:7",
		ImageID: "sha256:ddd", RepoDigests: []string{"docker.io/library/redis@sha256:3333"}, VersionLabel: "7.4.1",
		VersionEnv: map[string]string{"REDIS_VERSION": "7.4.1"}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Containers =\n%+v\nwant\n%+v", got, want)
	}
}

// Two containers of one image cost one inspect; both carry the image's version variables.
func TestContainers_oneInspectPerImage(t *testing.T) {
	var n atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"Names":["/a"],"Image":"nginx","ImageID":"sha256:aaa"},
			{"Names":["/b"],"Image":"nginx","ImageID":"sha256:aaa"}]`))
	})
	mux.HandleFunc("GET /images/json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("[]")) })
	mux.HandleFunc("GET /images/{id}/json", func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		_, _ = w.Write([]byte(`{"Config":{"Env":["NGINX_VERSION=1.31.10"]}}`))
	})
	got, _, err := New(serve(t, mux)).Containers(context.Background())
	if err != nil {
		t.Fatalf("Containers: %v", err)
	}
	if n.Load() != 1 {
		t.Errorf("inspects = %d, want 1", n.Load())
	}
	for _, c := range got {
		if c.VersionEnv["NGINX_VERSION"] != "1.31.10" {
			t.Errorf("%s: VersionEnv = %v", c.Name, c.VersionEnv)
		}
	}
}

// A failed inspect does not fail the socket: the containers are reported without VersionEnv, with one warning for
// the image.
func TestContainers_inspectFails(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"Names":["/a"],"Image":"nginx","ImageID":"sha256:0123456789abcdef"},
			{"Names":["/b"],"Image":"nginx","ImageID":"sha256:0123456789abcdef"}]`))
	})
	mux.HandleFunc("GET /images/json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("[]")) })
	mux.HandleFunc("GET /images/{id}/json", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	sock := serve(t, mux)
	got, warnings, err := New(sock).Containers(context.Background())
	if err != nil {
		t.Fatalf("Containers: %v", err)
	}
	want := []agentwire.Container{
		{Runtime: "docker", Socket: sock, Name: "a", Image: "nginx", ImageID: "sha256:0123456789abcdef"},
		{Runtime: "docker", Socket: sock, Name: "b", Image: "nginx", ImageID: "sha256:0123456789abcdef"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Containers =\n%+v\nwant\n%+v", got, want)
	}
	if len(warnings) != 1 || !strings.HasPrefix(warnings[0], "image 0123456789ab: ") ||
		!strings.Contains(warnings[0], "500") {
		t.Errorf("warnings = %q, want one 500 note on image 0123456789ab", warnings)
	}
}

func TestVersionEnv(t *testing.T) {
	var many []string
	want := map[string]string{}
	for i := range 17 {
		k := fmt.Sprintf("P%02d_VERSION", i)
		many = append(many, k+"=1.0")
		if i < 16 {
			want[k] = "1.0"
		}
	}
	for _, tc := range []struct {
		name  string
		env   []string
		want  map[string]string
		valid int
	}{
		{"none", nil, nil, 0},
		{"filtered", []string{"lower_VERSION=1", "WITH_SPACE_VERSION=1 2", "SLASH_VERSION=/opt/x", "NOEQ_VERSION",
			"_LEAD_VERSION=1", "VERSION=1", "LONG_VERSION=" + strings.Repeat("1", 65), "DASH_VERSION=-1",
			"OK_VERSION=" + strings.Repeat("1", 64), "PKG_VERSION=1:2.3"}, map[string]string{
			"OK_VERSION": strings.Repeat("1", 64)}, 1},
		{"key length", []string{strings.Repeat("L", 57) + "_VERSION=1", strings.Repeat("K", 56) + "_VERSION=1"},
			map[string]string{strings.Repeat("K", 56) + "_VERSION": "1"}, 1},
		{"first 16 by key", many, want, 17},
	} {
		if got, valid := versionEnv(tc.env); !reflect.DeepEqual(got, tc.want) || valid != tc.valid {
			t.Errorf("%s: versionEnv = %v, %d, want %v, %d", tc.name, got, valid, tc.want, tc.valid)
		}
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

// An image's variables are inspected once and kept for later collections; an empty result is kept too.
func TestContainers_inspectCached(t *testing.T) {
	for _, env := range []string{`["NGINX_VERSION=1.31.10"]`, `["PATH=/bin"]`} {
		sock, n := envAPI(t, env)
		rt := New(sock)
		var first []agentwire.Container
		for i := range 2 {
			got, warnings, err := rt.Containers(context.Background())
			if err != nil || warnings != nil {
				t.Fatalf("%s: collection %d: %v, warnings %q", env, i, err, warnings)
			}
			if i == 0 {
				first = got
			} else if !reflect.DeepEqual(got, first) {
				t.Errorf("%s: second collection = %+v, want %+v", env, got, first)
			}
		}
		if n.Load() != 1 {
			t.Errorf("%s: inspects = %d, want 1", env, n.Load())
		}
	}
}

// A failed inspect is not kept: the next collection asks again, and its success is kept.
func TestContainers_inspectRetried(t *testing.T) {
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

// An image no listed container uses any more leaves the cache.
func TestContainers_cacheEvicted(t *testing.T) {
	sock, _ := envAPI(t, `["NGINX_VERSION=1.31.10"]`)
	rt := New(sock)
	if _, _, err := rt.Containers(context.Background()); err != nil {
		t.Fatal(err)
	}
	rt.mu.Lock()
	rt.envs["sha256:gone"] = nil
	rt.mu.Unlock()
	if _, _, err := rt.Containers(context.Background()); err != nil {
		t.Fatal(err)
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if _, ok := rt.envs["sha256:gone"]; ok || len(rt.envs) != 1 {
		t.Errorf("cache = %v, want only the listed image", rt.envs)
	}
}

// A cut list is no fault: no warning, one WARN log line when the image is inspected, none from the cache.
func TestContainers_capLogged(t *testing.T) {
	var env []string
	for i := range 17 {
		env = append(env, fmt.Sprintf("P%02d_VERSION=1.0", i))
	}
	b, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	sock, _ := envAPI(t, string(b))
	rt := New(sock)
	var buf bytes.Buffer
	rt.log = slog.New(slog.NewTextHandler(&buf, nil))
	for i := range 2 {
		got, warnings, err := rt.Containers(context.Background())
		if err != nil || warnings != nil {
			t.Fatalf("collection %d: %v, warnings %q", i, err, warnings)
		}
		if len(got[0].VersionEnv) != 16 {
			t.Errorf("collection %d: %d variables, want 16", i, len(got[0].VersionEnv))
		}
	}
	out := buf.String()
	if strings.Count(out, "level=WARN") != 1 || !strings.Contains(out, "image=0123456789ab") ||
		!strings.Contains(out, "found=17") || !strings.Contains(out, "reported=16") {
		t.Errorf("log = %q, want one WARN on image 0123456789ab, 17 found, 16 reported", out)
	}
}

// The field reaches the wire as version_env (what `radar-agent print` writes); without entries it is left out.
func TestVersionEnv_json(t *testing.T) {
	b, err := json.Marshal(agentwire.Container{Name: "web", VersionEnv: map[string]string{"NGINX_VERSION": "1.31.10"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"version_env":{"NGINX_VERSION":"1.31.10"}`) {
		t.Errorf("JSON = %s, want version_env", b)
	}
	b, err = json.Marshal(agentwire.Container{Name: "web"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "version_env") {
		t.Errorf("JSON = %s, want no version_env", b)
	}
}

func TestContainers_empty(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("[]")) })
	mux.HandleFunc("GET /images/json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("[]")) })
	got, _, err := New(serve(t, mux)).Containers(context.Background())
	if err != nil {
		t.Fatalf("Containers: %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Errorf("Containers = %#v, want empty non-nil", got)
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

func TestContainers_missingSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "ra")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "missing.sock")
	_, _, err = New(sock).Containers(context.Background())
	if err == nil || !strings.Contains(err.Error(), sock) {
		t.Errorf("Containers err = %v, want one naming %s", err, sock)
	}
}
