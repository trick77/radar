package collect

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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

// fakeAPI answers the container and image lists from testdata/<prefix>-*.json; podman also answers the libpod ping.
func fakeAPI(t *testing.T, prefix string, podman bool) http.Handler {
	t.Helper()
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", prefix+"-"+name+".json")) //nolint:gosec // G304: test fixture path
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	containers, images := read("containers"), read("images")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("all") {
			t.Errorf("containers/json asked for all containers")
		}
		_, _ = w.Write(containers)
	})
	mux.HandleFunc("GET /images/json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(images) })
	if podman {
		mux.HandleFunc("GET /libpod/_ping", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("OK")) })
	}
	return mux
}

func TestContainers_docker(t *testing.T) {
	sock := serve(t, fakeAPI(t, "docker", false))
	got, err := New(sock).Containers(context.Background())
	if err != nil {
		t.Fatalf("Containers: %v", err)
	}
	want := []agentwire.Container{
		{Runtime: "docker", Socket: sock, Name: "app", Image: "ghcr.io/acme/app:2.1", ImageID: "sha256:bbb",
			RepoDigests: []string{"ghcr.io/acme/app@sha256:2222"}, VersionLabel: "2.1.0-container"},
		{Runtime: "docker", Socket: sock, Name: "db", Image: "sha256:ccc", ImageID: "sha256:ccc"},
		{Runtime: "docker", Socket: sock, Name: "web", Image: "nginx:1.27", ImageID: "sha256:aaa",
			RepoDigests: []string{"nginx@sha256:1111"}, VersionLabel: "1.27.3"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Containers =\n%+v\nwant\n%+v", got, want)
	}
}

func TestContainers_podman(t *testing.T) {
	sock := serve(t, fakeAPI(t, "podman", true))
	got, err := New(sock).Containers(context.Background())
	if err != nil {
		t.Fatalf("Containers: %v", err)
	}
	want := []agentwire.Container{{Runtime: "podman", Socket: sock, Name: "redis", Image: "docker.io/library/redis:7",
		ImageID: "sha256:ddd", RepoDigests: []string{"docker.io/library/redis@sha256:3333"}, VersionLabel: "7.4.1"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Containers =\n%+v\nwant\n%+v", got, want)
	}
}

func TestContainers_empty(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("[]")) })
	mux.HandleFunc("GET /images/json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("[]")) })
	got, err := New(serve(t, mux)).Containers(context.Background())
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
	_, err := New(sock).Containers(context.Background())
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
	_, err = New(sock).Containers(context.Background())
	if err == nil || !strings.Contains(err.Error(), sock) {
		t.Errorf("Containers err = %v, want one naming %s", err, sock)
	}
}
