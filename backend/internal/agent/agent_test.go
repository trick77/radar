package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/trick77/radar/internal/agent/client"
	"github.com/trick77/radar/internal/agent/collect"
	"github.com/trick77/radar/internal/agent/config"
	"github.com/trick77/radar/internal/agentwire"
)

// apiSocket serves a container and an image list on a real unix socket in a short temp dir (socket paths are
// length-limited); an image inspect answers NGINX_VERSION=1.27.3.
func apiSocket(t *testing.T, containers, images string) string {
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
	mux := http.NewServeMux()
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(containers))
	})
	mux.HandleFunc("GET /images/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(images))
	})
	mux.HandleFunc("GET /images/{id}/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Config":{"Env":["PATH=/usr/bin","NGINX_VERSION=1.27.3"]}}`))
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

// dockerSocket serves one running container.
func dockerSocket(t *testing.T) string {
	t.Helper()
	return apiSocket(t, `[{"Names":["/web"],"Image":"nginx:1","ImageID":"sha256:a"}]`,
		`[{"Id":"sha256:a","RepoDigests":["nginx@sha256:1"]}]`)
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCollect_allAnswered(t *testing.T) {
	sock := dockerSocket(t)
	cfg := config.Config{OSRelease: writeFile(t, "os-release", "ID=debian\nVERSION_ID=\"12\"\n"),
		HostnameFile: writeFile(t, "hostname", "web-01\n")}
	rep := Collect(context.Background(), cfg, []*collect.Runtime{collect.New(sock)}, "1.0.0")
	want := agentwire.Report{Schema: agentwire.Schema, AgentVersion: "1.0.0",
		Host: agentwire.Host{Hostname: "web-01", OSID: "debian", OSVersion: "12", Arch: runtime.GOARCH},
		Containers: []agentwire.Container{{Runtime: "docker", Socket: sock, Name: "web", Image: "nginx:1",
			ImageID: "sha256:a", RepoDigests: []string{"nginx@sha256:1"},
			VersionEnv: map[string]string{"NGINX_VERSION": "1.27.3"}}}}
	if !reflect.DeepEqual(rep, want) {
		t.Errorf("Collect =\n%+v\nwant\n%+v", rep, want)
	}
}

// No socket configured: nothing was collected, so Containers stays nil and the hub keeps what it has. An answering
// socket without containers sends an empty list, so the hub clears.
func TestCollect_nilVersusEmpty(t *testing.T) {
	rep := Collect(context.Background(), config.Config{OSRelease: "/nonexistent"}, nil, "v")
	if rep.Containers != nil || rep.Errors != nil || rep.FailedSockets != nil || rep.Packages != nil {
		t.Errorf("Collect = %+v, want nothing collected", rep)
	}
	sock := apiSocket(t, "[]", "[]")
	rep = Collect(context.Background(), config.Config{}, []*collect.Runtime{collect.New(sock)}, "v")
	if rep.Containers == nil || len(rep.Containers) != 0 || rep.Errors != nil {
		t.Errorf("Collect = %+v, want empty non-nil containers", rep)
	}
}

// One failed socket must not hide the others: their containers go out, the failed one is named so the hub keeps
// its rows.
func TestCollect_oneSocketFails(t *testing.T) {
	good := dockerSocket(t)
	bad := filepath.Join(filepath.Dir(good), "missing.sock")
	rep := Collect(context.Background(), config.Config{}, []*collect.Runtime{collect.New(good), collect.New(bad)}, "v")
	if len(rep.Containers) != 1 || rep.Containers[0].Socket != good || rep.Containers[0].Name != "web" {
		t.Errorf("Containers = %+v, want web of %s", rep.Containers, good)
	}
	if !reflect.DeepEqual(rep.FailedSockets, []string{bad}) {
		t.Errorf("FailedSockets = %q, want [%s]", rep.FailedSockets, bad)
	}
	if len(rep.Errors) != 1 || !strings.Contains(rep.Errors[0], bad) {
		t.Errorf("Errors = %q, want one naming %s", rep.Errors, bad)
	}
}

// A report the hub would refuse for its size loses the version variables, with one note; containers stay.
func TestFitBody(t *testing.T) {
	env := map[string]string{}
	for i := range 16 {
		env[fmt.Sprintf("P%02d_VERSION", i)] = strings.Repeat("1", 64)
	}
	big := agentwire.Report{Containers: make([]agentwire.Container, 1000)} // ~1.4 MB with variables
	for i := range big.Containers {
		big.Containers[i] = agentwire.Container{Name: fmt.Sprintf("c%d", i), ImageID: "sha256:a", VersionEnv: env}
	}
	fitBody(&big)
	if len(big.Containers) != 1000 || big.Containers[0].VersionEnv != nil || len(big.Errors) != 1 {
		t.Fatalf("containers %d, first env %v, errors %q", len(big.Containers), big.Containers[0].VersionEnv, big.Errors)
	}
	b, err := json.Marshal(big)
	if err != nil || len(b) > bodyLimit {
		t.Errorf("encoded %d bytes, err %v, want at most %d", len(b), err, bodyLimit)
	}
}

// harness runs Run with scripted post results; it ends ctx after the last scripted post's sleep.
type harness struct {
	results []error
	posts   int
	waits   []time.Duration
}

func (h *harness) run(t *testing.T, interval time.Duration) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	oldSleep, oldJitter := sleep, jitter
	t.Cleanup(func() { sleep, jitter = oldSleep, oldJitter })
	jitter = func(d time.Duration) time.Duration { return d }
	sleep = func(ctx context.Context, d time.Duration) bool {
		h.waits = append(h.waits, d)
		if len(h.waits) >= len(h.results) {
			cancel()
		}
		return ctx.Err() == nil
	}
	collected := 0
	collectFn := func(context.Context) agentwire.Report {
		collected++
		return agentwire.Report{Schema: agentwire.Schema}
	}
	post := func(context.Context, agentwire.Report) error {
		err := h.results[h.posts]
		h.posts++
		return err
	}
	if err := Run(ctx, config.Config{Interval: interval}, post, collectFn, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("Run = %v, want nil", err)
	}
	if collected != h.posts {
		t.Errorf("collections = %d, posts = %d: every post wants a fresh collection", collected, h.posts)
	}
}

func TestRun_unauthorizedKeepsRunning(t *testing.T) {
	h := &harness{results: []error{client.ErrUnauthorized, client.ErrUnauthorized, client.ErrUnauthorized}}
	h.run(t, time.Hour)
	if h.posts != 3 {
		t.Errorf("posts = %d, want 3", h.posts)
	}
}

func TestRun_backoffAndRecovery(t *testing.T) {
	fail := errors.New("down")
	h := &harness{results: []error{nil, fail, fail, nil, nil, fail}}
	h.run(t, 30*time.Minute)
	m := time.Minute
	want := []time.Duration{30 * m, m, 2 * m, 30 * m, 30 * m, m}
	if !reflect.DeepEqual(h.waits, want) {
		t.Errorf("waits = %v, want %v", h.waits, want)
	}
}

func TestRun_endsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := Run(ctx, config.Config{Interval: time.Hour}, func(context.Context, agentwire.Report) error {
		t.Error("posted after ctx ended")
		return nil
	}, func(context.Context) agentwire.Report { return agentwire.Report{} }, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Errorf("Run = %v, want nil", err)
	}
}
