package agent

import (
	"bytes"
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
// length-limited); an image inspect answers NGINX_VERSION=1.27.3, for image id sha256:bad status 500, for
// sha256:many 17 version variables.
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
	mux.HandleFunc("GET /images/{id}/json", func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("id") {
		case "sha256:bad":
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		case "sha256:many":
			var env []string
			for i := range 17 {
				env = append(env, fmt.Sprintf("P%02d_VERSION=1.0", i))
			}
			b, _ := json.Marshal(env)
			_, _ = w.Write([]byte(`{"Config":{"Env":` + string(b) + `}}`))
			return
		}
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

// Without the mounted hostname file, or with an empty one, the name is os.Hostname() as before.
func TestCollect_hostnameFallback(t *testing.T) {
	want, _ := os.Hostname()
	for _, file := range []string{"/nonexistent/hostname", writeFile(t, "hostname", " \n")} {
		rep := Collect(context.Background(), config.Config{HostnameFile: file}, nil, "v")
		if rep.Host.Hostname != want {
			t.Errorf("%s: Hostname = %q, want %q", file, rep.Host.Hostname, want)
		}
	}
}

// No socket configured: nothing was collected, so Containers stays nil and the hub keeps what it has.
func TestCollect_noSockets(t *testing.T) {
	rep := Collect(context.Background(), config.Config{OSRelease: "/nonexistent"}, nil, "v")
	if rep.Containers != nil || rep.Errors != nil || rep.FailedSockets != nil || rep.Packages != nil {
		t.Errorf("Collect = %+v, want nothing collected", rep)
	}
	if rep.Host.OSID != "" {
		t.Errorf("OSID = %q, want empty for a missing os-release", rep.Host.OSID)
	}
}

func TestCollect_emptySocket(t *testing.T) {
	sock := apiSocket(t, "[]", "[]")
	rep := Collect(context.Background(), config.Config{}, []*collect.Runtime{collect.New(sock)}, "v")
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

// A failed image inspect costs only the version variables: the container goes out, the socket counts as answered,
// and the fault is one Errors line.
func TestCollect_imageInspectFails(t *testing.T) {
	sock := apiSocket(t, `[{"Names":["/web"],"Image":"nginx:1","ImageID":"sha256:bad"}]`,
		`[{"Id":"sha256:bad"}]`)
	rep := Collect(context.Background(), config.Config{}, []*collect.Runtime{collect.New(sock)}, "v")
	want := []agentwire.Container{{Runtime: "docker", Socket: sock, Name: "web", Image: "nginx:1", ImageID: "sha256:bad"}}
	if !reflect.DeepEqual(rep.Containers, want) {
		t.Errorf("Containers =\n%+v\nwant\n%+v", rep.Containers, want)
	}
	if len(rep.Errors) != 1 || !strings.HasPrefix(rep.Errors[0], "image bad: ") {
		t.Errorf("Errors = %q, want one image note", rep.Errors)
	}
	if rep.FailedSockets != nil {
		t.Errorf("FailedSockets = %q, want none", rep.FailedSockets)
	}
}

// A cut variable list is no collection error: 16 go out, Errors stays empty.
func TestCollect_manyVersionVariables(t *testing.T) {
	sock := apiSocket(t, `[{"Names":["/web"],"Image":"x:1","ImageID":"sha256:many"}]`, `[]`)
	rep := Collect(context.Background(), config.Config{}, []*collect.Runtime{collect.New(sock)}, "v")
	if rep.Errors != nil || len(rep.Containers) != 1 || len(rep.Containers[0].VersionEnv) != 16 {
		t.Errorf("Collect = %+v, want one container with 16 variables, no errors", rep)
	}
}

// Socket errors come before image notes, whatever the socket order: the hub cuts a long Errors list.
func TestCollect_socketErrorsFirst(t *testing.T) {
	good := apiSocket(t, `[{"Names":["/web"],"Image":"nginx:1","ImageID":"sha256:bad"}]`, `[]`)
	bad := filepath.Join(filepath.Dir(good), "missing.sock")
	rep := Collect(context.Background(), config.Config{}, []*collect.Runtime{collect.New(good), collect.New(bad)}, "v")
	if len(rep.Errors) != 2 || !strings.Contains(rep.Errors[0], bad) || !strings.HasPrefix(rep.Errors[1], "image bad: ") {
		t.Errorf("Errors = %q, want the socket error, then the image note", rep.Errors)
	}
}

// A report the hub would refuse for its size loses the version variables, with one note; containers stay. A smaller
// one keeps them.
func TestFitBody(t *testing.T) {
	env := map[string]string{}
	for i := range 16 {
		env[fmt.Sprintf("P%02d_VERSION", i)] = strings.Repeat("1", 64)
	}
	build := func(n int) agentwire.Report {
		rep := agentwire.Report{Containers: make([]agentwire.Container, n)}
		for i := range rep.Containers {
			rep.Containers[i] = agentwire.Container{Name: fmt.Sprintf("c%d", i), ImageID: "sha256:a", VersionEnv: env}
		}
		return rep
	}
	small := build(10)
	fitBody(&small)
	if small.Containers[0].VersionEnv == nil || small.Errors != nil {
		t.Errorf("small report changed: errors %q", small.Errors)
	}
	big := build(1000) // ~1.4 MB with variables
	fitBody(&big)
	if len(big.Containers) != 1000 {
		t.Fatalf("Containers = %d, want 1000", len(big.Containers))
	}
	for _, c := range big.Containers {
		if c.VersionEnv != nil {
			t.Fatalf("%s: VersionEnv kept", c.Name)
		}
	}
	if !reflect.DeepEqual(big.Errors, []string{"version variables left out: report too large"}) {
		t.Errorf("Errors = %q", big.Errors)
	}
	b, err := json.Marshal(big)
	if err != nil || len(b) > bodyLimit {
		t.Errorf("encoded %d bytes, err %v, want at most %d", len(b), err, bodyLimit)
	}
}

func TestCollect_allSocketsFail(t *testing.T) {
	dir := filepath.Dir(dockerSocket(t))
	a, b := filepath.Join(dir, "a.sock"), filepath.Join(dir, "b.sock")
	rep := Collect(context.Background(), config.Config{}, []*collect.Runtime{collect.New(a), collect.New(b)}, "v")
	if rep.Containers != nil {
		t.Errorf("Containers = %+v, want nil", rep.Containers)
	}
	if !reflect.DeepEqual(rep.FailedSockets, []string{a, b}) || len(rep.Errors) != 2 {
		t.Errorf("FailedSockets = %q, Errors = %q", rep.FailedSockets, rep.Errors)
	}
}

// The hub refuses a field over 512 bytes: such a container is dropped with one note, an over-long version label or
// repo digest is cleared instead. A nameless container never leaves the runtime.
func TestCollect_overLongFields(t *testing.T) {
	long := strings.Repeat("x", 513)
	containers := `[
		{"Names":["/ok"],"Image":"nginx:1","ImageID":"sha256:a",
		 "Labels":{"org.opencontainers.image.version":"` + long + `"}},
		{"Names":["/` + long + `"],"Image":"nginx:1","ImageID":"sha256:a"},
		{"Names":["/img"],"Image":"` + long + `","ImageID":"sha256:a"},
		{"Names":["/id"],"Image":"nginx:1","ImageID":"sha256:` + long + `"},
		{"Names":[],"Image":"nginx:1","ImageID":"sha256:a"}
	]`
	images := `[{"Id":"sha256:a","RepoDigests":["nginx@sha256:1","nginx@sha256:` + long + `"]}]`
	sock := apiSocket(t, containers, images)
	rep := Collect(context.Background(), config.Config{}, []*collect.Runtime{collect.New(sock)}, "v")
	want := []agentwire.Container{{Runtime: "docker", Socket: sock, Name: "ok", Image: "nginx:1", ImageID: "sha256:a",
		RepoDigests: []string{"nginx@sha256:1"}, VersionEnv: map[string]string{"NGINX_VERSION": "1.27.3"}}}
	if !reflect.DeepEqual(rep.Containers, want) {
		t.Errorf("Containers =\n%+v\nwant\n%+v", rep.Containers, want)
	}
	if len(rep.Errors) != 1 || !strings.HasPrefix(rep.Errors[0], "3 containers skipped: ") {
		t.Errorf("Errors = %q, want one note on 3 skipped containers", rep.Errors)
	}
	if rep.FailedSockets != nil {
		t.Errorf("FailedSockets = %q, want none", rep.FailedSockets)
	}
}

// harness runs Run with scripted post results; it ends ctx after the last scripted post's sleep.
type harness struct {
	results []error
	posts   int
	waits   []time.Duration
	logs    bytes.Buffer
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
	log := slog.New(slog.NewTextHandler(&h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if err := Run(ctx, config.Config{Interval: interval}, post, collectFn, log); err != nil {
		t.Fatalf("Run = %v, want nil", err)
	}
	if collected != h.posts {
		t.Errorf("collections = %d, posts = %d: every post wants a fresh collection", collected, h.posts)
	}
}

func TestRun_firstPostSuccess(t *testing.T) {
	h := &harness{results: []error{nil, nil}}
	h.run(t, time.Hour)
	if want := []time.Duration{time.Hour, time.Hour}; !reflect.DeepEqual(h.waits, want) {
		t.Errorf("waits = %v, want %v", h.waits, want)
	}
	if !strings.Contains(h.logs.String(), "level=INFO msg=\"first report accepted") {
		t.Errorf("logs lack the first-report line:\n%s", h.logs.String())
	}
}

func TestRun_unauthorizedKeepsRunning(t *testing.T) {
	h := &harness{results: []error{client.ErrUnauthorized, client.ErrUnauthorized, client.ErrUnauthorized}}
	h.run(t, time.Hour)
	if h.posts != 3 {
		t.Errorf("posts = %d, want 3", h.posts)
	}
	if !strings.Contains(h.logs.String(), "level=ERROR msg=\"first report: hub rejected the token") {
		t.Errorf("logs lack the rejected-token line:\n%s", h.logs.String())
	}
}

func TestRun_firstPostUnreachable(t *testing.T) {
	h := &harness{results: []error{errors.New("dial tcp: refused")}}
	h.run(t, time.Hour)
	if !strings.Contains(h.logs.String(), "level=WARN msg=\"first report: hub unreachable") {
		t.Errorf("logs lack the unreachable line:\n%s", h.logs.String())
	}
}

func TestRun_backoffAndCap(t *testing.T) {
	fail := &client.StatusError{Code: 502}
	h := &harness{results: []error{fail, fail, fail, fail, fail, fail, fail}}
	h.run(t, time.Hour)
	m := time.Minute
	want := []time.Duration{m, 2 * m, 4 * m, 8 * m, 15 * m, 15 * m, 15 * m}
	if !reflect.DeepEqual(h.waits, want) {
		t.Errorf("waits = %v, want %v", h.waits, want)
	}
}

func TestRun_recoveryToInterval(t *testing.T) {
	fail := errors.New("down")
	h := &harness{results: []error{nil, fail, fail, nil, nil, fail}}
	h.run(t, 30*time.Minute)
	m := time.Minute
	want := []time.Duration{30 * m, m, 2 * m, 30 * m, 30 * m, m}
	if !reflect.DeepEqual(h.waits, want) {
		t.Errorf("waits = %v, want %v", h.waits, want)
	}
	if !strings.Contains(h.logs.String(), "report accepted again") {
		t.Errorf("logs lack the recovery line:\n%s", h.logs.String())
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

func TestJitter(t *testing.T) {
	for range 200 {
		d := jitter(time.Hour)
		if d < 54*time.Minute || d > 66*time.Minute {
			t.Fatalf("jitter(1h) = %s, outside ±10 %%", d)
		}
	}
}
