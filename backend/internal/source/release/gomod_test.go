package release

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/radar/internal/vercmp"
)

// goProxy serves list for every @v/list and a .info document per version; failInfo names versions whose .info
// answers 500. It records every request path.
func goProxy(t *testing.T, list string, failInfo ...string) (*httptest.Server, func() []string) {
	t.Helper()
	var (
		mu    sync.Mutex
		paths []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/@v/list"):
			_, _ = w.Write([]byte(list))
		case strings.HasSuffix(r.URL.Path, ".info"):
			v := strings.TrimSuffix(r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:], ".info")
			if slices.Contains(failInfo, v) {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = fmt.Fprintf(w, `{"Version":%q,"Time":"2026-11-23T10:52:13Z"}`, v)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), paths...)
	}
}

func goSources(u string) Sources {
	s := sourcesAt(u)
	s.GoProxyURL = u
	return s
}

func TestGoModule(t *testing.T) {
	list := "v3.8.0\nv3.8.0-rc.1\nv3.7.9\nv0.0.0-20240101120000-abcdef123456\nv2.0.0+incompatible\n\n"
	srv, _ := goProxy(t, list, "v3.7.9")
	rs, err := goSources(srv.URL).GoModule(context.Background(), "github.com/traefik/traefik/v3")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := versions(rs), "2.0.0 3.7.9 3.8.0-rc.1 3.8.0"; got != want {
		t.Fatalf("versions = %v, want %v", got, want)
	}
	assertSorted(t, vercmp.Dotted, rs)
	if r, _ := find(rs, "3.8.0-rc.1"); !r.Prerelease {
		t.Errorf("rc = %+v, want a pre-release", r)
	}
	if r, _ := find(rs, "3.8.0"); r.Prerelease || !r.Published.Equal(time.Date(2026, 11, 23, 10, 52, 13, 0, time.UTC)) {
		t.Errorf("3.8.0 = %+v", r)
	}
	if r, _ := find(rs, "3.7.9"); !r.Published.IsZero() {
		t.Errorf("3.7.9 = %+v, want no date after a failing .info", r)
	}
}

func TestGoModuleIncompatible(t *testing.T) {
	srv, paths := goProxy(t, "v25.0.6+incompatible\nv25.0.5+incompatible\nv25.0.5\nv1.13.1\n")
	rs, err := goSources(srv.URL).GoModule(context.Background(), "github.com/docker/docker")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := versions(rs), "1.13.1 25.0.5 25.0.6"; got != want {
		t.Fatalf("versions = %v, want %v", got, want)
	}
	// The .info request names the version as the proxy lists it.
	if !slices.Contains(paths(), "/github.com/docker/docker/@v/v25.0.6+incompatible.info") {
		t.Errorf("paths = %v", paths())
	}
}

func TestGoModuleEscapesUpperCase(t *testing.T) {
	srv, paths := goProxy(t, "v1.4.0\n")
	if _, err := goSources(srv.URL).GoModule(context.Background(), "github.com/BurntSushi/toml"); err != nil {
		t.Fatal(err)
	}
	if p := paths(); len(p) == 0 || p[0] != "/github.com/!burnt!sushi/toml/@v/list" {
		t.Errorf("paths = %v", p)
	}
}

func TestGoModuleNotFound(t *testing.T) {
	srv, _ := serve(t, http.StatusGone, []byte("not found"))
	if _, err := goSources(srv.URL).GoModule(context.Background(), "example.com/missing"); !isStatus(err, http.StatusGone) {
		t.Errorf("err = %v", err)
	}
}
