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
			for _, f := range failInfo {
				if f == v {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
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
	srv, paths := goProxy(t, list, "v3.7.9")
	rs, err := goSources(srv.URL).GoModule(context.Background(), "github.com/traefik/traefik/v3")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rs {
		got = append(got, r.Version)
	}
	if want := []string{"2.0.0", "3.7.9", "3.8.0-rc.1", "3.8.0"}; strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("versions = %v, want %v", got, want)
	}
	assertSorted(t, vercmp.Dotted, rs)
	if r, _ := find(rs, "3.8.0-rc.1"); !r.Prerelease || !r.Published.IsZero() {
		t.Errorf("rc = %+v, want a pre-release without a date", r)
	}
	if r, _ := find(rs, "3.8.0"); r.Prerelease || !r.Published.Equal(time.Date(2026, 11, 23, 10, 52, 13, 0, time.UTC)) {
		t.Errorf("3.8.0 = %+v", r)
	}
	if r, _ := find(rs, "3.7.9"); !r.Published.IsZero() {
		t.Errorf("3.7.9 = %+v, want no date after a failing .info", r)
	}
	if p := paths(); len(p) == 0 || p[0] != "/github.com/traefik/traefik/v3/@v/list" {
		t.Errorf("paths = %v", p)
	}
}

func TestGoModuleIncompatible(t *testing.T) {
	srv, paths := goProxy(t, "v25.0.6+incompatible\nv25.0.5+incompatible\nv25.0.5\nv1.13.1\n")
	rs, err := goSources(srv.URL).GoModule(context.Background(), "github.com/docker/docker")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rs {
		got = append(got, r.Version)
	}
	if want := []string{"1.13.1", "25.0.5", "25.0.6"}; strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("versions = %v, want %v", got, want)
	}
	if r, _ := find(rs, "25.0.6"); r.Published.IsZero() {
		t.Errorf("25.0.6 = %+v, want a date", r)
	}
	// The .info request names the version as the proxy lists it.
	if !slices.Contains(paths(), "/github.com/docker/docker/@v/v25.0.6+incompatible.info") {
		t.Errorf("paths = %v", paths())
	}
}

func TestGoModuleDatesOnlyTheNewest(t *testing.T) {
	var lines []string
	for i := range 35 {
		lines = append(lines, fmt.Sprintf("v1.%d.0", i))
	}
	lines = append(lines, "v1.99.0-rc.1")
	srv, paths := goProxy(t, strings.Join(lines, "\n"))
	rs, err := goSources(srv.URL).GoModule(context.Background(), "example.com/m")
	if err != nil {
		t.Fatal(err)
	}
	infos := 0
	for _, p := range paths() {
		if strings.HasSuffix(p, ".info") {
			infos++
		}
	}
	if infos != goInfoMax {
		t.Errorf(".info requests = %d, want %d", infos, goInfoMax)
	}
	for _, v := range []string{"1.34.0", "1.5.0"} {
		if r, _ := find(rs, v); r.Published.IsZero() {
			t.Errorf("%s has no date", v)
		}
	}
	for _, v := range []string{"1.4.0", "1.0.0", "1.99.0-rc.1"} {
		if r, _ := find(rs, v); !r.Published.IsZero() {
			t.Errorf("%s has a date, want none", v)
		}
	}
}

func TestGoModuleEscapesUpperCase(t *testing.T) {
	srv, paths := goProxy(t, "v1.4.0\n")
	if _, err := goSources(srv.URL).GoModule(context.Background(), "github.com/BurntSushi/toml"); err != nil {
		t.Fatal(err)
	}
	want := []string{"/github.com/!burnt!sushi/toml/@v/list", "/github.com/!burnt!sushi/toml/@v/v1.4.0.info"}
	if got := paths(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("paths = %v, want %v", got, want)
	}
}

func TestGoModuleErrors(t *testing.T) {
	ctx := context.Background()
	for _, code := range []int{http.StatusNotFound, http.StatusGone} {
		srv, _ := serve(t, code, []byte("not found"))
		_, err := goSources(srv.URL).GoModule(ctx, "example.com/missing")
		if !isStatus(err, code) || !strings.Contains(err.Error(), "example.com/missing") {
			t.Errorf("%d: err = %v", code, err)
		}
	}
	empty, _ := serve(t, http.StatusOK, []byte("\n"))
	if _, err := goSources(empty.URL).GoModule(ctx, "example.com/empty"); err == nil ||
		!strings.Contains(err.Error(), "example.com/empty") {
		t.Errorf("empty list: err = %v", err)
	}
}
