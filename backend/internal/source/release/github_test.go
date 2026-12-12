package release

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

const githubToken = "ghp_release-token"

// githubServer serves pages[n-1] for ?page=n (page 1 without the parameter) of Sonarr/Sonarr's releases with a Link to
// the next page while there is one, 404 for any other repo. With etag set, page 1 carries it and answers 304 to a
// matching If-None-Match. It records every request.
type githubServer struct {
	*httptest.Server
	mu    sync.Mutex
	pages []string
	etag  string
	reqs  []*http.Request
}

func githubAPI(t *testing.T, pages ...string) *githubServer {
	t.Helper()
	g := &githubServer{pages: pages}
	g.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.reqs = append(g.reqs, r.Clone(context.Background()))
		if r.URL.Path != "/repos/Sonarr/Sonarr/releases" {
			http.NotFound(w, r)
			return
		}
		n := 1
		if p := r.URL.Query().Get("page"); p != "" {
			_, _ = fmt.Sscan(p, &n)
		}
		if n == 1 && g.etag != "" {
			if r.Header.Get("If-None-Match") == g.etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", g.etag)
		}
		if n < len(g.pages) {
			w.Header().Set("Link", fmt.Sprintf(`<%s/repos/Sonarr/Sonarr/releases?per_page=100&page=%d>; rel="next"`, g.URL, n+1))
		}
		_, _ = w.Write([]byte(g.pages[n-1]))
	}))
	t.Cleanup(g.Close)
	return g
}

// requests returns the requests so far and forgets them.
func (g *githubServer) requests() []*http.Request {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := g.reqs
	g.reqs = nil
	return out
}

func (g *githubServer) set(etag string, pages ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.etag, g.pages = etag, pages
}

func githubSources(u string) Sources {
	s := sourcesAt(u)
	s.GitHubURL = u
	s.GitHubToken = githubToken
	return s
}

func rel(tag string, draft, pre bool, published string) string {
	pub := "null"
	if published != "" {
		pub = `"` + published + `"`
	}
	return fmt.Sprintf(`{"tag_name":%q,"draft":%t,"prerelease":%t,"published_at":%s}`, tag, draft, pre, pub)
}

func page(rels ...string) string { return "[" + strings.Join(rels, ",") + "]" }

func versions(rs []source.Release) string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Version)
	}
	return strings.Join(out, " ")
}

func TestGitHub(t *testing.T) {
	page1 := page(
		rel("v5.0.0.3041", false, false, "2026-11-20T10:00:00Z"),
		rel("v5.0.0.3050", true, false, ""),
		rel("release-4.0.17.2950", false, false, "2026-10-01T10:00:00Z"),
		rel("4.0.17.2950", false, true, "2026-09-01T10:00:00Z"),
		rel("v1.6.3-beta.47", false, false, "2026-11-01T10:00:00Z"),
	)
	page2 := page(
		rel("V4.0.16.2942", false, true, "2026-08-01T10:00:00Z"),
		rel("nightly", false, true, "2026-08-02T10:00:00Z"),
		rel("chart-9.1.0", false, false, "2026-08-04T10:00:00Z"),
	)
	g := githubAPI(t, page1, page2)
	rs, err := githubSources(g.URL).GitHub(context.Background(), "Sonarr/Sonarr")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := versions(rs), "1.6.3-beta.47 4.0.16.2942 4.0.17.2950 5.0.0.3041"; got != want {
		t.Fatalf("versions = %v, want %v", got, want)
	}
	assertSorted(t, vercmp.Dotted, rs)
	// The first release of a version wins: its date and its flag.
	if r, _ := find(rs, "4.0.17.2950"); r.Prerelease || !r.Published.Equal(time.Date(2026, 10, 1, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("4.0.17.2950 = %+v", r)
	}
	if r, _ := find(rs, "4.0.16.2942"); !r.Prerelease {
		t.Errorf("4.0.16.2942 = %+v, want GitHub's pre-release flag", r)
	}
	if r, _ := find(rs, "1.6.3-beta.47"); !r.Prerelease {
		t.Errorf("1.6.3-beta.47 = %+v, want a pre-release by its version", r)
	}
	all := g.requests()
	if len(all) != 2 || all[0].Header.Get("Authorization") != "Bearer "+githubToken {
		t.Errorf("requests = %d, headers %v", len(all), all[0].Header)
	}
}

// An unchanged first page (304) returns the cached releases at the cost of one request; a changed one reads every
// page again.
func TestGitHubETag(t *testing.T) {
	g := githubAPI(t)
	g.set(`"e1"`, page(rel("v2.0.0", false, false, "")), page(rel("v1.0.0", false, false, "")))
	s := githubSources(g.URL)
	s.GitHubCache = &GitHubCache{}

	first, err := s.GitHub(context.Background(), "Sonarr/Sonarr")
	if err != nil || versions(first) != "1.0.0 2.0.0" || len(g.requests()) != 2 {
		t.Fatalf("first = %v, %v", first, err)
	}
	first[0].Version = "mutated" // a caller's change must not reach the cache

	again, err := s.GitHub(context.Background(), "Sonarr/Sonarr")
	reqs := g.requests()
	if err != nil || versions(again) != "1.0.0 2.0.0" || len(reqs) != 1 || reqs[0].Header.Get("If-None-Match") != `"e1"` {
		t.Errorf("cached = %v, %v, %d requests", again, err, len(reqs))
	}

	g.set(`"e2"`, page(rel("v3.0.0", false, false, "")), page(rel("v2.0.0", false, false, "")))
	changed, err := s.GitHub(context.Background(), "Sonarr/Sonarr")
	if err != nil || versions(changed) != "2.0.0 3.0.0" || len(g.requests()) != 2 {
		t.Errorf("changed = %v, %v", changed, err)
	}
}

// Without a stable release in the first pages, reading goes on to the first page holding one.
func TestGitHubPagesUntilStable(t *testing.T) {
	pages := make([]string, 8)
	for i := range pages {
		pages[i] = page(rel(fmt.Sprintf("v2.0.0-beta.%d", 100-i), false, false, ""))
	}
	pages[5] = page(rel("v1.9.0", false, false, ""))
	g := githubAPI(t, pages...)
	rs, err := githubSources(g.URL).GitHub(context.Background(), "Sonarr/Sonarr")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(g.requests()); n != 6 {
		t.Errorf("requests = %d, want 6 (up to the page with a stable release)", n)
	}
	if r, ok := find(rs, "1.9.0"); !ok || r.Prerelease {
		t.Errorf("1.9.0 = %+v, %v", r, ok)
	}
}

func TestGitHubFaults(t *testing.T) {
	g := githubAPI(t, "[]")
	_, err := githubSources(g.URL).GitHub(context.Background(), "Sonarr/Missing")
	if err == nil || !strings.Contains(err.Error(), "Sonarr/Missing") || strings.Contains(err.Error(), githubToken) {
		t.Errorf("404 = %v, want an error naming the repo, no token", err)
	}

	// A next link to another host would carry the token there.
	var hits sync.Map
	evil := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		hits.Store(r.Header.Get("Authorization"), true)
	}))
	defer evil.Close()
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Link", `<`+evil.URL+`/repos/Sonarr/Sonarr/releases?page=2>; rel="next"`)
		_, _ = w.Write([]byte("[]"))
	}))
	defer elsewhere.Close()
	if _, err := githubSources(elsewhere.URL).GitHub(context.Background(), "Sonarr/Sonarr"); err == nil {
		t.Error("foreign next link followed")
	}
	if _, ok := hits.Load("Bearer " + githubToken); ok {
		t.Error("token sent to the foreign host")
	}
}

func TestTagVersion(t *testing.T) {
	for _, tc := range []struct {
		name, tag, want string
		ok              bool
	}{
		{"Sonarr", "v5.0.0.3041", "5.0.0.3041", true},
		{"nginx", "Release-v1.31.10", "1.31.10", true},
		{"Sonarr", "sonarr-4.0.1.2", "4.0.1.2", true},
		{"Bazarr", "v1.6.3-beta.47", "1.6.3-beta.47", true},
		{"x", "chart-9.1.0", "", false},
		{"nginx", "nginx", "", false},
		{"x", "nightly", "", false},
	} {
		if got, ok := tagVersion(tc.name, tc.tag); got != tc.want || ok != tc.ok {
			t.Errorf("tagVersion(%q, %q) = %q, %v; want %q, %v", tc.name, tc.tag, got, ok, tc.want, tc.ok)
		}
	}
}
