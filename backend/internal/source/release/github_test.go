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
			w.Header().Set("Link", fmt.Sprintf(`<%s/repos/Sonarr/Sonarr/releases?per_page=100&page=%d>; rel="next", `+
				`<%s/repos/Sonarr/Sonarr/releases?per_page=100&page=%d>; rel="last"`, g.URL, n+1, g.URL, len(g.pages)))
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
		rel("sonarr-4.0.1.2", false, false, "2026-07-01T10:00:00Z"),
		rel("nightly", false, true, "2026-08-02T10:00:00Z"),
		rel("latest-build", false, false, "2026-08-03T10:00:00Z"),
		rel("chart-9.1.0", false, false, "2026-08-04T10:00:00Z"),
		rel("cli-v2.3.0", false, false, "2026-08-05T10:00:00Z"),
	)
	g := githubAPI(t, page1, page2)
	rs, err := githubSources(g.URL).GitHub(context.Background(), "Sonarr/Sonarr")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := versions(rs), "1.6.3-beta.47 4.0.1.2 4.0.16.2942 4.0.17.2950 5.0.0.3041"; got != want {
		t.Fatalf("versions = %v, want %v", got, want)
	}
	assertSorted(t, vercmp.Dotted, rs)
	if r, _ := find(rs, "5.0.0.3041"); r.Prerelease || !r.Published.Equal(time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("5.0.0.3041 = %+v", r)
	}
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
	if len(all) != 2 {
		t.Fatalf("requests = %d, want 2", len(all))
	}
	r := all[0]
	if r.URL.Path != "/repos/Sonarr/Sonarr/releases" || r.URL.Query().Get("per_page") != "100" {
		t.Errorf("url = %s", r.URL)
	}
	if r.Header.Get("Accept") != "application/vnd.github+json" || r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" ||
		r.Header.Get("Authorization") != "Bearer "+githubToken || r.Header.Get("If-None-Match") != "" {
		t.Errorf("headers = %v", r.Header)
	}
	if all[1].URL.Query().Get("page") != "2" {
		t.Errorf("second request = %s", all[1].URL)
	}
}

// An unchanged first page (304) returns the cached releases at the cost of one request; a changed one reads every
// page again.
func TestGitHubETag(t *testing.T) {
	g := githubAPI(t, page(rel("v2.0.0", false, false, "")), page(rel("v1.0.0", false, false, "")))
	g.set(`"e1"`, g.pages...)
	s := githubSources(g.URL)
	s.GitHubCache = &GitHubCache{}

	first, err := s.GitHub(context.Background(), "Sonarr/Sonarr")
	if err != nil || versions(first) != "1.0.0 2.0.0" {
		t.Fatalf("first = %v, %v", first, err)
	}
	if n := len(g.requests()); n != 2 {
		t.Fatalf("first read: %d requests, want 2", n)
	}
	first[0].Version = "mutated" // a caller's change must not reach the cache

	again, err := s.GitHub(context.Background(), "Sonarr/Sonarr")
	reqs := g.requests()
	if err != nil || versions(again) != "1.0.0 2.0.0" {
		t.Errorf("cached = %v, %v", again, err)
	}
	if len(reqs) != 1 || reqs[0].Header.Get("If-None-Match") != `"e1"` {
		t.Errorf("unchanged read: %d requests, If-None-Match %q", len(reqs), reqs[0].Header.Get("If-None-Match"))
	}

	g.set(`"e2"`, page(rel("v3.0.0", false, false, "")), page(rel("v2.0.0", false, false, "")),
		page(rel("v1.0.0", false, false, "")))
	changed, err := s.GitHub(context.Background(), "Sonarr/Sonarr")
	if err != nil || versions(changed) != "1.0.0 2.0.0 3.0.0" {
		t.Errorf("changed = %v, %v", changed, err)
	}
	if n := len(g.requests()); n != 3 {
		t.Errorf("changed read: %d requests, want every page", n)
	}
	if _, err := s.GitHub(context.Background(), "Sonarr/Sonarr"); err != nil || len(g.requests()) != 1 {
		t.Errorf("new etag not remembered: %v", err)
	}

	// Without a cache nothing is conditional.
	s.GitHubCache = nil
	if _, err := s.GitHub(context.Background(), "Sonarr/Sonarr"); err != nil {
		t.Fatal(err)
	}
	if reqs := g.requests(); len(reqs) != 3 || reqs[0].Header.Get("If-None-Match") != "" {
		t.Errorf("uncached: %d requests", len(reqs))
	}
}

func TestGitHubWithoutToken(t *testing.T) {
	g := githubAPI(t, "[]")
	s := githubSources(g.URL)
	s.GitHubToken = ""
	if _, err := s.GitHub(context.Background(), "Sonarr/Sonarr"); err != nil {
		t.Fatal(err)
	}
	if h := g.requests()[0].Header.Get("Authorization"); h != "" {
		t.Errorf("Authorization = %q, want none", h)
	}
}

func TestGitHubPageCap(t *testing.T) {
	pages := make([]string, 5)
	for i := range pages {
		pages[i] = page(rel(fmt.Sprintf("v1.%d.0", i), false, false, ""))
	}
	g := githubAPI(t, pages...)
	rs, err := githubSources(g.URL).GitHub(context.Background(), "Sonarr/Sonarr")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(g.requests()); len(rs) != githubPagesMax || n != githubPagesMax {
		t.Errorf("releases = %d, requests = %d, want %d each", len(rs), n, githubPagesMax)
	}
}

// Without a stable release in the first pages, reading goes on to the first page holding one, at most
// githubPagesStableMax pages.
func TestGitHubPagesUntilStable(t *testing.T) {
	betas := func(n int) []string {
		pages := make([]string, n)
		for i := range pages {
			pages[i] = page(rel(fmt.Sprintf("v2.0.0-beta.%d", 100-i), false, false, ""),
				rel(fmt.Sprintf("v2.0.%d", 100-i), false, true, ""))
		}
		return pages
	}
	pages := betas(12)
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

	g.set("", betas(12)...)
	if _, err := githubSources(g.URL).GitHub(context.Background(), "Sonarr/Sonarr"); err != nil {
		t.Fatal(err)
	}
	if n := len(g.requests()); n != githubPagesStableMax {
		t.Errorf("requests = %d, want %d", n, githubPagesStableMax)
	}
}

func TestGitHubEmpty(t *testing.T) {
	g := githubAPI(t, page(rel("nightly", false, false, ""), rel("v2.0.0", true, false, "")))
	rs, err := githubSources(g.URL).GitHub(context.Background(), "Sonarr/Sonarr")
	if err != nil || len(rs) != 0 {
		t.Errorf("releases = %v, %v; want none and no error", rs, err)
	}
}

func TestGitHubFaults(t *testing.T) {
	g := githubAPI(t, "[]")
	s := githubSources(g.URL)
	_, err := s.GitHub(context.Background(), "Sonarr/Missing")
	if err == nil || !strings.Contains(err.Error(), "Sonarr/Missing") || !strings.Contains(err.Error(), "not found") {
		t.Errorf("404 = %v, want an error naming the repo", err)
	}
	if err != nil && strings.Contains(err.Error(), githubToken) {
		t.Errorf("token in error: %v", err)
	}
	for _, repo := range []string{"", "sonarr", "a/b/c", "/b"} {
		if _, err := s.GitHub(context.Background(), repo); err == nil {
			t.Errorf("repo %q: no error", repo)
		}
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"message":"oops"}`))
	}))
	defer bad.Close()
	if _, err := githubSources(bad.URL).GitHub(context.Background(), "Sonarr/Sonarr"); err == nil ||
		!strings.Contains(err.Error(), "decode") {
		t.Errorf("bad body = %v", err)
	}

	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Link", `<https://evil.example/repos/Sonarr/Sonarr/releases?page=2>; rel="next"`)
		_, _ = w.Write([]byte("[]"))
	}))
	defer elsewhere.Close()
	if _, err := githubSources(elsewhere.URL).GitHub(context.Background(), "Sonarr/Sonarr"); err == nil ||
		!strings.Contains(err.Error(), "points elsewhere") {
		t.Errorf("foreign next link = %v", err)
	}
}

func TestTagVersion(t *testing.T) {
	for _, tc := range []struct {
		name, tag, want string
		ok              bool
	}{
		{"Sonarr", "v5.0.0.3041", "5.0.0.3041", true},
		{"nginx", "release-1.31.10", "1.31.10", true},
		{"nginx", "Release-v1.31.10", "1.31.10", true},
		{"x", "version-2.1.0", "2.1.0", true},
		{"Sonarr", "sonarr-4.0.1.2", "4.0.1.2", true},
		{"Sonarr", "Sonarr-v4.0.1.2", "4.0.1.2", true},
		{"Bazarr", "v1.6.3-beta.47", "1.6.3-beta.47", true},
		{"x", "V2.0.0", "2.0.0", true},
		{"x", "4.0.17.2950", "4.0.17.2950", true},
		{"x", "chart-9.1.0", "", false},
		{"x", "cli-v2.3.0", "", false},
		{"nginx", "nginx", "", false},
		{"x", "nightly", "", false},
		{"x", "v", "", false},
		{"x", "", "", false},
	} {
		if got, ok := tagVersion(tc.name, tc.tag); got != tc.want || ok != tc.ok {
			t.Errorf("tagVersion(%q, %q) = %q, %v; want %q, %v", tc.name, tc.tag, got, ok, tc.want, tc.ok)
		}
	}
}
