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

	"github.com/trick77/radar/internal/vercmp"
)

const githubToken = "ghp_release-token"

// githubAPI serves pages[n] for ?page=n (page 1 without the parameter) with a Link to the next page while there is
// one, 404 for any other repo than Sonarr/Sonarr. It records every request.
func githubAPI(t *testing.T, pages ...string) (*httptest.Server, func() []*http.Request) {
	t.Helper()
	var (
		mu   sync.Mutex
		reqs []*http.Request
	)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqs = append(reqs, r.Clone(context.Background()))
		mu.Unlock()
		if r.URL.Path != "/repos/Sonarr/Sonarr/releases" {
			http.NotFound(w, r)
			return
		}
		n := 1
		if p := r.URL.Query().Get("page"); p != "" {
			_, _ = fmt.Sscan(p, &n)
		}
		if n < len(pages) {
			w.Header().Set("Link", fmt.Sprintf(`<%s/repos/Sonarr/Sonarr/releases?per_page=100&page=%d>; rel="next", `+
				`<%s/repos/Sonarr/Sonarr/releases?per_page=100&page=%d>; rel="last"`, srv.URL, n+1, srv.URL, len(pages)))
		}
		_, _ = w.Write([]byte(pages[n-1]))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []*http.Request {
		mu.Lock()
		defer mu.Unlock()
		return append([]*http.Request(nil), reqs...)
	}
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

func TestGitHub(t *testing.T) {
	page1 := "[" + strings.Join([]string{
		rel("v5.0.0.3041", false, false, "2026-11-20T10:00:00Z"),
		rel("v5.0.0.3050", true, false, ""),
		rel("release-4.0.17.2950", false, false, "2026-10-01T10:00:00Z"),
		rel("4.0.17.2950", false, true, "2026-09-01T10:00:00Z"),
		rel("v1.6.3-beta.47", false, false, "2026-11-01T10:00:00Z"),
	}, ",") + "]"
	page2 := "[" + strings.Join([]string{
		rel("V4.0.16.2942", false, true, "2026-08-01T10:00:00Z"),
		rel("nightly", false, true, "2026-08-02T10:00:00Z"),
		rel("latest-build", false, false, "2026-08-03T10:00:00Z"),
	}, ",") + "]"
	srv, reqs := githubAPI(t, page1, page2)
	rs, err := githubSources(srv.URL).GitHub(context.Background(), "Sonarr/Sonarr")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rs {
		got = append(got, r.Version)
	}
	if want := []string{"1.6.3-beta.47", "4.0.16.2942", "4.0.17.2950", "5.0.0.3041"}; strings.Join(got, " ") != strings.Join(want, " ") {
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

	all := reqs()
	if len(all) != 2 {
		t.Fatalf("requests = %d, want 2", len(all))
	}
	r := all[0]
	if r.URL.Path != "/repos/Sonarr/Sonarr/releases" || r.URL.Query().Get("per_page") != "100" {
		t.Errorf("url = %s", r.URL)
	}
	if r.Header.Get("Accept") != "application/vnd.github+json" || r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" ||
		r.Header.Get("Authorization") != "Bearer "+githubToken {
		t.Errorf("headers = %v", r.Header)
	}
	if all[1].URL.Query().Get("page") != "2" {
		t.Errorf("second request = %s", all[1].URL)
	}
}

func TestGitHubWithoutToken(t *testing.T) {
	srv, reqs := githubAPI(t, "[]")
	s := githubSources(srv.URL)
	s.GitHubToken = ""
	if _, err := s.GitHub(context.Background(), "Sonarr/Sonarr"); err != nil {
		t.Fatal(err)
	}
	if h := reqs()[0].Header.Get("Authorization"); h != "" {
		t.Errorf("Authorization = %q, want none", h)
	}
}

func TestGitHubPageCap(t *testing.T) {
	pages := make([]string, 5)
	for i := range pages {
		pages[i] = "[" + rel(fmt.Sprintf("v1.%d.0", i), false, false, "") + "]"
	}
	srv, reqs := githubAPI(t, pages...)
	rs, err := githubSources(srv.URL).GitHub(context.Background(), "Sonarr/Sonarr")
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != githubPagesMax || len(reqs()) != githubPagesMax {
		t.Errorf("releases = %d, requests = %d, want %d each", len(rs), len(reqs()), githubPagesMax)
	}
}

func TestGitHubEmpty(t *testing.T) {
	srv, _ := githubAPI(t, "["+rel("nightly", false, false, "")+","+rel("v2.0.0", true, false, "")+"]")
	rs, err := githubSources(srv.URL).GitHub(context.Background(), "Sonarr/Sonarr")
	if err != nil || len(rs) != 0 {
		t.Errorf("releases = %v, %v; want none and no error", rs, err)
	}
}

func TestGitHubFaults(t *testing.T) {
	srv, _ := githubAPI(t, "[]")
	s := githubSources(srv.URL)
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
	for tag, want := range map[string]string{
		"v5.0.0.3041":     "5.0.0.3041",
		"release-1.31.10": "1.31.10",
		"v1.6.3-beta.47":  "1.6.3-beta.47",
		"V2.0.0":          "2.0.0",
		"nginx-v1.2.3":    "1.2.3",
		"4.0.17.2950":     "4.0.17.2950",
		"nightly":         "nightly",
		"v":               "v",
	} {
		if got := tagVersion(tag); got != want {
			t.Errorf("tagVersion(%q) = %q, want %q", tag, got, want)
		}
	}
}
