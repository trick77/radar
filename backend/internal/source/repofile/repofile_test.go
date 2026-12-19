package repofile

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/trick77/radar/internal/source"
)

const sha = "0123456789abcdef0123456789abcdef01234567"

type seen struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (s *seen) add(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reqs = append(s.reqs, r.Clone(context.Background()))
}

func (s *seen) all() []*http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.reqs)
}

func TestFile(t *testing.T) {
	var got seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.add(r)
		switch r.URL.EscapedPath() {
		case "/repos/trick77/radar/contents/ui/package-lock.json", "/repos/trick77/radar/contents/a%20b/c%23d.json":
			_, _ = w.Write([]byte("raw bytes"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	for _, token := range []string{"", "tok"} {
		c := Client{HTTP: source.NewClient(srv.Client()), BaseURL: srv.URL + "/", Token: token}
		b, err := c.File(context.Background(), "trick77/radar", "ui/package-lock.json", sha)
		if err != nil || string(b) != "raw bytes" {
			t.Fatalf("token %q: %q %v", token, b, err)
		}
		reqs := got.all()
		r := reqs[len(reqs)-1]
		if r.Method != http.MethodGet || r.URL.Query().Get("ref") != sha {
			t.Errorf("request %s %s", r.Method, r.URL)
		}
		if r.Header.Get("Accept") != "application/vnd.github.raw+json" || r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
			t.Errorf("headers %v", r.Header)
		}
		want := ""
		if token != "" {
			want = "Bearer tok"
		}
		if r.Header.Get("Authorization") != want {
			t.Errorf("token %q: Authorization %q", token, r.Header.Get("Authorization"))
		}
	}

	c := Client{HTTP: source.NewClient(srv.Client()), BaseURL: srv.URL}
	if b, err := c.File(context.Background(), "trick77/radar", "a b/c#d.json", sha); err != nil || string(b) != "raw bytes" {
		t.Errorf("escaped path: %q %v", b, err)
	}
	if _, err := c.File(context.Background(), "trick77/radar", "missing.json", sha); !errors.Is(err, ErrNotFound) {
		t.Errorf("404: %v", err)
	}
}

func TestFileStatusError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	c := Client{HTTP: source.NewClient(srv.Client()), BaseURL: srv.URL}
	_, err := c.File(context.Background(), "trick77/radar", "ship.yaml", sha)
	var se *source.StatusError
	if !errors.As(err, &se) || se.Code != http.StatusForbidden || errors.Is(err, ErrNotFound) {
		t.Errorf("403: %v", err)
	}
}

func TestFileRejectsInput(t *testing.T) {
	var hit atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit.Store(true) }))
	defer srv.Close()
	c := Client{HTTP: source.NewClient(srv.Client()), BaseURL: srv.URL, Token: "tok"}
	for _, tc := range []struct{ repo, path, ref string }{
		{"trick77", "ship.yaml", sha},
		{"trick77/radar/x", "ship.yaml", sha},
		{"-x/radar", "ship.yaml", sha},
		{"trick77/..", "ship.yaml", sha},
		{"trick77/.", "ship.yaml", sha},
		{"trick77/ra dar", "ship.yaml", sha},
		{"trick77/radar", "ship.yaml", "master"},
		{"trick77/radar", "ship.yaml", strings.ToUpper(sha)},
		{"trick77/radar", "ship.yaml", sha[:39]},
		{"trick77/radar", "ship.yaml", sha + "0"},
		{"trick77/radar", "", sha},
		{"trick77/radar", ".", sha},
		{"trick77/radar", "/ship.yaml", sha},
		{"trick77/radar", "../ship.yaml", sha},
		{"trick77/radar", "ui/../../x", sha},
		{"trick77/radar", "ui//x", sha},
		{"trick77/radar", "ui/", sha},
		{"trick77/radar", "./ship.yaml", sha},
		{"trick77/radar", `ui\x`, sha},
	} {
		if _, err := c.File(context.Background(), tc.repo, tc.path, tc.ref); err == nil {
			t.Errorf("%+v: no error", tc)
		}
	}
	if hit.Load() {
		t.Error("request sent")
	}
	sha256 := strings.Repeat("ab", 32)
	if !refRe.MatchString(sha256) {
		t.Error("64-hex ref rejected")
	}
}

func TestRepo(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/trick77/radar":       "trick77/radar",
		"https://github.com/trick77/radar.git":   "trick77/radar",
		"https://github.com/trick77/radar/":      "trick77/radar",
		"https://github.com/trick77/radar.git/":  "trick77/radar",
		"https://github.com/Org-1/my.repo_x":     "Org-1/my.repo_x",
		"http://github.com/trick77/radar":        "",
		"https://gitlab.com/trick77/radar":       "",
		"https://github.com.evil/trick77/radar":  "",
		"https://github.com:443/trick77/radar":   "",
		"https://u:p@github.com/trick77/radar":   "",
		"https://github.com/trick77/radar/tree":  "",
		"https://github.com/trick77/radar?x=1":   "",
		"https://github.com/trick77/radar#frag":  "",
		"https://github.com/trick77":             "",
		"https://github.com/trick77/..":          "",
		"https://github.com/trick77/%2e%2e":      "",
		"https://github.com//radar":              "",
		"github.com/trick77/radar":               "",
		"":                                       "",
		"https://github.com/trick77/radar\n":     "",
		"https://github.com/trick77/radar/.git/": "",
	} {
		got, ok := Repo(in)
		if got != want || ok != (want != "") {
			t.Errorf("Repo(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
}

func TestUIDir(t *testing.T) {
	for _, tc := range []struct {
		yaml, want string
		ok, err    bool
	}{
		{"go:\n  dir: backend\n", "", false, false},
		{"", "", false, false},
		{"go:\n  dir: backend\nui:\n  dir: web\n  embed: backend/web/dist\nimages: []\nvisibility: public\n", "web", true, false},
		{"ui:\n  embed: backend/web/dist\n", "ui", true, false},
		{"ui:\n", "ui", true, false},
		{"ui:\n  dir: \"\"\n", "ui", true, false},
		{"ui:\n  dir: ./frontend/app/\n", "frontend/app", true, false},
		{"ui:\n  dir: .\n", ".", true, false},
		{"ui:\n  dir: ../x\n", "", false, true},
		{"ui:\n  dir: /abs\n", "", false, true},
		{"ui:\n  dir: 'a\\b'\n", "", false, true},
		{"ui:\n  dir: [a]\n", "", false, true},
		{"ui: web\n", "", false, true},
		{"ui: [\n", "", false, true},
	} {
		dir, ok, err := UIDir([]byte(tc.yaml))
		if dir != tc.want || ok != tc.ok || (err != nil) != tc.err {
			t.Errorf("UIDir(%q) = %q %v %v", tc.yaml, dir, ok, err)
		}
	}
}

func TestUIDirOwnShipYAML(t *testing.T) {
	b, err := os.ReadFile("../../../../ship.yaml")
	if err != nil {
		t.Skip(err)
	}
	if dir, ok, err := UIDir(b); dir != "ui" || !ok || err != nil {
		t.Errorf("radar's ship.yaml: %q %v %v", dir, ok, err)
	}
}

func TestLockPackages(t *testing.T) {
	b, err := os.ReadFile("testdata/package-lock.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := LockPackages(b)
	if err != nil {
		t.Fatal(err)
	}
	want := []Package{
		{"@tanstack/query-core", "5.61.0"},
		{"@tanstack/query-core", "5.62.0"},
		{"@tanstack/react-query", "5.62.0"},
		{"esbuild", "0.24.0"},
		{"fsevents", "2.3.3"},
		{"react", "19.0.0"},
		{"react-dom", "19.0.0"},
		{"scheduler", "0.25.0"},
		{"string-width", "4.2.3"},
		{"string-width", "5.1.2"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestLockPackagesErrors(t *testing.T) {
	for _, in := range []string{
		`{"lockfileVersion":1,"dependencies":{}}`,
		`{"lockfileVersion":3}`,
		`{"packages":{}}`,
		`{"lockfileVersion":4,"packages":{}}`,
		`not json`,
	} {
		if _, err := LockPackages([]byte(in)); err == nil {
			t.Errorf("%s: no error", in)
		}
	}
	if got, err := LockPackages([]byte(`{"lockfileVersion":2,"packages":{"":{"name":"x"}}}`)); err != nil || len(got) != 0 {
		t.Errorf("empty: %v %v", got, err)
	}
}
