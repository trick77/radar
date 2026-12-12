package release

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

// serve answers every request with status and body and records the request URI of the last one.
func serve(t *testing.T, status int, body []byte) (*httptest.Server, *string) {
	t.Helper()
	var uri string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uri = r.URL.RequestURI()
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &uri
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sourcesAt points every URL field at u.
func sourcesAt(u string) Sources {
	return Sources{
		Client:  source.NewClient(nil),
		PyPIURL: u, MavenURL: u, PHPURL: u, PackagistURL: u, WordPressURL: u, AdoptiumURL: u, EOLURL: u,
	}
}

func find(rs []source.Release, v string) (source.Release, bool) {
	for _, r := range rs {
		if r.Version == v {
			return r, true
		}
	}
	return source.Release{}, false
}

func assertSorted(t *testing.T, sc vercmp.Scheme, rs []source.Release) {
	t.Helper()
	for i := 1; i < len(rs); i++ {
		if c, err := vercmp.Compare(sc, rs[i-1].Version, rs[i].Version); err != nil || c >= 0 {
			t.Fatalf("not ascending at %d: %q, %q (%v)", i, rs[i-1].Version, rs[i].Version, err)
		}
	}
}

func assertLatest(t *testing.T, sc vercmp.Scheme, rs []source.Release, running, wantOverall, wantInLine string) {
	t.Helper()
	if overall, inLine := Latest(sc, rs, running); overall != wantOverall || inLine != wantInLine {
		t.Errorf("Latest(%q) = %q, %q; want %q, %q", running, overall, inLine, wantOverall, wantInLine)
	}
}

func TestPyPI(t *testing.T) {
	srv, uri := serve(t, 200, fixture(t, "pypi-litellm.json"))
	rs, err := sourcesAt(srv.URL).PyPI(context.Background(), "litellm")
	if err != nil {
		t.Fatal(err)
	}
	if *uri != "/pypi/litellm/json" || len(rs) != 155 {
		t.Errorf("uri = %q, len = %d", *uri, len(rs))
	}
	assertSorted(t, vercmp.PEP440, rs)
	r, ok := find(rs, "1.112.1")
	if !ok || r.Prerelease || r.Yanked || !r.Published.Equal(time.Date(2026, 12, 2, 21, 32, 45, 779020000, time.UTC)) {
		t.Errorf("1.112.1 = %+v, %v", r, ok)
	}
	if r, _ := find(rs, "1.113.0rc1"); !r.Prerelease {
		t.Errorf("1.113.0rc1 not a prerelease")
	}
	assertLatest(t, vercmp.PEP440, rs, "1.111.0", "1.112.1", "1.111.1")
}

func TestMaven(t *testing.T) {
	srv, uri := serve(t, 200, fixture(t, "maven-spring-boot-metadata.xml"))
	rs, err := sourcesAt(srv.URL).Maven(context.Background(), "org.springframework.boot:spring-boot")
	if err != nil {
		t.Fatal(err)
	}
	if *uri != "/org/springframework/boot/spring-boot/maven-metadata.xml" || len(rs) != 301 {
		t.Errorf("uri = %q, len = %d", *uri, len(rs))
	}
	assertSorted(t, vercmp.Maven, rs)
	if r, _ := find(rs, "4.2.0-RC1"); !r.Prerelease {
		t.Errorf("4.2.0-RC1 not a prerelease")
	}
	assertLatest(t, vercmp.Maven, rs, "3.4.0", "4.2.0", "3.4.13")
}

func TestPHP(t *testing.T) {
	srv, _ := serve(t, 200, fixture(t, "php-active.json"))
	rs, err := sourcesAt(srv.URL).PHP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 5 || rs[0].Version != "8.2.36" || rs[4].Version != "8.6.0" {
		t.Fatalf("got %+v", rs)
	}
	assertLatest(t, vercmp.Dotted, rs, "8.3.30", "8.6.0", "8.3.37")
}

func TestPackagist(t *testing.T) {
	srv, uri := serve(t, 200, fixture(t, "packagist-moodle.json"))
	rs, err := sourcesAt(srv.URL).Packagist(context.Background(), "moodle/moodle")
	if err != nil {
		t.Fatal(err)
	}
	if *uri != "/p2/moodle/moodle.json" || len(rs) != 12 {
		t.Errorf("uri = %q, len = %d", *uri, len(rs))
	}
	assertSorted(t, vercmp.Dotted, rs)
	if last := rs[len(rs)-1]; last.Version != "5.3.1" || !last.Published.Equal(time.Date(2026, 11, 12, 2, 48, 42, 0, time.UTC)) {
		t.Errorf("highest = %+v", last)
	}
	if r, _ := find(rs, "5.3.0-rc2"); !r.Prerelease {
		t.Errorf("5.3.0-rc2 not a prerelease")
	}
	assertLatest(t, vercmp.Dotted, rs, "5.2.1", "5.3.1", "5.2.5")
}

func TestWordPress(t *testing.T) {
	srv, _ := serve(t, 200, fixture(t, "wp-version-check.json"))
	rs, err := sourcesAt(srv.URL).WordPressCore(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 25 || rs[0].Version != "4.7.40" || rs[len(rs)-1].Version != "7.1.5" {
		t.Errorf("got %d, first %+v, last %+v", len(rs), rs[0], rs[len(rs)-1])
	}
	assertSorted(t, vercmp.Dotted, rs)

	srv, uri := serve(t, 200, fixture(t, "wp-plugin-elementor.json"))
	if rs, err = sourcesAt(srv.URL).WordPressPlugin(context.Background(), "elementor"); err != nil {
		t.Fatal(err)
	}
	if *uri != "/plugins/info/1.2/?action=plugin_information&slug=elementor" || len(rs) != 1 || rs[0].Version != "4.4.2" {
		t.Errorf("uri = %q, got %+v", *uri, rs)
	}
	// The plugin API answers 200 for an unknown slug.
	srv, _ = serve(t, 200, []byte(`{"error":"Plugin not found."}`))
	if _, err := sourcesAt(srv.URL).WordPressPlugin(context.Background(), "x"); err == nil {
		t.Error("unknown plugin: want error")
	}
}

func TestJDK(t *testing.T) {
	srv, uri := serve(t, 200, fixture(t, "adoptium-25-versions.json"))
	rs, err := sourcesAt(srv.URL).JDK(context.Background(), 25)
	if err != nil {
		t.Fatal(err)
	}
	if *uri != "/v3/info/release_versions?page_size=50&release_type=ga&sort_order=DESC&version=%5B25%2C26%29" {
		t.Errorf("uri = %q", *uri)
	}
	if len(rs) != 8 || rs[0].Version != "25" || rs[len(rs)-1].Version != "25.0.5.1" {
		t.Errorf("got %+v", rs)
	}
	assertSorted(t, vercmp.JDK, rs)
}

func TestCycles(t *testing.T) {
	srv, uri := serve(t, 200, fixture(t, "eol-spring-boot.json"))
	cs, err := sourcesAt(srv.URL).Cycles(context.Background(), "spring-boot")
	if err != nil {
		t.Fatal(err)
	}
	if c := cs[0]; *uri != "/api/spring-boot.json" || c.Line != "4.2" || !c.EOLKnown ||
		!c.EOL.Equal(time.Date(2027, 12, 31, 0, 0, 0, 0, time.UTC)) || c.Latest != "4.2.0" || c.LTS {
		t.Errorf("uri = %q, 4.2 = %+v", *uri, c)
	}

	// eol is a date, false (not yet) or true (ended, no date given); a cycle without a name is dropped.
	body := []byte(`[
		{"cycle":"7.1","releaseDate":"2026-08-19","eol":false,"latest":"7.1.5","lts":"2027-01-01"},
		{"cycle":2,"releaseDate":"2020-01-01","eol":true,"latest":"2.9","lts":false},
		{"cycle":"1","releaseDate":"2019-01-01"},
		{"releaseDate":"2018-01-01"}]`)
	srv, _ = serve(t, 200, body)
	if cs, err = sourcesAt(srv.URL).Cycles(context.Background(), "x"); err != nil || len(cs) != 3 {
		t.Fatalf("got %+v, %v", cs, err)
	}
	if !cs[0].EOLKnown || !cs[0].EOL.IsZero() || !cs[0].LTS {
		t.Errorf("eol false = %+v", cs[0])
	}
	if cs[1].Line != "2" || !cs[1].EOLKnown || cs[1].EOL.IsZero() {
		t.Errorf("eol true = %+v", cs[1])
	}
	if cs[2].EOLKnown {
		t.Errorf("eol missing = %+v", cs[2])
	}
}

func TestErrors(t *testing.T) {
	notFound, _ := serve(t, http.StatusNotFound, []byte("not found"))
	s := sourcesAt(notFound.URL)
	ctx := context.Background()
	for name, call := range map[string]func() error{
		"pypi":             func() error { _, err := s.PyPI(ctx, "x"); return err },
		"maven":            func() error { _, err := s.Maven(ctx, "g.h:a"); return err },
		"php":              func() error { _, err := s.PHP(ctx); return err },
		"packagist":        func() error { _, err := s.Packagist(ctx, "a/b"); return err },
		"wordpress-core":   func() error { _, err := s.WordPressCore(ctx); return err },
		"wordpress-plugin": func() error { _, err := s.WordPressPlugin(ctx, "x"); return err },
		"jdk":              func() error { _, err := s.JDK(ctx, 25); return err },
		"cycles":           func() error { _, err := s.Cycles(ctx, "x"); return err },
	} {
		if err := call(); !isStatus(err, http.StatusNotFound) {
			t.Errorf("%s 404: err = %v", name, err)
		}
	}
}

func isStatus(err error, code int) bool {
	var se *source.StatusError
	return errors.As(err, &se) && se.Code == code
}

func TestLatest(t *testing.T) {
	rs := []source.Release{
		{Version: "1.9.0"},
		{Version: "2.0.0"},
		{Version: "2.1.0"},
		{Version: "2.2.0", Yanked: true},
		{Version: "3.0.0rc1"},
		{Version: "1.10.0"},
		{Version: "bogus!"},
	}
	assertLatest(t, vercmp.PEP440, rs, "1.9.3", "2.1.0", "1.9.0")
	assertLatest(t, vercmp.PEP440, rs, "2.2.0", "2.1.0", "")
	assertLatest(t, vercmp.PEP440, rs, "not-a-version", "2.1.0", "")
}
