package release

import (
	"context"
	"encoding/json"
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

func TestPyPI(t *testing.T) {
	srv, uri := serve(t, 200, fixture(t, "pypi-litellm.json"))
	rs, err := sourcesAt(srv.URL).PyPI(context.Background(), "litellm")
	if err != nil {
		t.Fatal(err)
	}
	if *uri != "/pypi/litellm/json" {
		t.Errorf("uri = %q", *uri)
	}
	if len(rs) != 155 {
		t.Errorf("len = %d, want 155", len(rs))
	}
	assertSorted(t, vercmp.PEP440, rs)
	if rs[0].Version != "1.81.0" {
		t.Errorf("first = %q", rs[0].Version)
	}
	r, ok := find(rs, "1.112.1")
	if !ok || r.Prerelease || r.Yanked || !r.Published.Equal(time.Date(2026, 12, 2, 21, 32, 45, 779020000, time.UTC)) {
		t.Errorf("1.112.1 = %+v, %v", r, ok)
	}
	if r, _ := find(rs, "1.113.0rc1"); !r.Prerelease {
		t.Errorf("1.113.0rc1 not a prerelease")
	}
	overall, inLine := Latest(vercmp.PEP440, rs, "1.111.0")
	if overall != "1.112.1" || inLine != "1.111.1" {
		t.Errorf("Latest = %q, %q", overall, inLine)
	}
}

func TestPyPIFiles(t *testing.T) {
	body := []byte(`{"releases":{
		"1.0.0":[{"upload_time_iso_8601":"2026-01-02T00:00:00Z","yanked":false},{"upload_time_iso_8601":"2026-01-01T00:00:00Z","yanked":true}],
		"1.1.0":[{"upload_time_iso_8601":"2026-02-01T00:00:00Z","yanked":true},{"upload_time_iso_8601":"2026-02-02T00:00:00Z","yanked":true}],
		"1.2.0":[],
		"not a version":[{"upload_time_iso_8601":"2026-03-01T00:00:00Z","yanked":false}]}}`)
	srv, _ := serve(t, 200, body)
	rs, err := sourcesAt(srv.URL).PyPI(context.Background(), "x")
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 {
		t.Fatalf("got %+v", rs)
	}
	if rs[0].Yanked || !rs[0].Published.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("1.0.0 = %+v", rs[0])
	}
	if !rs[1].Yanked {
		t.Errorf("1.1.0 = %+v", rs[1])
	}
}

func TestMaven(t *testing.T) {
	srv, uri := serve(t, 200, fixture(t, "maven-spring-boot-metadata.xml"))
	rs, err := sourcesAt(srv.URL).Maven(context.Background(), "org.springframework.boot:spring-boot")
	if err != nil {
		t.Fatal(err)
	}
	if *uri != "/org/springframework/boot/spring-boot/maven-metadata.xml" {
		t.Errorf("uri = %q", *uri)
	}
	if len(rs) != 301 {
		t.Errorf("len = %d", len(rs))
	}
	assertSorted(t, vercmp.Maven, rs)
	if r, _ := find(rs, "4.2.0-RC1"); !r.Prerelease {
		t.Errorf("4.2.0-RC1 not a prerelease")
	}
	overall, inLine := Latest(vercmp.Maven, rs, "3.4.0")
	if overall != "4.2.0" || inLine != "3.4.13" {
		t.Errorf("Latest = %q, %q", overall, inLine)
	}
	if _, err := sourcesAt(srv.URL).Maven(context.Background(), "no-colon"); err == nil {
		t.Error("want error for missing artifact")
	}
}

func TestPHP(t *testing.T) {
	srv, uri := serve(t, 200, fixture(t, "php-active.json"))
	rs, err := sourcesAt(srv.URL).PHP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if *uri != "/releases/active.php" {
		t.Errorf("uri = %q", *uri)
	}
	var got []string
	for _, r := range rs {
		got = append(got, r.Version)
		if !r.Published.Equal(time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("%s published %v", r.Version, r.Published)
		}
	}
	want := []string{"8.2.36", "8.3.37", "8.4.28", "8.5.13", "8.6.0"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	if _, in := Latest(vercmp.Dotted, rs, "8.3.30"); in != "8.3.37" {
		t.Errorf("8.3 → %q", in)
	}
	if overall, in := Latest(vercmp.Dotted, rs, "8.6.0"); in != "8.6.0" || overall != "8.6.0" {
		t.Errorf("8.6 → %q, %q", overall, in)
	}
}

func TestPackagist(t *testing.T) {
	srv, uri := serve(t, 200, fixture(t, "packagist-moodle.json"))
	rs, err := sourcesAt(srv.URL).Packagist(context.Background(), "moodle/moodle")
	if err != nil {
		t.Fatal(err)
	}
	if *uri != "/p2/moodle/moodle.json" {
		t.Errorf("uri = %q", *uri)
	}
	if len(rs) != 12 {
		t.Errorf("len = %d", len(rs))
	}
	assertSorted(t, vercmp.Dotted, rs)
	last := rs[len(rs)-1]
	if last.Version != "5.3.1" || !last.Published.Equal(time.Date(2026, 11, 12, 2, 48, 42, 0, time.UTC)) {
		t.Errorf("highest = %+v", last)
	}
	if r, _ := find(rs, "5.3.0-rc2"); !r.Prerelease {
		t.Errorf("5.3.0-rc2 not a prerelease")
	}
	if overall, in := Latest(vercmp.Dotted, rs, "5.2.1"); overall != "5.3.1" || in != "5.2.5" {
		t.Errorf("Latest = %q, %q", overall, in)
	}
	if _, err := sourcesAt(srv.URL).Packagist(context.Background(), "moodle/other"); err == nil {
		t.Error("want error for package missing from response")
	}
	if _, err := sourcesAt(srv.URL).Packagist(context.Background(), "novendor"); err == nil {
		t.Error("want error for name without vendor")
	}
}

func TestPackagistExpand(t *testing.T) {
	body := []byte(`{"minified":"composer/2.0","packages":{"a/b":[
		{"name":"a/b","version":"v2.0.0","time":"2026-03-01T00:00:00+00:00","extra":"x"},
		{"version":"1.1.0","time":"__unset"},
		{"version":"v1.0.0","extra":"__unset"}]}}`)
	srv, _ := serve(t, 200, body)
	rs, err := sourcesAt(srv.URL).Packagist(context.Background(), "a/b")
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 3 || rs[0].Version != "1.0.0" || rs[1].Version != "1.1.0" || rs[2].Version != "2.0.0" {
		t.Fatalf("got %+v", rs)
	}
	if !rs[2].Published.Equal(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)) || !rs[1].Published.IsZero() ||
		!rs[0].Published.IsZero() {
		t.Errorf("published = %+v", rs)
	}

	var entries []map[string]string
	for _, e := range expand(rawEntries(t, body)) {
		m := map[string]string{}
		for k, v := range e {
			m[k] = string(v)
		}
		entries = append(entries, m)
	}
	if entries[1]["name"] != `"a/b"` || entries[1]["extra"] != `"x"` {
		t.Errorf("inherited keys lost: %v", entries[1])
	}
	if _, ok := entries[1]["time"]; ok {
		t.Errorf("__unset key survived: %v", entries[1])
	}
	if _, ok := entries[2]["extra"]; ok {
		t.Errorf("__unset key survived: %v", entries[2])
	}
	if _, ok := entries[2]["time"]; ok {
		t.Errorf("unset key came back: %v", entries[2])
	}
	if entries[2]["name"] != `"a/b"` {
		t.Errorf("inherited key lost: %v", entries[2])
	}
}

func TestWordPressCore(t *testing.T) {
	srv, uri := serve(t, 200, fixture(t, "wp-version-check.json"))
	rs, err := sourcesAt(srv.URL).WordPressCore(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if *uri != "/core/version-check/1.7/" {
		t.Errorf("uri = %q", *uri)
	}
	if len(rs) != 25 || rs[0].Version != "4.7.40" || rs[len(rs)-1].Version != "7.1.5" {
		t.Errorf("got %d, first %+v, last %+v", len(rs), rs[0], rs[len(rs)-1])
	}
	assertSorted(t, vercmp.Dotted, rs)
	if _, in := Latest(vercmp.Dotted, rs, "6.8.1"); in != "6.8.13" {
		t.Errorf("6.8 → %q", in)
	}
}

func TestWordPressPlugin(t *testing.T) {
	srv, uri := serve(t, 200, fixture(t, "wp-plugin-elementor.json"))
	rs, err := sourcesAt(srv.URL).WordPressPlugin(context.Background(), "elementor")
	if err != nil {
		t.Fatal(err)
	}
	if *uri != "/plugins/info/1.2/?action=plugin_information&slug=elementor" {
		t.Errorf("uri = %q", *uri)
	}
	if len(rs) != 1 || rs[0].Version != "4.4.2" ||
		!rs[0].Published.Equal(time.Date(2026, 11, 24, 14, 5, 0, 0, time.UTC)) {
		t.Errorf("got %+v", rs)
	}

	for _, body := range []string{`{"error":"Plugin not found."}`, `{"slug":"x"}`} {
		srv, _ := serve(t, 200, []byte(body))
		if _, err := sourcesAt(srv.URL).WordPressPlugin(context.Background(), "x"); err == nil {
			t.Errorf("%s: want error", body)
		}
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
	if overall, in := Latest(vercmp.JDK, rs, "25.0.1"); overall != "25.0.5.1" || in != "25.0.5.1" {
		t.Errorf("Latest = %q, %q", overall, in)
	}
	if _, err := sourcesAt(srv.URL).JDK(context.Background(), 0); err == nil {
		t.Error("want error for major 0")
	}
}

func TestCycles(t *testing.T) {
	srv, uri := serve(t, 200, fixture(t, "eol-spring-boot.json"))
	cs, err := sourcesAt(srv.URL).Cycles(context.Background(), "spring-boot")
	if err != nil {
		t.Fatal(err)
	}
	if *uri != "/api/spring-boot.json" {
		t.Errorf("uri = %q", *uri)
	}
	c := cs[0]
	if c.Line != "4.2" || !c.EOLKnown || !c.EOL.Equal(time.Date(2027, 12, 31, 0, 0, 0, 0, time.UTC)) ||
		!c.Released.Equal(time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)) || c.Latest != "4.2.0" || c.LTS {
		t.Errorf("4.2 = %+v", c)
	}

	srv, _ = serve(t, 200, fixture(t, "eol-temurin.json"))
	cs, err = sourcesAt(srv.URL).Cycles(context.Background(), "temurin")
	if err != nil {
		t.Fatal(err)
	}
	if cs[0].Line != "27" || cs[0].Latest != "27.0.1.1" || cs[0].LTS {
		t.Errorf("27 = %+v", cs[0])
	}
	if cs[2].Line != "25" || !cs[2].LTS || cs[2].Latest != "25.0.5.1" {
		t.Errorf("25 = %+v", cs[2])
	}

	body := []byte(`[
		{"cycle":"7.1","releaseDate":"2026-08-19","eol":false,"latest":"7.1.5","lts":"2027-01-01"},
		{"cycle":2,"releaseDate":"2020-01-01","eol":true,"latest":"2.9","lts":false},
		{"cycle":"1","releaseDate":"2019-01-01"},
		{"releaseDate":"2018-01-01"}]`)
	srv, _ = serve(t, 200, body)
	cs, err = sourcesAt(srv.URL).Cycles(context.Background(), "x")
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 3 {
		t.Fatalf("got %+v", cs)
	}
	if !cs[0].EOLKnown || !cs[0].EOL.IsZero() || !cs[0].LTS {
		t.Errorf("eol false = %+v", cs[0])
	}
	if cs[1].Line != "2" || !cs[1].EOLKnown || !cs[1].EOL.Equal(cs[1].Released) || cs[1].EOL.IsZero() || cs[1].LTS {
		t.Errorf("eol true = %+v", cs[1])
	}
	if cs[2].EOLKnown || !cs[2].EOL.IsZero() {
		t.Errorf("eol missing = %+v", cs[2])
	}
}

func TestCyclesFixtures(t *testing.T) {
	for _, tc := range []struct{ file, line, latest string }{
		{"eol-moodle.json", "5.3", "5.3.1"},
		{"eol-php.json", "8.6", "8.6.0"},
		{"eol-spring-framework.json", "7.1", "7.1.0"},
		{"eol-wordpress.json", "7.1", "7.1.5"},
	} {
		srv, _ := serve(t, 200, fixture(t, tc.file))
		cs, err := sourcesAt(srv.URL).Cycles(context.Background(), "p")
		if err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		if len(cs) == 0 || cs[0].Line != tc.line || cs[0].Latest != tc.latest || !cs[0].EOLKnown {
			t.Errorf("%s: first = %+v", tc.file, cs[0])
		}
	}
}

// adapters calls every adapter once against s.
func adapters(s Sources) map[string]func() error {
	ctx := context.Background()
	return map[string]func() error{
		"pypi":             func() error { _, err := s.PyPI(ctx, "x"); return err },
		"maven":            func() error { _, err := s.Maven(ctx, "g.h:a"); return err },
		"php":              func() error { _, err := s.PHP(ctx); return err },
		"packagist":        func() error { _, err := s.Packagist(ctx, "a/b"); return err },
		"wordpress-core":   func() error { _, err := s.WordPressCore(ctx); return err },
		"wordpress-plugin": func() error { _, err := s.WordPressPlugin(ctx, "x"); return err },
		"jdk":              func() error { _, err := s.JDK(ctx, 25); return err },
		"cycles":           func() error { _, err := s.Cycles(ctx, "x"); return err },
	}
}

func TestErrors(t *testing.T) {
	notFound, _ := serve(t, http.StatusNotFound, []byte("not found"))
	malformed, _ := serve(t, 200, []byte("{<not json or xml"))
	for name, call := range adapters(sourcesAt(notFound.URL)) {
		if err := call(); !isStatus(err, http.StatusNotFound) {
			t.Errorf("%s 404: err = %v", name, err)
		}
	}
	for name, call := range adapters(sourcesAt(malformed.URL)) {
		if err := call(); err == nil {
			t.Errorf("%s malformed: want error", name)
		}
	}
	// PyPI without a releases object is an error too.
	empty, _ := serve(t, 200, []byte(`{"info":{}}`))
	if _, err := sourcesAt(empty.URL).PyPI(context.Background(), "x"); err == nil {
		t.Error("pypi without releases: want error")
	}
}

func isStatus(err error, code int) bool {
	var se *source.StatusError
	return errors.As(err, &se) && se.Code == code
}

// rawEntries returns the unexpanded entries of package a/b in a p2 document.
func rawEntries(t *testing.T, body []byte) []map[string]json.RawMessage {
	t.Helper()
	var doc struct {
		Packages map[string][]map[string]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Packages["a/b"]
}

func TestDefaults(t *testing.T) {
	if got := base("", defaultPyPI); got != "https://pypi.org" {
		t.Errorf("default = %q", got)
	}
	if got := base("http://x/", defaultPyPI); got != "http://x" {
		t.Errorf("trimmed = %q", got)
	}
	// A nil client falls back to a fresh one.
	srv, _ := serve(t, 200, fixture(t, "php-active.json"))
	if _, err := (Sources{PHPURL: srv.URL}).PHP(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestLatest(t *testing.T) {
	rs := []source.Release{
		{Version: "1.9.0"},
		{Version: "2.0.0"},
		{Version: "2.1.0"},
		{Version: "2.2.0", Yanked: true},
		{Version: "3.0.0rc1"},
		{Version: "2.1.1rc1"},
		{Version: "1.10.0"},
		{Version: "bogus!"},
	}
	for _, tc := range []struct{ running, overall, inLine string }{
		{"1.9.3", "2.1.0", "1.9.0"},
		{"2.2.0", "2.1.0", ""},
		{"4.0", "2.1.0", ""},
		{"not-a-version", "2.1.0", ""},
		{"", "2.1.0", ""},
		{"1.10.0", "2.1.0", "1.10.0"},
	} {
		overall, inLine := Latest(vercmp.PEP440, rs, tc.running)
		if overall != tc.overall || inLine != tc.inLine {
			t.Errorf("Latest(%q) = %q, %q; want %q, %q", tc.running, overall, inLine, tc.overall, tc.inLine)
		}
	}
	if o, i := Latest(vercmp.PEP440, nil, "1.0"); o != "" || i != "" {
		t.Errorf("empty = %q, %q", o, i)
	}
}
