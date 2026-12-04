package osv

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

var (
	litellm = source.PackageRef{Ecosystem: "PyPI", Name: "litellm"}
	moodle  = source.PackageRef{Ecosystem: "Packagist", Name: "moodle/moodle"}
	traefik = source.PackageRef{Ecosystem: "Go", Name: "github.com/traefik/traefik/v3"}
)

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func vulns(t *testing.T, name string) []json.RawMessage {
	t.Helper()
	var r queryResponse
	if err := json.Unmarshal(readFile(t, name), &r); err != nil {
		t.Fatal(err)
	}
	return r.Vulns
}

func findVuln(t *testing.T, name, id string) json.RawMessage {
	t.Helper()
	for _, v := range vulns(t, name) {
		var r struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(v, &r); err != nil {
			t.Fatal(err)
		}
		if r.ID == id {
			return v
		}
	}
	t.Fatalf("%s: no %s", name, id)
	return nil
}

func TestConvertLiteLLM(t *testing.T) {
	raw := readFile(t, "osv-litellm-ghsa.json")
	a, ok, err := Convert(raw, litellm)
	if err != nil || !ok {
		t.Fatalf("Convert: ok=%v err=%v", ok, err)
	}
	if a.Source != "osv" || a.ID != "GHSA-r75f-5x8p-qvmc" {
		t.Errorf("source/id = %q/%q", a.Source, a.ID)
	}
	if !slices.Equal(a.Aliases, []string{"CVE-2026-42208", "PYSEC-2026-391"}) {
		t.Errorf("aliases = %v", a.Aliases)
	}
	if a.Severity != source.SeverityCritical {
		t.Errorf("severity = %v", a.Severity)
	}
	if a.CVSSVector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" || a.CVSSScore != 9.8 {
		t.Errorf("cvss = %q %v", a.CVSSVector, a.CVSSScore)
	}
	if !slices.Equal(a.CWEs, []string{"CWE-89"}) {
		t.Errorf("cwes = %v", a.CWEs)
	}
	if a.URL != "https://osv.dev/vulnerability/GHSA-r75f-5x8p-qvmc" {
		t.Errorf("url = %q", a.URL)
	}
	if want := time.Date(2026, 10, 5, 18, 45, 6, 17895472, time.UTC); !a.Modified.Equal(want) {
		t.Errorf("modified = %v", a.Modified)
	}
	if want := time.Date(2026, 4, 24, 16, 17, 7, 0, time.UTC); !a.Published.Equal(want) {
		t.Errorf("published = %v", a.Published)
	}
	if a.Withdrawn || !strings.HasPrefix(a.Summary, "LiteLLM has SQL Injection") || a.Details == "" {
		t.Errorf("withdrawn/summary/details = %v %q", a.Withdrawn, a.Summary)
	}
	if string(a.Raw) != string(raw) {
		t.Error("raw not verbatim")
	}
	if len(a.Affected) != 1 {
		t.Fatalf("affected = %d", len(a.Affected))
	}
	af := a.Affected[0]
	if af.Package != litellm || len(af.Versions) != 15 {
		t.Errorf("package/versions = %v %d", af.Package, len(af.Versions))
	}
	if !slices.Equal(af.Ranges, []vercmp.Range{{Introduced: "1.81.16", Fixed: "1.83.7"}}) {
		t.Errorf("ranges = %v", af.Ranges)
	}
	if v, fixed := source.Match(a, litellm, "1.82.0"); v != source.AffectedYes || fixed != "1.83.7" {
		t.Errorf("1.82.0 = %v %q", v, fixed)
	}
	if v, _ := source.Match(a, litellm, "1.83.7"); v != source.NotAffected {
		t.Errorf("1.83.7 = %v", v)
	}
}

func TestConvertPackageNames(t *testing.T) {
	raw := readFile(t, "osv-litellm-ghsa.json")
	for _, pkg := range []source.PackageRef{{Ecosystem: "pypi", Name: "LiteLLM"}, {Ecosystem: "PyPI", Name: "lite_llm"}} {
		_, ok, err := Convert(raw, pkg)
		if err != nil {
			t.Fatal(err)
		}
		if want := pkg.Name == "LiteLLM"; ok != want {
			t.Errorf("%v: ok = %v", pkg, ok)
		}
	}
	if _, ok, _ := Convert(raw, source.PackageRef{Ecosystem: "Maven", Name: "litellm"}); ok {
		t.Error("other ecosystem matched")
	}
	if normPyPI("Foo.-_Bar_") != "foo-bar-" {
		t.Errorf("normPyPI = %q", normPyPI("Foo.-_Bar_"))
	}
	if !samePackage("Maven", "ORG.Foo:Bar", source.PackageRef{Ecosystem: "maven", Name: "org.foo:bar"}) {
		t.Error("maven case-insensitive")
	}
	if samePackage("JDK", "A", source.PackageRef{Ecosystem: "JDK", Name: "a"}) {
		t.Error("other ecosystems compare names exactly")
	}
	if samePackage("Go", "github.com/Traefik/traefik/v3", traefik) {
		t.Error("go module paths are case-sensitive")
	}
	if samePackage("Go", "github.com/traefik/traefik/v2", traefik) {
		t.Error("go module path of another major matched")
	}
	if !samePackage("Go", "github.com/traefik/traefik/v3", traefik) {
		t.Error("go module path did not match itself")
	}
}

func TestConvertGo(t *testing.T) {
	// Shaped like an OSV answer for a Go module: SEMVER events carry no leading "v".
	raw := `{"id":"GO-2024-3000","aliases":["CVE-2024-45410","GHSA-62c8-mh53-4cqv"],
	"summary":"HTTP header injection in github.com/traefik/traefik",
	"modified":"2024-09-20T10:00:00Z","published":"2024-09-19T10:00:00Z",
	"affected":[{"package":{"name":"github.com/traefik/traefik/v3","ecosystem":"Go"},
	 "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"3.1.3"}]}],
	 "ecosystem_specific":{"imports":[{"path":"github.com/traefik/traefik/v3/pkg/middlewares/headers"}]}}]}`
	a, ok, err := Convert(json.RawMessage(raw), traefik)
	if err != nil || !ok {
		t.Fatalf("Convert: ok=%v err=%v", ok, err)
	}
	if want := []vercmp.Range{{Fixed: "3.1.3"}}; !slices.Equal(a.Affected[0].Ranges, want) {
		t.Errorf("ranges = %v", a.Affected[0].Ranges)
	}
	if v, fixed := source.Match(a, traefik, "3.1.2"); v != source.AffectedYes || fixed != "3.1.3" {
		t.Errorf("3.1.2 = %v %q", v, fixed)
	}
	if v, _ := source.Match(a, traefik, "3.1.3"); v != source.NotAffected {
		t.Errorf("3.1.3 = %v", v)
	}
}

func TestConvertGoIncompatible(t *testing.T) {
	docker := source.PackageRef{Ecosystem: "Go", Name: "github.com/docker/docker"}
	raw := `{"id":"GO-2024-3005","affected":[{"package":{"name":"github.com/docker/docker","ecosystem":"Go"},
	 "ranges":[{"type":"SEMVER","events":[{"introduced":"19.03.0+incompatible"},{"fixed":"25.0.6+incompatible"}]}],
	 "versions":["25.0.5+incompatible"]}]}`
	a, ok, err := Convert(json.RawMessage(raw), docker)
	if err != nil || !ok {
		t.Fatalf("Convert: ok=%v err=%v", ok, err)
	}
	if want := []vercmp.Range{{Introduced: "19.03.0", Fixed: "25.0.6"}}; !slices.Equal(a.Affected[0].Ranges, want) {
		t.Errorf("ranges = %v", a.Affected[0].Ranges)
	}
	if !slices.Equal(a.Affected[0].Versions, []string{"25.0.5"}) {
		t.Errorf("versions = %v", a.Affected[0].Versions)
	}
	if v, fixed := source.Match(a, docker, "25.0.5"); v != source.AffectedYes || fixed != "25.0.6" {
		t.Errorf("25.0.5 = %v %q", v, fixed)
	}
	if v, _ := source.Match(a, docker, "25.0.6"); v != source.NotAffected {
		t.Errorf("25.0.6 = %v", v)
	}
	// Other ecosystems keep the text as published.
	pypi := strings.ReplaceAll(strings.ReplaceAll(raw, `"Go"`, `"PyPI"`), "github.com/docker/docker", "litellm")
	if a, _, _ := Convert(json.RawMessage(pypi), litellm); a.Affected[0].Ranges[0].Fixed != "25.0.6+incompatible" {
		t.Errorf("pypi ranges = %v", a.Affected[0].Ranges)
	}
}

func TestConvertMoodle(t *testing.T) {
	raw := findVuln(t, "osv-query-moodle.json", "GHSA-cg8j-5cr2-568q")
	a, ok, err := Convert(raw, moodle)
	if err != nil || !ok {
		t.Fatalf("Convert: ok=%v err=%v", ok, err)
	}
	var got []vercmp.Range
	for _, af := range a.Affected {
		got = append(got, af.Ranges...)
	}
	want := []vercmp.Range{
		{Introduced: "5.1.0-beta", Fixed: "5.1.2"},
		{Introduced: "5.0.0-beta", Fixed: "5.0.5"},
		{Introduced: "", Fixed: "4.5.9"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("ranges = %v", got)
	}
	if v, _ := source.Match(a, moodle, "4.5.15"); v != source.NotAffected {
		t.Errorf("4.5.15 = %v", v)
	}
	if v, fixed := source.Match(a, moodle, "4.5.3"); v != source.AffectedYes || fixed != "4.5.9" {
		t.Errorf("4.5.3 = %v %q", v, fixed)
	}
}

func TestConvertEvents(t *testing.T) {
	raw := `{"id":"X-1","aliases":["x-1","cve-1","CVE-1"],"withdrawn":"2026-01-01T00:00:00Z",
	"severity":[{"type":"CVSS_V4","score":"V4"}],
	"affected":[{"package":{"name":"litellm","ecosystem":"PyPI"},"ranges":[
	 {"type":"GIT","repo":"r","events":[{"introduced":"0"},{"fixed":"abc"}]},
	 {"type":"SEMVER","events":[{"fixed":"0.1"},{"introduced":"1.0"},{"introduced":"1.1"},{"last_affected":"1.5"},{"last_affected":"1.6"},{"introduced":"2.0"},{"fixed":"2.1"},{"introduced":"3.0"}]}
	]}]}`
	a, ok, err := Convert(json.RawMessage(raw), litellm)
	if err != nil || !ok {
		t.Fatalf("Convert: ok=%v err=%v", ok, err)
	}
	if !a.Withdrawn {
		t.Error("withdrawn")
	}
	if !slices.Equal(a.Aliases, []string{"CVE-1"}) {
		t.Errorf("aliases = %v", a.Aliases)
	}
	if a.CVSSVector != "V4" || a.Severity != source.SeverityNone || !a.Published.IsZero() {
		t.Errorf("vector/severity/published = %q %v %v", a.CVSSVector, a.Severity, a.Published)
	}
	want := []vercmp.Range{{Introduced: "1.0", LastAffected: "1.5"}, {Introduced: "2.0", Fixed: "2.1"}, {Introduced: "3.0"}}
	if !slices.Equal(a.Affected[0].Ranges, want) {
		t.Errorf("ranges = %v", a.Affected[0].Ranges)
	}
}

func TestConvertNotOK(t *testing.T) {
	gitOnly := `{"id":"OSV-1","affected":[{"ranges":[{"type":"GIT","repo":"https://x","events":[{"introduced":"0"},{"fixed":"abc"}]}]},
	{"package":{"name":"litellm","ecosystem":"PyPI"},"ranges":[{"type":"GIT","repo":"https://x","events":[{"introduced":"0"}]}]}]}`
	if _, ok, err := Convert(json.RawMessage(gitOnly), litellm); ok || err != nil {
		t.Errorf("git-only: ok=%v err=%v", ok, err)
	}
	for name, raw := range map[string]string{
		"malformed": `{"id":`,
		"no id":     `{"affected":[]}`,
		"published": `{"id":"A","published":"yesterday","affected":[{"package":{"name":"litellm","ecosystem":"PyPI"},"versions":["1"]}]}`,
		"modified":  `{"id":"A","modified":"yesterday","affected":[{"package":{"name":"litellm","ecosystem":"PyPI"},"versions":["1"]}]}`,
	} {
		if _, ok, err := Convert(json.RawMessage(raw), litellm); err == nil || ok {
			t.Errorf("%s: ok=%v err=%v", name, ok, err)
		}
	}
}

func TestPackagePaging(t *testing.T) {
	vs := vulns(t, "osv-query-litellm.json")
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/query" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		b, _ := io.ReadAll(r.Body)
		var q query
		if err := json.Unmarshal(b, &q); err != nil {
			t.Error(err)
		}
		if q.Package.Name != "litellm" || q.Package.Ecosystem != "PyPI" {
			t.Errorf("query = %s", b)
		}
		var resp queryResponse
		switch q.PageToken {
		case "":
			if strings.Contains(string(b), "page_token") {
				t.Errorf("first page sends a token: %s", b)
			}
			resp = queryResponse{Vulns: vs[:1], NextPageToken: "p2"}
		case "p2":
			resp = queryResponse{Vulns: vs[1:]}
		default:
			t.Errorf("token %q", q.PageToken)
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()
	c := Client{HTTP: source.NewClient(srv.Client()), BaseURL: srv.URL + "/"}
	got, err := c.Package(context.Background(), source.PackageRef{Ecosystem: "pypi", Name: "litellm"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || calls.Load() != 2 {
		t.Fatalf("got %d advisories in %d calls", len(got), calls.Load())
	}
	if got[0].ID != "GHSA-7hp6-4w63-5g45" || got[1].ID != "GHSA-r75f-5x8p-qvmc" {
		t.Errorf("ids = %s %s", got[0].ID, got[1].ID)
	}
}

func TestPackageSkipsOtherPackages(t *testing.T) {
	body := readFile(t, "osv-query-moodle.json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}
	got, err := c.Package(context.Background(), moodle)
	if err != nil || len(got) != 3 {
		t.Fatalf("moodle: %d %v", len(got), err)
	}
	got, err = c.Package(context.Background(), source.PackageRef{Ecosystem: "Packagist", Name: "other/pkg"})
	if err != nil || len(got) != 0 {
		t.Fatalf("other: %d %v", len(got), err)
	}
}

func TestPackageErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := (Client{HTTP: source.NewClient(nil)}).Package(ctx, source.PackageRef{Ecosystem: "PHP", Name: "php"}); err == nil {
		t.Error("unknown ecosystem accepted")
	}
	if _, err := (Client{}).Package(ctx, litellm); err == nil {
		t.Error("nil HTTP accepted")
	}

	var mode atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch mode.Load().(string) {
		case "malformed":
			_, _ = w.Write([]byte(`{"vulns":[`))
		case "badrecord":
			_, _ = w.Write([]byte(`{"vulns":[{"id":"A","published":"x","affected":[{"package":{"name":"litellm","ecosystem":"PyPI"},"versions":["1"]}]}]}`))
		case "endless":
			_, _ = w.Write([]byte(`{"vulns":[],"next_page_token":"again"}`))
		case "status":
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}))
	defer srv.Close()
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}
	for _, m := range []string{"malformed", "badrecord", "endless", "status"} {
		mode.Store(m)
		_, err := c.Package(ctx, litellm)
		if err == nil {
			t.Errorf("%s: no error", m)
		}
		if m == "status" && !source.RateLimited(err) {
			t.Errorf("status: %v not rate limited", err)
		}
	}
}

func TestDefaultBaseURL(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := (Client{HTTP: source.NewClient(nil)}).Package(ctx, litellm)
	if err == nil || !strings.Contains(err.Error(), "api.osv.dev") {
		t.Errorf("err = %v", err)
	}
}

func TestConvertVectorOnlyGetsScoreAndSeverity(t *testing.T) {
	raw := `{"id":"PYSEC-1","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
	"affected":[{"package":{"name":"litellm","ecosystem":"PyPI"},"versions":["1.0"]}]}`
	a, ok, err := Convert(json.RawMessage(raw), litellm)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if a.CVSSScore != 8.1 || a.Severity != source.SeverityHigh {
		t.Errorf("score %v severity %v, want 8.1 high", a.CVSSScore, a.Severity)
	}
	// A database severity still wins over the score's band.
	rated := `{"id":"GHSA-1","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
	"database_specific":{"severity":"MODERATE"},
	"affected":[{"package":{"name":"litellm","ecosystem":"PyPI"},"versions":["1.0"]}]}`
	if a, _, _ = Convert(json.RawMessage(rated), litellm); a.Severity != source.SeverityMedium || a.CVSSScore != 8.1 {
		t.Errorf("rated: score %v severity %v", a.CVSSScore, a.Severity)
	}
}
