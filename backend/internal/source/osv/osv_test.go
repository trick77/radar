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
	"testing"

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

func conv(t *testing.T, raw string, pkg source.PackageRef) source.Advisory {
	t.Helper()
	a, ok, err := Convert(json.RawMessage(raw), pkg)
	if err != nil || !ok {
		t.Fatalf("Convert: ok=%v err=%v", ok, err)
	}
	return a
}

func match(t *testing.T, a source.Advisory, pkg source.PackageRef, ver string, wantV source.Verdict, wantFixed string) {
	t.Helper()
	if v, fixed := source.Match(a, pkg, ver); v != wantV || fixed != wantFixed {
		t.Errorf("%s %s = %v %q, want %v %q", a.ID, ver, v, fixed, wantV, wantFixed)
	}
}

func TestConvertLiteLLM(t *testing.T) {
	raw := readFile(t, "osv-litellm-ghsa.json")
	a := conv(t, string(raw), litellm)
	if a.Source != "osv" || a.ID != "GHSA-r75f-5x8p-qvmc" || !slices.Equal(a.Aliases, []string{"CVE-2026-42208", "PYSEC-2026-391"}) {
		t.Errorf("source/id/aliases = %q/%q/%v", a.Source, a.ID, a.Aliases)
	}
	if a.Severity != source.SeverityCritical || a.CVSSScore != 9.8 || !slices.Equal(a.CWEs, []string{"CWE-89"}) {
		t.Errorf("severity/cvss/cwes = %v %v %v", a.Severity, a.CVSSScore, a.CWEs)
	}
	if a.Withdrawn || string(a.Raw) != string(raw) {
		t.Errorf("withdrawn %v, raw verbatim %v", a.Withdrawn, string(a.Raw) == string(raw))
	}
	if len(a.Affected) != 1 || !slices.Equal(a.Affected[0].Ranges, []vercmp.Range{{Introduced: "1.81.16", Fixed: "1.83.7"}}) {
		t.Fatalf("affected = %+v", a.Affected)
	}
	match(t, a, litellm, "1.82.0", source.AffectedYes, "1.83.7")
	match(t, a, litellm, "1.83.7", source.NotAffected, "")
}

func TestConvertPackageNames(t *testing.T) {
	raw := readFile(t, "osv-litellm-ghsa.json")
	for pkg, want := range map[source.PackageRef]bool{
		{Ecosystem: "pypi", Name: "LiteLLM"}:  true,
		{Ecosystem: "PyPI", Name: "lite_llm"}: false,
		{Ecosystem: "Maven", Name: "litellm"}: false,
	} {
		if _, ok, err := Convert(raw, pkg); err != nil || ok != want {
			t.Errorf("%v: ok = %v, err %v", pkg, ok, err)
		}
	}
	if !samePackage("Maven", "ORG.Foo:Bar", source.PackageRef{Ecosystem: "maven", Name: "org.foo:bar"}) {
		t.Error("maven case-insensitive")
	}
	if samePackage("Go", "github.com/traefik/traefik/v2", traefik) || samePackage("Go", "github.com/Traefik/traefik/v3", traefik) {
		t.Error("go module path of another major or case matched")
	}
}

func TestConvertGo(t *testing.T) {
	// SEMVER events carry no leading "v"; introduced "0" means from the start.
	a := conv(t, `{"id":"GO-2024-3000","affected":[{"package":{"name":"github.com/traefik/traefik/v3","ecosystem":"Go"},
	 "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"3.1.3"}]}]}]}`, traefik)
	match(t, a, traefik, "3.1.2", source.AffectedYes, "3.1.3")
	match(t, a, traefik, "3.1.3", source.NotAffected, "")

	docker := source.PackageRef{Ecosystem: "Go", Name: "github.com/docker/docker"}
	a = conv(t, `{"id":"GO-2024-3005","affected":[{"package":{"name":"github.com/docker/docker","ecosystem":"Go"},
	 "ranges":[{"type":"SEMVER","events":[{"introduced":"19.03.0+incompatible"},{"fixed":"25.0.6+incompatible"}]}],
	 "versions":["25.0.5+incompatible"]}]}`, docker)
	if want := []vercmp.Range{{Introduced: "19.03.0", Fixed: "25.0.6"}}; !slices.Equal(a.Affected[0].Ranges, want) {
		t.Errorf("ranges = %v", a.Affected[0].Ranges)
	}
	match(t, a, docker, "25.0.5", source.AffectedYes, "25.0.6")
}

func TestConvertMoodle(t *testing.T) {
	var raw json.RawMessage
	for _, v := range vulns(t, "osv-query-moodle.json") {
		if strings.Contains(string(v), `"id":"GHSA-cg8j-5cr2-568q"`) {
			raw = v
		}
	}
	a := conv(t, string(raw), moodle)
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
	match(t, a, moodle, "4.5.15", source.NotAffected, "")
	match(t, a, moodle, "4.5.3", source.AffectedYes, "4.5.9")
}

func TestConvertEvents(t *testing.T) {
	a := conv(t, `{"id":"X-1","aliases":["x-1","cve-1","CVE-1"],"withdrawn":"2026-01-01T00:00:00Z",
	"affected":[{"package":{"name":"litellm","ecosystem":"PyPI"},"ranges":[
	 {"type":"GIT","repo":"r","events":[{"introduced":"0"},{"fixed":"abc"}]},
	 {"type":"SEMVER","events":[{"fixed":"0.1"},{"introduced":"1.0"},{"introduced":"1.1"},{"last_affected":"1.5"},{"last_affected":"1.6"},{"introduced":"2.0"},{"fixed":"2.1"},{"introduced":"3.0"}]}
	]}]}`, litellm)
	if !a.Withdrawn || !slices.Equal(a.Aliases, []string{"CVE-1"}) {
		t.Errorf("withdrawn %v aliases %v", a.Withdrawn, a.Aliases)
	}
	want := []vercmp.Range{{Introduced: "1.0", LastAffected: "1.5"}, {Introduced: "2.0", Fixed: "2.1"}, {Introduced: "3.0"}}
	if !slices.Equal(a.Affected[0].Ranges, want) {
		t.Errorf("ranges = %v", a.Affected[0].Ranges)
	}

	gitOnly := `{"id":"OSV-1","affected":[{"package":{"name":"litellm","ecosystem":"PyPI"},"ranges":[{"type":"GIT","repo":"https://x","events":[{"introduced":"0"}]}]}]}`
	if _, ok, err := Convert(json.RawMessage(gitOnly), litellm); ok || err != nil {
		t.Errorf("git-only: ok=%v err=%v", ok, err)
	}
	for _, raw := range []string{`{"id":`, `{"affected":[]}`} {
		if _, ok, err := Convert(json.RawMessage(raw), litellm); err == nil || ok {
			t.Errorf("%s: ok=%v err=%v", raw, ok, err)
		}
	}
}

func TestConvertSeverity(t *testing.T) {
	vec := `"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}],`
	aff := `"affected":[{"package":{"name":"litellm","ecosystem":"PyPI"},"versions":["1.0"]}]}`
	if a := conv(t, `{"id":"PYSEC-1",`+vec+aff, litellm); a.CVSSScore != 8.1 || a.Severity != source.SeverityHigh {
		t.Errorf("vector only: score %v severity %v, want 8.1 high", a.CVSSScore, a.Severity)
	}
	// A database severity still wins over the score's band.
	if a := conv(t, `{"id":"GHSA-1",`+vec+`"database_specific":{"severity":"MODERATE"},`+aff, litellm); a.Severity != source.SeverityMedium {
		t.Errorf("rated: severity %v", a.Severity)
	}
}

func TestPackagePaging(t *testing.T) {
	vs := vulns(t, "osv-query-litellm.json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var q query
		if err := json.Unmarshal(b, &q); err != nil || q.Package.Name != "litellm" || q.Package.Ecosystem != "PyPI" {
			t.Errorf("query = %s, %v", b, err)
		}
		resp := queryResponse{Vulns: vs[:1], NextPageToken: "p2"}
		if q.PageToken == "p2" {
			resp = queryResponse{Vulns: vs[1:]}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()
	c := Client{HTTP: source.NewClient(srv.Client()), BaseURL: srv.URL + "/"}
	got, err := c.Package(context.Background(), source.PackageRef{Ecosystem: "pypi", Name: "litellm"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "GHSA-7hp6-4w63-5g45" || got[1].ID != "GHSA-r75f-5x8p-qvmc" {
		t.Fatalf("got %+v", got)
	}
}

func TestPackageSkipsOtherPackages(t *testing.T) {
	body := readFile(t, "osv-query-moodle.json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}
	if got, err := c.Package(context.Background(), moodle); err != nil || len(got) != 3 {
		t.Fatalf("moodle: %d %v", len(got), err)
	}
	if got, err := c.Package(context.Background(), source.PackageRef{Ecosystem: "Packagist", Name: "other/pkg"}); err != nil || len(got) != 0 {
		t.Fatalf("other: %d %v", len(got), err)
	}
}

func TestPackageHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	if _, err := (Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}).Package(context.Background(), litellm); !source.RateLimited(err) {
		t.Errorf("429: %v not rate limited", err)
	}
}
