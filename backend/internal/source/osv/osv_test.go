package osv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	// A record the answer names without an entry of the package: no affected entry, complete for the package, so a
	// stored entry goes.
	other := source.PackageRef{Ecosystem: "Packagist", Name: "other/pkg"}
	got, err := c.Package(context.Background(), other)
	if err != nil || len(got) != 3 {
		t.Fatalf("other: %d %v", len(got), err)
	}
	for _, a := range got {
		if a.ID == "" || len(a.Affected) != 0 || !slices.Equal(a.Complete, []source.PackageRef{other}) {
			t.Errorf("other: %s affected %v complete %v", a.ID, a.Affected, a.Complete)
		}
	}
}

// Debian's urgency "unimportant" says the CVE does not affect its package: such an entry is no entry, in a record
// and in a query answer; any other urgency counts.
func TestConvertDebianUnimportant(t *testing.T) {
	entry := func(rel, urgency string) string {
		return fmt.Sprintf(`{"package":{"name":"openssh","ecosystem":"Debian:%s"},"ranges":[{"type":"ECOSYSTEM",`+
			`"events":[{"introduced":"0"}]}],"versions":["1:10.0p1-7"],"ecosystem_specific":{"urgency":%q}}`, rel, urgency)
	}
	raw := `{"id":"DEBIAN-CVE-2026-123158","modified":"2026-12-05T17:06:56Z","published":"2026-11-05T16:17:47Z",` +
		`"upstream":["CVE-2026-123158"],"affected":[` + entry("12", "low") + "," + entry("13", "Unimportant") + `]}`
	deb := func(rel string) source.PackageRef {
		return source.PackageRef{Ecosystem: "Debian:" + rel, Name: "openssh"}
	}
	if a := conv(t, raw, deb("12")); len(a.Affected) != 1 || a.Affected[0].Package != deb("12") {
		t.Errorf("Debian:12 (low): %+v", a.Affected)
	}
	if _, ok, err := Convert(json.RawMessage(raw), deb("13")); ok || err != nil {
		t.Errorf("Debian:13 (unimportant): ok=%v err=%v", ok, err)
	}
	// The marker is Debian's: another ecosystem's entry carrying the word counts.
	npm := `{"id":"GHSA-x","modified":"2026-12-05T17:06:56Z","affected":[{"package":{"name":"p","ecosystem":"npm"},` +
		`"versions":["1.0.0"],"ecosystem_specific":{"urgency":"unimportant"}}]}`
	if a := conv(t, npm, source.PackageRef{Ecosystem: "npm", Name: "p"}); len(a.Affected) != 1 {
		t.Errorf("npm: %+v", a.Affected)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"vulns":[` + raw + `]}`))
	}))
	defer srv.Close()
	got, err := (Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}).Package(context.Background(), deb("13"))
	if err != nil || len(got) != 1 || len(got[0].Affected) != 0 || !slices.Equal(got[0].Complete, []source.PackageRef{deb("13")}) {
		t.Errorf("query: %+v, %v", got, err)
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

func TestOSVEcosystem(t *testing.T) {
	for in, want := range map[string]string{
		"npm": "npm", "NPM": "npm", "go": "Go", "PyPI": "PyPI",
		"Debian:12": "Debian:12", "debian:11": "Debian:11", "DEBIAN:13": "Debian:13",
		"debian": "", "Debian:": "", "Debian:bookworm": "", "Debian:12.1": "", "ubuntu:22": "", "cargo": "",
	} {
		got, ok := osvEcosystem(in)
		if got != want || ok != (want != "") {
			t.Errorf("osvEcosystem(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
}

func TestConvertNpm(t *testing.T) {
	pkg := source.PackageRef{Ecosystem: "npm", Name: "micromatch"}
	raw := readFile(t, "osv-npm-ghsa.json")
	a := conv(t, string(raw), pkg)
	if a.ID != "GHSA-952p-6rrq-rcjv" || !slices.Equal(a.Aliases, []string{"CVE-2024-4067"}) || a.Severity != source.SeverityMedium {
		t.Errorf("id/aliases/severity = %q %v %v", a.ID, a.Aliases, a.Severity)
	}
	if len(a.Affected) != 1 || !slices.Equal(a.Affected[0].Ranges, []vercmp.Range{{Fixed: "4.0.8"}}) {
		t.Fatalf("affected = %+v", a.Affected)
	}
}

func TestConvertDebian(t *testing.T) {
	raw := readFile(t, "osv-debian-cve.json")
	for eco, want := range map[string]string{"Debian:12": "2.5.0-1+deb12u1", "debian:11": "2.2.10-2+deb11u6", "Debian:13": "2.6.3-1"} {
		pkg := source.PackageRef{Ecosystem: eco, Name: "expat"}
		a := conv(t, string(raw), pkg)
		if a.ID != "DEBIAN-CVE-2024-45490" || len(a.Affected) != 1 || a.Affected[0].Package != pkg {
			t.Fatalf("%s: %q %+v", eco, a.ID, a.Affected)
		}
		if got := a.Affected[0].Ranges; !slices.Equal(got, []vercmp.Range{{Fixed: want}}) {
			t.Errorf("%s: ranges = %v", eco, got)
		}
		// Debian names the CVE in upstream: it is an alias, so the CVE's signals and records join it.
		if !slices.Equal(a.Aliases, []string{"CVE-2024-45490"}) {
			t.Errorf("%s: aliases = %v", eco, a.Aliases)
		}
	}
	// Header: the same fields, no affected entry.
	if h, err := Header(raw); err != nil || h.ID != "DEBIAN-CVE-2024-45490" || len(h.Affected) != 0 ||
		!slices.Equal(h.Aliases, []string{"CVE-2024-45490"}) || h.Modified.IsZero() {
		t.Errorf("header = %+v, %v", h, err)
	}
	if _, err := Header(json.RawMessage(`{"modified":"2024-01-01T00:00:00Z"}`)); err == nil {
		t.Error("header of a record without id")
	}
	// A DSA names its CVEs in upstream too; related ids are other advisories, no aliases.
	dsa := conv(t, string(readFile(t, "osv-debian-dsa.json")), source.PackageRef{Ecosystem: "Debian:12", Name: "expat"})
	if want := []string{"CVE-2024-45490", "CVE-2024-45491", "CVE-2024-45492"}; dsa.ID != "DSA-5770-1" ||
		!slices.Equal(dsa.Aliases, want) {
		t.Errorf("dsa: %q aliases = %v, want %v", dsa.ID, dsa.Aliases, want)
	}
	for _, pkg := range []source.PackageRef{{Ecosystem: "Debian:10", Name: "expat"}, {Ecosystem: "Debian", Name: "expat"}, {Ecosystem: "Debian:12", Name: "Expat"}} {
		if _, ok, err := Convert(raw, pkg); ok || err != nil {
			t.Errorf("%v: ok=%v err=%v", pkg, ok, err)
		}
	}
}

func TestConvertGoStdlib(t *testing.T) {
	stdlib := source.PackageRef{Ecosystem: "Go", Name: "stdlib"}
	a := conv(t, string(readFile(t, "osv-go-stdlib.json")), stdlib)
	if a.ID != "GO-2024-2963" || !slices.Equal(a.Aliases, []string{"CVE-2024-24791"}) {
		t.Errorf("id/aliases = %q %v", a.ID, a.Aliases)
	}
	want := []vercmp.Range{{Fixed: "1.21.12"}, {Introduced: "1.22.0-0", Fixed: "1.22.5"}}
	if len(a.Affected) != 1 || !slices.Equal(a.Affected[0].Ranges, want) {
		t.Fatalf("affected = %+v", a.Affected)
	}
}

// batchServer answers querybatch requests with reply and records each decoded request.
func batchServer(t *testing.T, reply func(req batchRequest) any) (*httptest.Server, func() []batchRequest) {
	t.Helper()
	var (
		mu   sync.Mutex
		reqs []batchRequest
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodPost || r.URL.Path != "/v1/querybatch" {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		var req batchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode: %v", err)
		}
		reqs = append(reqs, req)
		_ = json.NewEncoder(w).Encode(reply(req))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []batchRequest {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(reqs)
	}
}

type hitJSON struct {
	ID       string `json:"id"`
	Modified string `json:"modified"`
}

type resultJSON struct {
	Vulns         []hitJSON `json:"vulns,omitempty"`
	NextPageToken string    `json:"next_page_token,omitempty"`
}

func TestQueryBatchOrderAndVersions(t *testing.T) {
	srv, reqs := batchServer(t, func(req batchRequest) any {
		var res []resultJSON
		for _, q := range req.Queries {
			if q.Package.Name == "none" {
				res = append(res, resultJSON{})
				continue
			}
			res = append(res, resultJSON{Vulns: []hitJSON{{ID: q.Package.Ecosystem + "/" + q.Package.Name + "@" + q.Version, Modified: "2024-07-02T18:42:17Z"}}})
		}
		return map[string]any{"results": res}
	})
	c := Client{HTTP: source.NewClient(srv.Client()), BaseURL: srv.URL + "/"}
	qs := []Query{
		{Package: source.PackageRef{Ecosystem: "go", Name: "stdlib"}, Version: "go1.22.4"},
		{Package: source.PackageRef{Ecosystem: "npm", Name: "none"}, Version: "1.0.0"},
		{Package: source.PackageRef{Ecosystem: "Go", Name: "github.com/docker/docker"}, Version: "v25.0.5+incompatible"},
		{Package: source.PackageRef{Ecosystem: "debian:12", Name: "expat"}, Version: "2.5.0-1"},
		{Package: source.PackageRef{Ecosystem: "npm", Name: "@scope/pkg"}, Version: "v1.2.3"},
	}
	got, err := c.QueryBatch(context.Background(), qs)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Go/stdlib@1.22.4", "", "Go/github.com/docker/docker@25.0.5", "Debian:12/expat@2.5.0-1", "npm/@scope/pkg@v1.2.3"}
	if len(got) != len(want) {
		t.Fatalf("got %d results", len(got))
	}
	for i, w := range want {
		var ids []string
		for _, h := range got[i] {
			ids = append(ids, h.ID)
			if h.Modified.IsZero() {
				t.Errorf("%d: modified zero", i)
			}
		}
		if w == "" && len(ids) != 0 || w != "" && !slices.Equal(ids, []string{w}) {
			t.Errorf("%d: ids %v, want %q", i, ids, w)
		}
	}
	if n := len(reqs()); n != 1 {
		t.Errorf("%d requests", n)
	}
}

func TestQueryBatchChunks(t *testing.T) {
	srv, reqs := batchServer(t, func(req batchRequest) any {
		res := make([]resultJSON, len(req.Queries))
		for i, q := range req.Queries {
			res[i] = resultJSON{Vulns: []hitJSON{{ID: q.Package.Name}}}
		}
		return map[string]any{"results": res}
	})
	c := Client{HTTP: source.NewClient(srv.Client()), BaseURL: srv.URL}
	qs := make([]Query, 2500)
	for i := range qs {
		qs[i] = Query{Package: source.PackageRef{Ecosystem: "npm", Name: "p" + strconv.Itoa(i)}, Version: "1.0.0"}
	}
	got, err := c.QueryBatch(context.Background(), qs)
	if err != nil {
		t.Fatal(err)
	}
	var sizes []int
	for _, r := range reqs() {
		sizes = append(sizes, len(r.Queries))
	}
	if !slices.Equal(sizes, []int{1000, 1000, 500}) {
		t.Errorf("chunk sizes %v", sizes)
	}
	for i, hits := range got {
		if len(hits) != 1 || hits[0].ID != "p"+strconv.Itoa(i) {
			t.Fatalf("%d: %+v", i, hits)
		}
	}
}

func TestQueryBatchPaging(t *testing.T) {
	srv, reqs := batchServer(t, func(req batchRequest) any {
		res := make([]resultJSON, len(req.Queries))
		for i, q := range req.Queries {
			switch {
			case q.Package.Name == "big" && q.PageToken == "":
				res[i] = resultJSON{Vulns: []hitJSON{{ID: "A"}}, NextPageToken: "t1"}
			case q.Package.Name == "big" && q.PageToken == "t1":
				res[i] = resultJSON{Vulns: []hitJSON{{ID: "B"}}, NextPageToken: "t2"}
			case q.Package.Name == "big" && q.PageToken == "t2":
				res[i] = resultJSON{Vulns: []hitJSON{{ID: "C"}}}
			case q.PageToken == "":
				res[i] = resultJSON{Vulns: []hitJSON{{ID: "S"}}}
			default:
				t.Errorf("unexpected query %+v", q)
			}
		}
		return map[string]any{"results": res}
	})
	c := Client{HTTP: source.NewClient(srv.Client()), BaseURL: srv.URL}
	qs := []Query{
		{Package: source.PackageRef{Ecosystem: "npm", Name: "small"}, Version: "1.0.0"},
		{Package: source.PackageRef{Ecosystem: "npm", Name: "big"}, Version: "1.0.0"},
	}
	got, err := c.QueryBatch(context.Background(), qs)
	if err != nil {
		t.Fatal(err)
	}
	ids := func(hs []Hit) (out []string) {
		for _, h := range hs {
			out = append(out, h.ID)
		}
		return out
	}
	if !slices.Equal(ids(got[0]), []string{"S"}) || !slices.Equal(ids(got[1]), []string{"A", "B", "C"}) {
		t.Errorf("got %v %v", ids(got[0]), ids(got[1]))
	}
	if rs := reqs(); len(rs) != 3 || len(rs[1].Queries) != 1 || rs[1].Queries[0].PageToken != "t1" || rs[1].Queries[0].Version != "1.0.0" {
		t.Errorf("requests %+v", rs)
	}
}

func TestQueryBatchPagingBounded(t *testing.T) {
	srv, reqs := batchServer(t, func(_ batchRequest) any {
		return map[string]any{"results": []resultJSON{{NextPageToken: "again"}}}
	})
	c := Client{HTTP: source.NewClient(srv.Client()), BaseURL: srv.URL}
	_, err := c.QueryBatch(context.Background(), []Query{{Package: source.PackageRef{Ecosystem: "npm", Name: "x"}, Version: "1"}})
	if n := len(reqs()); err == nil || n != maxPages {
		t.Errorf("err %v after %d requests", err, n)
	}
}

func TestQueryBatchErrors(t *testing.T) {
	q := []Query{{Package: source.PackageRef{Ecosystem: "npm", Name: "x"}, Version: "1"}, {Package: source.PackageRef{Ecosystem: "npm", Name: "y"}, Version: "1"}}

	mismatch, _ := batchServer(t, func(batchRequest) any { return map[string]any{"results": []resultJSON{{}}} })
	if _, err := (Client{HTTP: source.NewClient(nil), BaseURL: mismatch.URL}).QueryBatch(context.Background(), q); err == nil || !strings.Contains(err.Error(), "1 results for 2 queries") {
		t.Errorf("mismatch: %v", err)
	}

	limited := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }))
	defer limited.Close()
	if _, err := (Client{HTTP: source.NewClient(nil), BaseURL: limited.URL}).QueryBatch(context.Background(), q); !source.RateLimited(err) {
		t.Errorf("429: %v", err)
	}

	var hit atomic.Bool
	never := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit.Store(true) }))
	defer never.Close()
	c := Client{HTTP: source.NewClient(nil), BaseURL: never.URL}
	bad := append(slices.Clone(q), Query{Package: source.PackageRef{Ecosystem: "debian", Name: "expat"}, Version: "1"})
	if _, err := c.QueryBatch(context.Background(), bad); err == nil || !strings.Contains(err.Error(), `"debian"`) {
		t.Errorf("unsupported: %v", err)
	}
	if got, err := c.QueryBatch(context.Background(), nil); got != nil || err != nil {
		t.Errorf("empty: %v %v", got, err)
	}
	if hit.Load() {
		t.Error("request sent")
	}
}

func TestVuln(t *testing.T) {
	body := readFile(t, "osv-go-stdlib.json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.EscapedPath() != "/v1/vulns/GO-2024-2963" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	c := Client{HTTP: source.NewClient(srv.Client()), BaseURL: srv.URL + "/"}
	raw, err := c.Vuln(context.Background(), "GO-2024-2963")
	if err != nil || string(raw) != string(body) {
		t.Fatalf("vuln: %v", err)
	}
	conv(t, string(raw), source.PackageRef{Ecosystem: "Go", Name: "stdlib"})

	var se *source.StatusError
	if _, err := c.Vuln(context.Background(), "GHSA-xxxx-xxxx-xxxx"); !errors.As(err, &se) || se.Code != http.StatusNotFound {
		t.Errorf("404: %v", err)
	}
	for _, id := range []string{"", "a/b", "a b", "a\tb", `a\b`} {
		if _, err := c.Vuln(context.Background(), id); err == nil || errors.As(err, &se) {
			t.Errorf("%q: %v", id, err)
		}
	}
}
