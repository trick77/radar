package poll

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/radar/internal/patch"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/source/ghsa"
	"github.com/trick77/radar/internal/source/signal"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
	"github.com/trick77/radar/internal/watch"
)

func TestReleases(t *testing.T) {
	p := litellmProduct
	p.Repo = ""
	e := newEnv(t, p)
	e.src.releases["litellm/litellm"] = []source.Release{{Version: "1.82.0"}}
	e.scan(t)
	if rel := e.activity(t, "release"); len(rel) != 0 {
		t.Fatalf("release activity before the baseline = %+v", rel)
	}
	e.src.releases["litellm/litellm"] = []source.Release{{Version: "1.82.0"}, {Version: "1.83.7"},
		{Version: "1.84.0rc1", Prerelease: true}}
	e.run(t, e.p.PassFast)
	rel := e.activity(t, "release")
	if len(rel) != 1 || rel[0].Text != "LiteLLM 1.83.7 released" || rel[0].ProductID != "litellm" {
		t.Fatalf("release activity = %+v", rel)
	}
	rs, err := e.st.Releases(ctx, "litellm", "litellm")
	if err != nil || len(rs) != 3 {
		t.Errorf("releases = %+v %v", rs, err)
	}

	e.src.relErr = errors.New("pypi down")
	e.run(t, e.p.PassFast)
	if st := e.state(t, "pypi"); st.ErrText != "pypi down" {
		t.Errorf("pypi state = %+v", st)
	}
}

// With a watchlist registry, a release without an image tag is stored but not stable; a failed lookup leaves every
// release stable and fails the registry source.
func TestReleasesWithoutImage(t *testing.T) {
	p := litellmProduct
	p.Repo = ""
	e := newEnv(t, p)
	e.src.releases["litellm/litellm"] = []source.Release{{Version: "1.110.4"}, {Version: "1.112.2"},
		{Version: "1.113.0rc1", Prerelease: true}}
	reg := &tagLister{found: true,
		tags: []string{"1.110.4", "v1.110.4", "1.112.0-rc.1", "1.112.2-lts", "1.112.2-dev.3", "sha256-ab.sig"}}
	e.src.images = map[string]*tagLister{"litellm": reg}
	stable := func() []string {
		t.Helper()
		rs, err := e.st.Releases(ctx, "litellm", "litellm")
		if err != nil {
			t.Fatal(err)
		}
		return patch.Stable(vercmp.PEP440, rs)
	}
	announced := func() []string {
		t.Helper()
		var out []string
		for _, a := range e.activity(t, "release") {
			out = append(out, a.Text)
		}
		slices.Sort(out)
		return out
	}

	e.scan(t)
	if got := stable(); !slices.Equal(got, []string{"1.110.4"}) {
		t.Errorf("stable = %v, want [1.110.4]", got)
	}
	if st := e.state(t, SrcRegistry); st.LastOK == nil || st.ErrText != "" {
		t.Errorf("registry state = %+v, want ok", st)
	}
	asked := e.src.imagesAsked
	e.run(t, e.p.PassFast)
	if n := e.src.imagesAsked - asked; n != 1 {
		t.Errorf("registry asked %d times in one pass, want 1", n)
	}

	// A failed lookup keeps the stored flags and holds back a stable release first seen meanwhile; it is not
	// announced. The source-error activity names the registry once.
	reg.err = errors.New("registry ghcr.io: x: status 500")
	e.src.releases["litellm/litellm"] = append(e.src.releases["litellm/litellm"], source.Release{Version: "1.113.0"})
	e.run(t, e.p.PassFast)
	if got := stable(); !slices.Equal(got, []string{"1.110.4"}) {
		t.Errorf("registry down: stable = %v, want [1.110.4]", got)
	}
	if st := e.state(t, SrcRegistry); st.ErrText != "registry ghcr.io: x: status 500" {
		t.Errorf("registry state = %+v, want the 500", st)
	}
	if st := e.state(t, "pypi"); st.ErrText != "" {
		t.Errorf("pypi state = %+v: a registry failure must not fail the release source", st)
	}
	if got := e.activity(t, "source-error"); len(got) != 1 || got[0].Text != "registry ghcr.io: x: status 500" {
		t.Errorf("source-error activity = %+v, want the registry error once, without a doubled prefix", got)
	}
	if got := announced(); len(got) != 0 {
		t.Errorf("announced %q while the registry is down", got)
	}

	reg.err, reg.found = nil, false
	e.run(t, e.p.PassFast)
	if got := stable(); !slices.Equal(got, []string{"1.110.4"}) {
		t.Errorf("repository missing: stable = %v, want the stored flags kept", got)
	}
	if st := e.state(t, SrcRegistry); !strings.Contains(st.ErrText, "not found") {
		t.Errorf("registry state = %+v, want not found", st)
	}

	// A listing without a single version tag is a failure too, not "every release lacks an image".
	reg.found, reg.tags = true, []string{"latest", "sha256-ab.sig"}
	e.run(t, e.p.PassFast)
	if st := e.state(t, SrcRegistry); st.ErrText != "ghcr.io/x/litellm: no version tags" {
		t.Errorf("registry state = %+v, want no version tags", st)
	}
	if got := stable(); !slices.Equal(got, []string{"1.110.4"}) {
		t.Errorf("no version tags: stable = %v, want the stored flags kept", got)
	}

	// The next successful listing corrects the flags; a release whose image appeared is announced then, and the
	// pass reports a change.
	reg.tags = []string{"1.110.4", "v1.112.2"}
	changes := e.changes.Load()
	e.run(t, e.p.PassFast)
	if got := stable(); !slices.Equal(got, []string{"1.110.4", "1.112.2"}) {
		t.Errorf("registry back: stable = %v, want [1.110.4 1.112.2]", got)
	}
	if got := announced(); !slices.Equal(got, []string{"LiteLLM 1.112.2 released"}) {
		t.Errorf("announced %q, want 1.112.2 only", got)
	}
	if e.changes.Load() == changes {
		t.Error("no change reported for a release whose image appeared")
	}

	// A stored release the source no longer lists (past its page cap) follows the listing too.
	e.src.releases["litellm/litellm"] = []source.Release{{Version: "1.110.4"}, {Version: "1.113.0"}}
	reg.tags = []string{"1.110.4"}
	e.run(t, e.p.PassFast)
	if got := stable(); !slices.Equal(got, []string{"1.110.4"}) {
		t.Errorf("unlisted release: stable = %v, want [1.110.4]", got)
	}

	// Without a registry the stored flags are cleared, silently.
	e.src.images = nil
	e.run(t, e.p.PassFast)
	if got := stable(); !slices.Equal(got, []string{"1.110.4", "1.112.2", "1.113.0"}) {
		t.Errorf("registry removed: stable = %v, want every release", got)
	}
	if got := announced(); !slices.Equal(got, []string{"LiteLLM 1.112.2 released"}) {
		t.Errorf("announced %q after the registry was removed, want nothing new", got)
	}
}

func TestVersionSet(t *testing.T) {
	s := newVersionSet(vercmp.PEP440, []string{"1.110.4", "1.110.0", "2.0.0"})
	for v, want := range map[string]bool{"1.110.4": true, "v1.110.4": true, "1.110": true, "01.110.0": true,
		"2": true, "2.0.0+local": true, "2.0.0.post0": false, "1.110.5": false, "1.110.4rc1": false, "junk": false} {
		if got := s.contains(v); got != want {
			t.Errorf("contains(%q) = %v, want %v", v, got, want)
		}
	}
	for v, want := range map[string]string{"v1.110.0": "1.110", "1.0.0-1": "1-1", "0.0": "0", "1.020.3": "1.20.3"} {
		if got := versionKey(v); got != want {
			t.Errorf("versionKey(%q) = %q, want %q", v, got, want)
		}
	}
}

func TestRealSourcesImageVersions(t *testing.T) {
	prod := store.Product{ID: "litellm", Kind: string(watch.KindPyPI)}
	s := NewSources(nil, SourceConfig{})
	if _, configured, err := s.ImageVersions(ctx, prod, vercmp.PEP440); configured || err != nil {
		t.Errorf("no registry: configured %v, err %v", configured, err)
	}
	reg := &tagLister{found: true, tags: []string{"v1.110.4", "1.110.4", "1.109.0", "1.111.0-rc.1", "latest"}}
	s = NewSources(nil, SourceConfig{Registry: reg, Registries: map[string]string{"litellm": "ghcr.io/berriai/litellm"}})
	vs, configured, err := s.ImageVersions(ctx, prod, vercmp.PEP440)
	if !configured || err != nil || !slices.Equal(vs, []string{"1.110.4", "1.109.0"}) {
		t.Errorf("ImageVersions = %v, %v, %v; want [1.110.4 1.109.0]", vs, configured, err)
	}
	if _, configured, _ := s.ImageVersions(ctx, store.Product{ID: "other"}, vercmp.PEP440); configured {
		t.Error("a product without registry is configured")
	}
}

// A GitHub release promoted from pre-release is announced; an old release that paging further back surfaced is
// stored silently, a patch on an older line is not.
func TestGitHubReleaseAnnouncements(t *testing.T) {
	gp := watch.Product{ID: "gp", Name: "Gradio", Kind: watch.KindGitHub, Repo: "gradio-app/gradio"}
	e := newEnv(t, gp)
	day := func(d int) time.Time { return time.Date(2026, 11, d, 0, 0, 0, 0, time.UTC) }
	e.src.releases["gp/gp"] = []source.Release{{Version: "4.39.0", Published: day(20)},
		{Version: "4.40.0", Published: day(28), Prerelease: true}}
	e.scan(t)
	if rel := e.activity(t, "release"); len(rel) != 0 {
		t.Fatalf("release activity before the baseline = %+v", rel)
	}
	e.src.releases["gp/gp"] = []source.Release{{Version: "4.39.0", Published: day(20)},
		{Version: "4.40.0", Published: day(28)},                  // promoted
		{Version: "4.38.20", Published: day(25)},                 // patch on an older line
		{Version: "4.2.0", Published: day(28).AddDate(0, -3, 0)}, // surfaced by paging further back
		{Version: "4.1.0"}, // no date: cannot tell
		{Version: "4.41.0", Published: day(28).AddDate(0, -3, 0)}} // newer than all, whatever its date
	e.run(t, e.p.PassFast)
	var got []string
	for _, a := range e.activity(t, "release") {
		got = append(got, a.Text)
	}
	slices.Sort(got)
	want := []string{"Gradio 4.1.0 released", "Gradio 4.38.20 released", "Gradio 4.40.0 released",
		"Gradio 4.41.0 released"}
	if !slices.Equal(got, want) {
		t.Errorf("release activity = %q\nwant %q", got, want)
	}
	if rs, err := e.st.Releases(ctx, "gp", "gp"); err != nil || len(rs) != 6 {
		t.Errorf("releases = %+v, %v; want all 6 stored", rs, err)
	}
}

// realBoot answers BootVersions through the real Sources, everything else from the fake.
type realBoot struct {
	*fake
	real Sources
}

func (r realBoot) BootVersions(ctx context.Context, v string, comps []Target) (map[string]string, error) {
	return r.real.BootVersions(ctx, v, comps)
}

// A running Boot version Maven Central has no BOM for fails maven-bom with a hint at the watchlist; the product's
// other running versions are still ingested. Another status keeps the raw error.
func TestBootUnknownVersion(t *testing.T) {
	pom, err := os.ReadFile(filepath.Join("..", "source", "bom", "testdata", "boot-dependencies-3.4.0.pom"))
	if err != nil {
		t.Fatal(err)
	}
	status := http.StatusNotFound
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/spring-boot-dependencies-4.2.0.pom") {
			_, _ = w.Write(pom)
			return
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	p := bootProduct
	p.Running = []string{"4.2.1", "4.2.0"}
	e := newEnv(t, p)
	e.p.o.Sources = realBoot{fake: e.src, real: NewSources(nil, SourceConfig{MavenURL: srv.URL})}

	e.run(t, e.p.PassFast)
	want := "spring 4.2.1: no Spring Boot BOM for this version on the Maven repository (check watchlist running:)"
	if st := e.state(t, SrcBOM); st.ErrText != want {
		t.Errorf("bom error = %q, want %q", st.ErrText, want)
	}
	cvs, err := e.st.ComponentVersions(ctx, "spring")
	if err != nil {
		t.Fatal(err)
	}
	stored := map[string]bool{}
	for _, cv := range cvs {
		stored[cv.Running] = true
	}
	if !stored["4.2.0"] || stored["4.2.1"] {
		t.Errorf("component versions stored for %v, want 4.2.0 only", stored)
	}

	status = http.StatusInternalServerError
	e.run(t, e.p.PassFast)
	if st := e.state(t, SrcBOM); !strings.HasPrefix(st.ErrText, "bom: boot 4.2.1: source: ") ||
		!strings.HasSuffix(st.ErrText, "spring-boot-dependencies-4.2.1.pom: status 500") {
		t.Errorf("bom error on 500 = %q, want the raw status error", st.ErrText)
	}
}

func TestBootFailure(t *testing.T) {
	e := newEnv(t, bootProduct)
	e.src.bootErr = errors.New("bom: boot 3.4.0: status 404")
	e.run(t, e.p.PassFast)
	if st := e.state(t, SrcBOM); st.LastErr == nil {
		t.Errorf("bom state = %+v", st)
	}
	// Unchanged versions are not written again.
	e.src.bootErr = nil
	e.src.boot["3.4.0"] = map[string]string{"spring-boot": "3.4.0"}
	e.run(t, e.p.PassFast)
	e.run(t, e.p.PassFast)
	if cvs, err := e.st.ComponentVersions(ctx, "spring"); err != nil || len(cvs) != 1 {
		t.Errorf("component versions = %+v %v", cvs, err)
	}
}

// A github product's CPE set is first fetched in full (every CVE, no lastMod window), then incrementally; a changed
// set is fetched in full again even once baselined; a failed full fetch leaves the marker unset and is retried.
func TestNVDGitHubBackfill(t *testing.T) {
	var (
		mu   sync.Mutex
		reqs []url.Values
		fail bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/nvd/rest/json/cves/2.0" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		reqs = append(reqs, r.URL.Query())
		if fail {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprintf(w, `{"resultsPerPage":1,"startIndex":0,"totalResults":1,"format":"NVD_CVE",
			"version":"2.0","vulnerabilities":[%s]}`,
			nvdRecord("CVE-2020-1001", "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "1.19.0"))
	}))
	defer srv.Close()
	nginx := watch.Product{ID: "nginx", Name: "nginx", Kind: watch.KindGitHub, Repo: "nginx/nginx",
		CPEs: []string{"f5:nginx"}}
	e := newEnv(t, nginx)
	cfg := realConfig(srv.URL)
	cfg.Now = e.clk.Now // the NVD window ends at the poller's now, past the stored cursor
	e.p = New(Options{Store: e.st, Sources: NewSources(nil, cfg), Now: e.clk.Now})
	// asked returns the CPE of each NVD request since the last call and whether it had a lastMod window.
	asked := func() (cpes []string, windowed []bool) {
		mu.Lock()
		defer mu.Unlock()
		for _, q := range reqs {
			cpes = append(cpes, q.Get("virtualMatchString"))
			windowed = append(windowed, q.Has("lastModStartDate"))
		}
		reqs = nil
		return cpes, windowed
	}
	marker := func() []string { return e.product(t, "nginx").NVDCPEs }

	e.run(t, e.p.PassSlow)
	if cpes, windowed := asked(); !slices.Equal(cpes, []string{"cpe:2.3:a:f5:nginx"}) || windowed[0] {
		t.Errorf("first pass asked %v windowed %v, want one full fetch", cpes, windowed)
	}
	if got := marker(); !slices.Equal(got, []string{"f5:nginx"}) {
		t.Errorf("marker = %v", got)
	}

	e.run(t, e.p.PassSlow)
	if cpes, windowed := asked(); len(cpes) != 1 || !windowed[0] {
		t.Errorf("second pass asked %v windowed %v, want one incremental fetch", cpes, windowed)
	}

	// A changed set is fetched in full again, baselined or not.
	if err := e.st.SetBaseline(ctx, "nginx", e.clk.Now()); err != nil {
		t.Fatal(err)
	}
	nginx.CPEs = []string{"f5:nginx", "f5:nginx_open_source"}
	e.sync(t, nginx)
	mu.Lock()
	fail = true
	mu.Unlock()
	e.run(t, e.p.PassSlow)
	if cpes, windowed := asked(); len(cpes) != 1 || windowed[0] {
		t.Errorf("failing pass asked %v windowed %v, want one full fetch ending at the failure", cpes, windowed)
	}
	if got := marker(); got != nil {
		t.Errorf("marker after a failed full fetch = %v, want it cleared with the old set's entries", got)
	}
	mu.Lock()
	fail = false
	mu.Unlock()
	e.run(t, e.p.PassSlow)
	cpes, windowed := asked()
	if !slices.Equal(cpes, []string{"cpe:2.3:a:f5:nginx", "cpe:2.3:a:f5:nginx_open_source"}) ||
		slices.Contains(windowed, true) {
		t.Errorf("retry asked %v windowed %v, want both in full", cpes, windowed)
	}
	if got := marker(); !slices.Equal(got, []string{"f5:nginx", "f5:nginx_open_source"}) {
		t.Errorf("marker = %v", got)
	}
	e.run(t, e.p.PassSlow)
	if _, windowed := asked(); len(windowed) != 2 || !windowed[0] || !windowed[1] {
		t.Errorf("after the retry windowed %v, want incremental", windowed)
	}

	// Removing the cpes forgets the full fetch; adding them back fetches in full again.
	nginx.CPEs = nil
	e.sync(t, nginx)
	e.run(t, e.p.PassSlow)
	if cpes, _ := asked(); len(cpes) != 0 || marker() != nil {
		t.Errorf("without cpes asked %v, marker %v", cpes, marker())
	}
	nginx.CPEs = []string{"f5:nginx"}
	e.sync(t, nginx)
	e.run(t, e.p.PassSlow)
	if _, windowed := asked(); len(windowed) != 1 || windowed[0] {
		t.Errorf("cpes back: windowed %v, want a full fetch", windowed)
	}
}

// A CPE removed from the set leaves no match behind: the refetch's results alone remain, and no cpes at all match
// nothing.
func TestNVDRemovedCPEStopsMatching(t *testing.T) {
	answers := map[string]string{
		"cpe:2.3:a:f5:nginx":             nvdRecord("CVE-2026-1001", "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "1.31.9"),
		"cpe:2.3:a:f5:nginx_open_source": nvdRecord("CVE-2026-1002", "cpe:2.3:a:f5:nginx_open_source:*:*:*:*:*:*:*:*", "1.31.9"),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := answers[r.URL.Query().Get("virtualMatchString")]
		if r.URL.Path != "/nvd/rest/json/cves/2.0" || v == "" {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprintf(w, `{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[%s]}`, v)
	}))
	defer srv.Close()
	nginx := watch.Product{ID: "nginx", Name: "nginx", Kind: watch.KindGitHub, Repo: "nginx/nginx",
		Running: []string{"1.31.8"}, CPEs: []string{"f5:nginx", "f5:nginx_open_source"}}
	e := newEnv(t, nginx)
	cfg := realConfig(srv.URL)
	cfg.Now = e.clk.Now
	e.p = New(Options{Store: e.st, Sources: NewSources(nil, cfg), Now: e.clk.Now})
	pkg := source.PackageRef{Ecosystem: "GitHub", Name: "nginx/nginx"}
	// matching lists the CVEs whose stored NVD record still names the package, and the open findings.
	matching := func() (records, findings []string) {
		t.Helper()
		for _, id := range []string{"CVE-2026-1001", "CVE-2026-1002"} {
			recs, err := e.st.Records(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range recs {
				if slices.ContainsFunc(r.Affected, func(a source.Affected) bool { return a.Package == pkg }) {
					records = append(records, id)
				}
			}
		}
		for _, f := range e.findings(t, store.FindingQuery{ProductID: "nginx"}) {
			findings = append(findings, f.VulnID)
		}
		slices.Sort(findings)
		return records, findings
	}

	e.run(t, e.p.PassSlow)
	both := []string{"CVE-2026-1001", "CVE-2026-1002"}
	if recs, fs := matching(); !slices.Equal(recs, both) || !slices.Equal(fs, both) {
		t.Fatalf("both cpes: records %v, findings %v", recs, fs)
	}

	nginx.CPEs = []string{"f5:nginx"}
	e.sync(t, nginx)
	e.run(t, e.p.PassSlow)
	one := []string{"CVE-2026-1001"}
	if recs, fs := matching(); !slices.Equal(recs, one) || !slices.Equal(fs, one) {
		t.Errorf("nginx_open_source removed: records %v, findings %v; want CVE-2026-1001 alone", recs, fs)
	}

	nginx.CPEs = nil
	e.sync(t, nginx)
	e.run(t, e.p.PassSlow)
	if recs, fs := matching(); len(recs) != 0 || len(fs) != 0 {
		t.Errorf("no cpes: records %v, findings %v; want none", recs, fs)
	}
}

// An advisory the store refuses keeps the backfill pending: the marker is set only once every one was stored.
func TestNVDBackfillPendingWhileAStoreFails(t *testing.T) {
	nginx := watch.Product{ID: "nginx", Name: "nginx", Kind: watch.KindGitHub, Repo: "nginx/nginx",
		CPEs: []string{"f5:nginx"}}
	e := newEnv(t, nginx)
	pkg := source.PackageRef{Ecosystem: "GitHub", Name: "nginx/nginx"}
	good := source.Advisory{Source: "nvd", ID: "CVE-2026-1", Affected: []source.Affected{{Package: pkg}}}
	e.src.nvd["nginx"] = []source.Advisory{good, {Source: "nvd", ID: " "}} // no id: the store refuses it
	e.run(t, e.p.PassSlow)
	if got := e.product(t, "nginx").NVDCPEs; got != nil {
		t.Errorf("marker after a refused advisory = %v, want none", got)
	}
	e.src.nvd["nginx"] = []source.Advisory{good}
	e.run(t, e.p.PassSlow)
	if got := e.product(t, "nginx").NVDCPEs; !slices.Equal(got, []string{"f5:nginx"}) {
		t.Errorf("marker once all were stored = %v", got)
	}
}

// jdk and php keep the windowed first fetch.
func TestNVDFullOnlyForGitHub(t *testing.T) {
	for _, p := range []store.Product{
		{Kind: "php"}, {Kind: "jdk"}, {Kind: "github"},
		{Kind: "github", CPEs: []string{"b:b", "a:a"}, NVDCPEs: []string{"a:a", "b:b"}},
	} {
		if nvdFull(p) {
			t.Errorf("nvdFull(%+v) = true", p)
		}
	}
	for _, p := range []store.Product{
		{Kind: "github", CPEs: []string{"a:a"}},
		{Kind: "github", CPEs: []string{"a:a", "b:b"}, NVDCPEs: []string{"a:a"}},
		{Kind: "github", CPEs: []string{"a:a"}, NVDCPEs: []string{"b:b"}},
	} {
		if !nvdFull(p) {
			t.Errorf("nvdFull(%+v) = false", p)
		}
	}
}

// A github product with CPEs takes part in the NVD pass and its baseline waits for a successful NVD fetch, as php's
// does; one without CPEs is left out and its baseline does not wait for NVD.
func TestNVDGitHubProducts(t *testing.T) {
	withCPEs := watch.Product{ID: "nginx", Name: "nginx", Kind: watch.KindGitHub, Repo: "nginx/nginx",
		CPEs: []string{"f5:nginx"}}
	without := watch.Product{ID: "sonarr", Name: "Sonarr", Kind: watch.KindGitHub, Repo: "Sonarr/Sonarr"}
	e := newEnv(t, withCPEs, without)
	e.src.add("nginx", SrcGHSA)
	e.src.add("sonarr", SrcGHSA)
	e.src.advErr[SrcNVD] = errors.New("nvd: status 503")

	e.run(t, e.p.PassFast)
	e.run(t, e.p.PassSlow)
	e.run(t, e.p.PassDaily)
	e.src.mu.Lock()
	_, nginxAsked := e.src.nvdSince["nginx"]
	_, sonarrAsked := e.src.nvdSince["sonarr"]
	e.src.mu.Unlock()
	if !nginxAsked || sonarrAsked {
		t.Errorf("NVD pass asked nginx %v, sonarr %v; want nginx alone", nginxAsked, sonarrAsked)
	}
	if e.product(t, "nginx").BaselineAt != nil {
		t.Error("nginx baseline although its NVD fetch failed")
	}
	if e.product(t, "sonarr").BaselineAt == nil {
		t.Error("sonarr baseline waits for NVD, which does not serve it")
	}

	delete(e.src.advErr, SrcNVD)
	e.run(t, e.p.PassSlow)
	e.run(t, e.p.PassDaily)
	if e.product(t, "nginx").BaselineAt == nil {
		t.Error("nginx baseline not set after a successful NVD fetch")
	}
}

// A jdk product's baseline waits for NVD (and the signal feeds); the NVD window starts 120 days back, then at the
// stored cursor.
func TestNVD(t *testing.T) {
	e := newEnv(t, javaProduct)
	e.src.add("java", SrcOpenJDK)
	nvdAdv := source.Advisory{Source: "nvd", ID: "CVE-2026-5", Severity: source.SeverityCritical,
		Affected: []source.Affected{{Package: jdkPkg, Ranges: []vercmp.Range{{Introduced: "25", Fixed: "25.0.6"}}}}}
	e.src.nvd["java"] = []source.Advisory{nvdAdv}

	e.run(t, e.p.PassFast)
	if e.product(t, "java").BaselineAt != nil {
		t.Fatal("baseline before NVD")
	}
	e.run(t, e.p.PassSlow)
	first := e.clk.Now()
	if got := e.src.nvdSince["java"]; !got.Equal(first.Add(-120 * 24 * time.Hour)) {
		t.Errorf("first NVD window from %v", got)
	}
	if e.product(t, "java").BaselineAt != nil {
		t.Fatal("baseline before EPSS and Red Hat")
	}
	e.run(t, e.p.PassDaily)
	if e.product(t, "java").BaselineAt == nil {
		t.Fatal("baseline not set after the first complete scan")
	}
	f := one(t, e.findings(t, store.FindingQuery{}))
	if f.VulnID != "CVE-2026-5" || !f.Baseline || f.Level != store.LevelNow {
		t.Errorf("finding = %+v", f)
	}
	if st := e.state(t, SrcNVD); st.Cursor != first.Format(time.RFC3339) {
		t.Errorf("nvd cursor = %q", st.Cursor)
	}

	e.src.advErr[SrcNVD] = errors.New("nvd: status 503")
	e.run(t, e.p.PassSlow)
	if got := e.src.nvdSince["java"]; !got.Equal(first) {
		t.Errorf("second NVD window from %v, want %v", got, first)
	}
	if st := e.state(t, SrcNVD); st.Cursor != first.Format(time.RFC3339) || st.ErrText != "nvd: status 503" {
		t.Errorf("nvd state after failure = %+v", st)
	}
}

func TestExploitSignals(t *testing.T) {
	p := litellmProduct
	p.Repo = ""
	e := newEnv(t, p)
	e.src.add("litellm", SrcOSV,
		pypiAdvisory("osv", "GHSA-aaaa-bbbb-cccc", []string{"CVE-2026-3"}, source.SeverityLow, vercmp.Range{Introduced: "1.0"}),
		pypiAdvisory("osv", "CVE-2026-4", nil, source.SeverityLow, vercmp.Range{Introduced: "9.0"}))
	e.scan(t)

	e.src.kevErr = errors.New("kev down")
	e.src.nuclei = map[string]string{"CVE-2026-3": "http/cves/2026/CVE-2026-3.yaml", "CVE-2026-4": "x.yaml"}
	e.src.kev = nil
	e.run(t, e.p.PassSlow)
	f := one(t, e.findings(t, store.FindingQuery{}))
	if f.Level != store.LevelNow || !slices.Equal(f.Triggers, []string{"exploit"}) {
		t.Errorf("finding = %+v", f)
	}
	if ex := e.activity(t, "exploit"); len(ex) != 1 || ex[0].VulnID != "CVE-2026-3" {
		t.Errorf("exploit activity = %+v (no activity for a vuln without an open finding)", ex)
	}
	if sg := e.signal(t, "CVE-2026-4"); sg.ExploitRef != "x.yaml" {
		t.Errorf("signal without finding = %+v", sg)
	}
	if st := e.state(t, SrcKEV); st.ErrText != "kev down" {
		t.Errorf("kev state = %+v", st)
	}

	// KEV without a date counts from now; both feeds down write nothing.
	e.src.kevErr = nil
	e.src.kev = map[string]signal.KEVEntry{"CVE-2026-3": {CVE: "CVE-2026-3"}}
	e.run(t, e.p.PassSlow)
	if sg := e.signal(t, "CVE-2026-3"); sg.KEVAdded == nil || !sg.KEVAdded.Equal(e.clk.Now()) {
		t.Errorf("kev signal = %+v", sg)
	}
	e.src.kevErr, e.src.nucErr = errors.New("a"), errors.New("b")
	e.run(t, e.p.PassSlow)
}

func TestEPSS(t *testing.T) {
	p := litellmProduct
	p.Repo = ""
	e := newEnv(t, p)
	e.run(t, e.p.PassDaily) // no CVEs yet: nothing asked

	e.src.add("litellm", SrcOSV, pypiAdvisory("osv", "GHSA-aaaa-bbbb-cccc", []string{"CVE-2026-3", "CVE-2026-6"},
		source.SeverityLow, vercmp.Range{Introduced: "1.0"}))
	e.run(t, e.p.PassFast)
	e.src.epss = map[string]signal.EPSSScore{"CVE-2026-3": {Score: 0.2, Percentile: 0.5}, "CVE-2026-6": {Score: 0.6, Percentile: 0.9}}
	e.run(t, e.p.PassDaily)
	sg := e.signal(t, "CVE-2026-3")
	if sg.EPSS != 0.6 || sg.EPSSPercentile != 0.9 || sg.EPSSDate.IsZero() {
		t.Errorf("signal = %+v", sg)
	}
	if f := one(t, e.findings(t, store.FindingQuery{})); !slices.Equal(f.Triggers, []string{"epss"}) {
		t.Errorf("finding = %+v", f)
	}
	e.run(t, e.p.PassDaily) // unchanged: nothing written

	e.src.epssErr = errors.New("epss down")
	e.run(t, e.p.PassDaily)
	if st := e.state(t, SrcEPSS); st.ErrText != "epss down" {
		t.Errorf("epss state = %+v", st)
	}
	snaps, err := e.st.Snapshots(ctx, "litellm", "2026-12-01")
	if err != nil || len(snaps) != 1 || snaps[0].Now != 1 {
		t.Errorf("snapshots = %+v %v", snaps, err)
	}
}

func TestRedHat(t *testing.T) {
	p := litellmProduct
	p.Repo = ""
	e := newEnv(t, p)
	var advs []source.Advisory
	for _, id := range []string{"CVE-2026-10", "CVE-2026-11", "CVE-2026-12"} {
		advs = append(advs, pypiAdvisory("osv", id, nil, source.SeverityLow, vercmp.Range{Introduced: "1.0"}))
	}
	e.src.add("litellm", SrcOSV, advs...)
	e.run(t, e.p.PassFast)

	e.src.redhat["CVE-2026-11"] = signal.RedHatRating{Severity: source.SeverityHigh, Score: 7.5}
	e.run(t, e.p.PassDaily)
	if !slices.Equal(e.src.rhCalls, []string{"CVE-2026-10", "CVE-2026-11", "CVE-2026-12"}) {
		t.Errorf("calls = %v", e.src.rhCalls)
	}
	if f := one(t, e.findings(t, store.FindingQuery{VulnID: "CVE-2026-11"})); f.Level != store.LevelSoon {
		t.Errorf("finding = %+v", f)
	}
	if sg := e.signal(t, "CVE-2026-10"); sg.RedHatChecked.IsZero() || sg.RedHatSeverity != source.SeverityNone {
		t.Errorf("unknown to red hat = %+v", sg)
	}

	// Rate limited: the pass stops asking after the first answer.
	e.src.rhCalls = nil
	e.src.rhErr = &source.StatusError{URL: "https://access.redhat.com/x", Code: 429}
	e.run(t, e.p.PassDaily)
	if len(e.src.rhCalls) != 1 {
		t.Errorf("calls when rate limited = %v", e.src.rhCalls)
	}
	// Another error: every vuln is still tried.
	e.src.rhCalls = nil
	e.src.rhErr = errors.New("boom")
	e.run(t, e.p.PassDaily)
	if len(e.src.rhCalls) != 3 {
		t.Errorf("calls on errors = %v", e.src.rhCalls)
	}
}

// flakyRedHat answers one CVE's Red Hat lookup with an error, the rest from the fake.
type flakyRedHat struct {
	*fake
	bad string
}

func (f flakyRedHat) RedHat(ctx context.Context, cve string) (signal.RedHatRating, bool, error) {
	if cve == f.bad {
		f.mu.Lock()
		f.rhCalls = append(f.rhCalls, cve)
		f.mu.Unlock()
		return signal.RedHatRating{}, false, errors.New("signal: redhat: " + cve + ": decode: odd answer")
	}
	return f.fake.RedHat(ctx, cve)
}

// One CVE's odd answer is skipped: the source stays OK, the others are rated, and the odd one counts as checked.
// Only a pass whose every lookup fails marks the source failed.
func TestRedHatOneOddAnswerDoesNotFailTheSource(t *testing.T) {
	p := litellmProduct
	p.Repo = ""
	e := newEnv(t, p)
	var advs []source.Advisory
	for _, id := range []string{"CVE-2026-10", "CVE-2026-11", "CVE-2026-12"} {
		advs = append(advs, pypiAdvisory("osv", id, nil, source.SeverityLow, vercmp.Range{Introduced: "1.0"}))
	}
	e.src.add("litellm", SrcOSV, advs...)
	e.run(t, e.p.PassFast)

	e.p.o.Sources = flakyRedHat{fake: e.src, bad: "CVE-2026-11"}
	e.src.redhat["CVE-2026-12"] = signal.RedHatRating{Severity: source.SeverityHigh, Score: 7.5}
	e.run(t, e.p.PassDaily)
	if st := e.state(t, SrcRedHat); st.LastOK == nil || st.LastErr != nil {
		t.Errorf("redhat state = %+v, want OK", st)
	}
	if sg := e.signal(t, "CVE-2026-12"); sg.RedHatSeverity != source.SeverityHigh {
		t.Errorf("rated vuln = %+v", sg)
	}
	odd := e.signal(t, "CVE-2026-11")
	if odd.RedHatChecked.IsZero() || odd.RedHatSeverity != source.SeverityNone {
		t.Errorf("odd vuln = %+v, want checked without a rating", odd)
	}

	// Next pass: the odd one is no longer first in line.
	e.src.rhCalls = nil
	e.clk.add(24 * time.Hour)
	e.run(t, e.p.PassDaily)
	if len(e.src.rhCalls) != 3 || e.src.rhCalls[0] == "CVE-2026-11" {
		t.Errorf("calls = %v", e.src.rhCalls)
	}

	// Every lookup failing fails the source.
	e.p.o.Sources = e.src
	e.src.rhErr = errors.New("boom")
	e.clk.add(24 * time.Hour)
	e.run(t, e.p.PassDaily)
	if st := e.state(t, SrcRedHat); st.LastErr == nil || !strings.Contains(st.ErrText, "boom") {
		t.Errorf("redhat state = %+v, want failed", st)
	}
}

func TestRedHatBudget(t *testing.T) {
	p := litellmProduct
	p.Repo = ""
	e := newEnv(t, p)
	aliases := make([]string, maxRedHat+1)
	for i := range aliases {
		aliases[i] = fmt.Sprintf("CVE-2025-%d", 1000+i)
	}
	// A vuln whose CVE list exceeds the budget is not asked about.
	e.src.add("litellm", SrcOSV, pypiAdvisory("osv", "GHSA-aaaa-bbbb-cccc", aliases, source.SeverityLow,
		vercmp.Range{Introduced: "1.0"}))
	e.run(t, e.p.PassFast)
	e.run(t, e.p.PassDaily)
	if len(e.src.rhCalls) != 0 {
		t.Errorf("calls = %d", len(e.src.rhCalls))
	}
}

func TestCycles(t *testing.T) {
	e := newEnv(t, javaProduct, litellmProduct)
	e.src.cycles["java"] = []source.Cycle{{Line: "25", LTS: true, EOLKnown: true, Latest: "25.0.5"}}
	e.run(t, e.p.PassDaily)
	cs, err := e.st.Cycles(ctx, "java")
	if err != nil || len(cs) != 1 || cs[0].Line != "25" {
		t.Errorf("cycles = %+v %v", cs, err)
	}
	if st := e.state(t, SrcEOL); st.LastOK == nil {
		t.Errorf("eol state = %+v", st)
	}
	e.src.cycleErr = errors.New("eol down")
	e.run(t, e.p.PassDaily)
	if st := e.state(t, SrcEOL); st.ErrText != "eol down" {
		t.Errorf("eol state = %+v", st)
	}
}

// Removing a go product's eol slug clears the release lines stored under it on the next daily pass.
func TestCyclesClearedWhenTheGoSlugGoes(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "source", "release", "testdata", "eol-php.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/eol/api/traefik.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	traefik := watch.Product{ID: "traefik", Name: "Traefik", Kind: watch.KindGo,
		Package: "github.com/traefik/traefik/v3", EOL: "traefik"}
	e := newEnv(t, traefik)
	e.p.o.Sources = NewSources(nil, realConfig(srv.URL))
	e.run(t, e.p.PassDaily)
	if cs, err := e.st.Cycles(ctx, "traefik"); err != nil || len(cs) == 0 {
		t.Fatalf("cycles with a slug = %d, %v", len(cs), err)
	}
	traefik.EOL = ""
	e.sync(t, traefik)
	e.clk.add(24 * time.Hour)
	e.run(t, e.p.PassDaily)
	if cs, err := e.st.Cycles(ctx, "traefik"); err != nil || len(cs) != 0 {
		t.Errorf("cycles after the slug went = %+v, %v; want none", cs, err)
	}
}

func TestAdvisoryErrors(t *testing.T) {
	p := litellmProduct
	p.Repo = ""
	e := newEnv(t, p)
	e.src.plainErr = errors.New("no answer")
	e.run(t, e.p.PassFast)
	if st := e.state(t, SrcAdvisory); st.ErrText != "no answer" {
		t.Errorf("state = %+v", st)
	}
	e.src.plainErr = nil
	// An advisory the store refuses is skipped; the rest is stored.
	e.src.add("litellm", SrcOSV, source.Advisory{Source: "osv"},
		pypiAdvisory("osv", "CVE-2026-1", nil, source.SeverityLow, vercmp.Range{Introduced: "1.0"}))
	e.run(t, e.p.PassFast)
	one(t, e.findings(t, store.FindingQuery{}))
}

func TestSourceErrorsText(t *testing.T) {
	e := &SourceErrors{Errs: map[string]error{"osv": errors.New("a"), "ghsa": errors.New("b")}}
	if e.Error() != "ghsa: b; osv: a" {
		t.Errorf("Error = %q", e.Error())
	}
}

// fixtures maps a request path prefix to the adapter fixture served for it; the longest prefix wins.
var fixtures = map[string]string{
	"/osv/v1/query":                          "osv/testdata/osv-query-litellm.json",
	"/gh/repos/":                             "ghsa/testdata/ghsa-litellm.json",
	"/nvd/rest/json/cves/2.0":                "nvd/testdata/nvd-php-cpe.json",
	"/jdk/groups/vulnerability/advisories/":  "openjdk/testdata/openjdk-advisories-index.html",
	"/jdk/groups/vulnerability/advisories/2": "openjdk/testdata/openjdk-advisory-2026-11-17.html",
	"/wpv/core/":                             "wpvuln/testdata/wpvuln-core-7.1.4.json",
	"/wpv/plugin/":                           "wpvuln/testdata/wpvuln-plugin-elementor.json",
	"/pypi/pypi/":                            "release/testdata/pypi-litellm.json",
	"/maven/org/springframework/boot/spring-boot-dependencies/": "bom/testdata/boot-dependencies-3.4.0.pom",
	"/maven/org/springframework/boot/spring-boot/":              "release/testdata/maven-spring-boot-metadata.xml",
	"/adoptium/":                    "release/testdata/adoptium-25-versions.json",
	"/php/":                         "release/testdata/php-active.json",
	"/packagist/":                   "release/testdata/packagist-moodle.json",
	"/wp/core/":                     "release/testdata/wp-version-check.json",
	"/wp/plugins/":                  "release/testdata/wp-plugin-elementor.json",
	"/eol/api/spring-boot.json":     "release/testdata/eol-spring-boot.json",
	"/eol/api/eclipse-temurin.json": "release/testdata/eol-temurin.json",
	"/eol/api/php.json":             "release/testdata/eol-php.json",
	"/eol/api/wordpress.json":       "release/testdata/eol-wordpress.json",
	"/eol/api/moodle.json":          "release/testdata/eol-moodle.json",
	"/kev":                          "signal/testdata/kev.json",
	"/epss":                         "signal/testdata/epss.json",
	"/nuclei":                       "signal/testdata/nuclei-cves.json",
	"/redhat/CVE-2021-44228.json":   "signal/testdata/redhat-java4shell.json",
}

func fixtureServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		best := ""
		for prefix := range fixtures {
			if strings.HasPrefix(r.URL.Path, prefix) && len(prefix) > len(best) {
				best = prefix
			}
		}
		if best == "" {
			http.NotFound(w, r)
			return
		}
		b, err := os.ReadFile(filepath.Join("..", "source", fixtures[best]))
		if err != nil {
			t.Error(err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func realConfig(base string) SourceConfig {
	return SourceConfig{
		GitHubToken: "ghp_secret", NVDKey: "nvd-secret",
		OSVURL: base + "/osv", GitHubURL: base + "/gh", NVDURL: base + "/nvd", OpenJDKURL: base + "/jdk",
		WPVulnURL: base + "/wpv", PyPIURL: base + "/pypi", MavenURL: base + "/maven", PHPURL: base + "/php",
		PackagistURL: base + "/packagist", WordPressURL: base + "/wp", AdoptiumURL: base + "/adoptium",
		EOLURL: base + "/eol", KEVURL: base + "/kev", EPSSURL: base + "/epss", NucleiURL: base + "/nuclei",
		RedHatURL: base + "/redhat",
		Now:       func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) },
		Sleep:     func(context.Context, time.Duration) error { return nil },
	}
}

// NVD requests are paced (6.5 s apart without a key, 0.7 s with one), and a first window just over 120 days back is
// asked in one request.
func TestNVDPacingAndFirstWindow(t *testing.T) {
	var (
		mu     sync.Mutex
		starts []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		starts = append(starts, r.URL.Query().Get("lastModStartDate"))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
	}))
	defer srv.Close()
	for key, gap := range map[string]time.Duration{"": 6500 * time.Millisecond, "k": 700 * time.Millisecond} {
		starts = nil
		clk := &clock{t: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
		var slept []time.Duration
		s := NewSources(nil, SourceConfig{NVDURL: srv.URL, NVDKey: key, Now: clk.Now,
			Sleep: func(_ context.Context, d time.Duration) error {
				slept = append(slept, d)
				clk.add(d)
				return nil
			}})
		p := store.Product{ID: "php", Kind: "php"}
		comps := []Target{target("php", store.RoleSelf, nil, source.PackageRef{Ecosystem: "PHP", Name: "php"})}
		since := clk.Now().Add(-120*24*time.Hour - 2*time.Minute)
		for range 2 {
			if _, err := s.Advisories(ctx, p, comps, since); err != nil {
				t.Fatal(err)
			}
			clk.add(100 * time.Millisecond)
		}
		if want := gap - 100*time.Millisecond; len(slept) != 1 || slept[0] != want {
			t.Errorf("key %q: slept %v, want one wait of %v", key, slept, want)
		}
		if len(starts) != 2 || starts[0] != "2026-08-03T00:00:00.000Z" {
			t.Errorf("key %q: windows from %v, want one request per call from 120 days back", key, starts)
		}
	}
	// A cancelled context ends the wait.
	if err := sleepCtx(canceled(), time.Hour); err == nil {
		t.Error("sleep ignored the context")
	}
	if err := sleepCtx(ctx, time.Millisecond); err != nil {
		t.Error(err)
	}
}

func canceled() context.Context {
	c, cancel := context.WithCancel(ctx)
	cancel()
	return c
}

func target(name, role string, running []string, pkgs ...source.PackageRef) Target {
	return Target{Component: store.Component{Name: name, Role: role}, Packages: pkgs, Running: running}
}

func TestRealSources(t *testing.T) {
	srv := fixtureServer(t)
	s := NewSources(nil, realConfig(srv.URL))
	since := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)

	type call struct {
		p     store.Product
		comps []Target
		since time.Time
		want  []string // sources with at least one advisory
	}
	php := source.PackageRef{Ecosystem: "PHP", Name: "php"}
	corretto := source.PackageRef{Ecosystem: "JDK", Name: "corretto-25"}
	wpCore := source.PackageRef{Ecosystem: "WordPress", Name: "core"}
	elementor := source.PackageRef{Ecosystem: "WordPress-plugin", Name: "elementor"}
	moodle := source.PackageRef{Ecosystem: "Packagist", Name: "moodle/moodle"}
	traefikPkg := source.PackageRef{Ecosystem: "Go", Name: "github.com/traefik/traefik/v3"}
	for name, c := range map[string]call{
		"pypi": {store.Product{ID: "litellm", Kind: "pypi", Repo: "BerriAI/litellm"},
			[]Target{target("litellm", store.RoleSelf, nil, litellmPkg)}, time.Time{}, []string{SrcOSV, SrcGHSA}},
		"jdk": {store.Product{ID: "java", Kind: "jdk"},
			[]Target{target("java", store.RoleSelf, nil, corretto)}, time.Time{}, []string{SrcOpenJDK}},
		"go": {store.Product{ID: "traefik", Kind: "go", Repo: "traefik/traefik"},
			[]Target{target("traefik", store.RoleSelf, nil, traefikPkg)}, time.Time{}, []string{SrcGHSA}},
		"go without repo": {store.Product{ID: "traefik", Kind: "go"},
			[]Target{target("traefik", store.RoleSelf, nil, traefikPkg)}, time.Time{}, nil},
		"php": {store.Product{ID: "php", Kind: "php"},
			[]Target{target("php", store.RoleSelf, nil, php)}, time.Time{}, []string{SrcGHSA}},
		"php nvd": {store.Product{ID: "php", Kind: "php"},
			[]Target{target("php", store.RoleSelf, nil, php)}, since, []string{SrcNVD}},
		"pypi nvd": {store.Product{ID: "litellm", Kind: "pypi"},
			[]Target{target("litellm", store.RoleSelf, nil, litellmPkg)}, since, nil},
		"wordpress": {store.Product{ID: "wp", Kind: "wordpress"},
			[]Target{target("wp", store.RoleSelf, []string{"7.1.4"}, wpCore),
				target("elementor", store.RolePlugin, []string{"7.1.4"}, elementor)}, time.Time{},
			[]string{SrcGHSA, SrcWPVuln}},
		"packagist": {store.Product{ID: "moodle", Kind: "packagist"},
			[]Target{target("moodle", store.RoleSelf, nil, moodle)}, time.Time{}, nil},
		"maven-boot": {store.Product{ID: "spring", Kind: "maven-boot"},
			[]Target{target("tomcat", store.RoleManaged, nil, tomcatPkg)}, time.Time{}, nil},
	} {
		out, err := s.Advisories(ctx, c.p, c.comps, c.since)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, src := range c.want {
			if len(out[src]) == 0 {
				t.Errorf("%s: no %s advisories: %v", name, src, out)
			}
		}
		if name == "jdk" {
			for _, a := range out[SrcOpenJDK] {
				for _, af := range a.Affected {
					if af.Package.Name == "temurin-25" {
						t.Errorf("jdk: package not renamed: %+v", af.Package)
					}
				}
			}
		}
	}

	for name, c := range map[string]struct {
		p    store.Product
		t    Target
		none bool
	}{
		"pypi":      {store.Product{ID: "litellm", Kind: "pypi"}, target("litellm", store.RoleSelf, nil, litellmPkg), false},
		"boot":      {store.Product{ID: "spring", Kind: "maven-boot"}, target("spring-boot", store.RoleSelf, nil, tomcatPkg), false},
		"managed":   {store.Product{ID: "spring", Kind: "maven-boot"}, target("tomcat", store.RoleManaged, nil, tomcatPkg), true},
		"jdk":       {store.Product{ID: "java", Kind: "jdk"}, target("java", store.RoleSelf, nil, jdkPkg), false},
		"php":       {store.Product{ID: "php", Kind: "php"}, target("php", store.RoleSelf, nil, php), false},
		"packagist": {store.Product{ID: "moodle", Kind: "packagist"}, target("moodle", store.RoleSelf, nil, moodle), false},
		"wp core":   {store.Product{ID: "wp", Kind: "wordpress"}, target("wp", store.RoleSelf, nil, wpCore), false},
		"wp plugin": {store.Product{ID: "wp", Kind: "wordpress"}, target("elementor", store.RolePlugin, nil, elementor), false},
		"unknown":   {store.Product{ID: "x", Kind: "other"}, target("x", store.RoleSelf, nil, php), true},
		"no pkg":    {store.Product{ID: "x", Kind: "pypi"}, target("x", store.RoleSelf, nil), true},
	} {
		rs, err := s.Releases(ctx, c.p, c.t)
		if err != nil || c.none != (len(rs) == 0) {
			t.Errorf("releases %s = %d, %v", name, len(rs), err)
		}
	}
	if _, err := s.Releases(ctx, store.Product{Kind: "jdk"}, target("j", store.RoleSelf, nil,
		source.PackageRef{Ecosystem: "JDK", Name: "temurin"})); err == nil {
		t.Error("jdk release without a major: no error")
	}

	for kind, want := range map[string]bool{"maven-boot": true, "jdk": true, "php": true, "wordpress": true, "pypi": false} {
		cs, err := s.Cycles(ctx, store.Product{ID: kind, Kind: kind})
		if err != nil || want != (len(cs) > 0) {
			t.Errorf("cycles %s = %d, %v", kind, len(cs), err)
		}
	}
	// moodle was remembered from the calls above.
	if cs, err := s.Cycles(ctx, store.Product{ID: "moodle", Kind: "packagist"}); err != nil || len(cs) == 0 {
		t.Errorf("moodle cycles = %d, %v", len(cs), err)
	}
	if cs, err := s.Cycles(ctx, store.Product{ID: "other", Kind: "packagist"}); err != nil || len(cs) != 0 {
		t.Errorf("other packagist cycles = %d, %v", len(cs), err)
	}

	vs, err := s.BootVersions(ctx, "3.4.0", []Target{
		target("spring-boot", store.RoleSelf, nil, source.PackageRef{Ecosystem: "Maven", Name: "org.springframework.boot:spring-boot"}),
		target("spring-framework", store.RoleManaged, nil, source.PackageRef{Ecosystem: "Maven", Name: "org.springframework:spring-core"}),
		target("tomcat", store.RoleManaged, nil, tomcatPkg),
		target("unknown", store.RoleManaged, nil, source.PackageRef{Ecosystem: "Maven", Name: "x:y"}),
	})
	if err != nil || vs["spring-boot"] != "3.4.0" || vs["spring-framework"] == "" || vs["tomcat"] == "" || len(vs) != 3 {
		t.Errorf("boot versions = %v, %v", vs, err)
	}
	if _, err := s.BootVersions(ctx, "", nil); err == nil {
		t.Error("empty boot version: no error")
	}

	if kev, err := s.KEV(ctx); err != nil || len(kev) == 0 {
		t.Errorf("kev = %d, %v", len(kev), err)
	}
	if ep, err := s.EPSS(ctx, []string{"CVE-2026-42208"}); err != nil || len(ep) == 0 {
		t.Errorf("epss = %v, %v", ep, err)
	}
	if nu, err := s.Nuclei(ctx); err != nil || len(nu) == 0 {
		t.Errorf("nuclei = %d, %v", len(nu), err)
	}
	if r, ok, err := s.RedHat(ctx, "CVE-2021-44228"); err != nil || !ok || r.Severity == source.SeverityNone {
		t.Errorf("redhat = %+v %v %v", r, ok, err)
	}
}

func TestRealSourcesGoReleases(t *testing.T) {
	var (
		mu    sync.Mutex
		paths []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/@v/list") {
			_, _ = w.Write([]byte("v3.8.0\nv3.7.9\n"))
			return
		}
		_, _ = w.Write([]byte(`{"Version":"v3.8.0","Time":"2026-11-23T10:52:13Z"}`))
	}))
	defer srv.Close()
	cfg := realConfig(srv.URL)
	cfg.GoProxyURL = srv.URL + "/goproxy"
	s := NewSources(nil, cfg)
	traefik := source.PackageRef{Ecosystem: "Go", Name: "github.com/traefik/traefik/v3"}
	rs, err := s.Releases(ctx, store.Product{ID: "traefik", Kind: "go"}, target("traefik", store.RoleSelf, nil, traefik))
	if err != nil || len(rs) != 2 || rs[1].Version != "3.8.0" {
		t.Fatalf("releases = %+v, %v", rs, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) == 0 || paths[0] != "/goproxy/github.com/traefik/traefik/v3/@v/list" {
		t.Errorf("paths = %v", paths)
	}
}

func TestRealSourcesGoCycles(t *testing.T) {
	var (
		mu    sync.Mutex
		paths []string
	)
	body, err := os.ReadFile(filepath.Join("..", "source", "release", "testdata", "eol-php.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if r.URL.Path != "/eol/api/traefik.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	s := NewSources(nil, realConfig(srv.URL))
	cs, err := s.Cycles(ctx, store.Product{ID: "traefik", Kind: "go", EOL: "traefik"})
	if err != nil || len(cs) == 0 {
		t.Fatalf("cycles = %v, %v", cs, err)
	}
	cs, err = s.Cycles(ctx, store.Product{ID: "other", Kind: "go"})
	if err != nil || cs == nil || len(cs) != 0 {
		t.Errorf("cycles without a slug = %#v, %v; want an empty non-nil slice", cs, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"/eol/api/traefik.json"}; !slices.Equal(paths, want) {
		t.Errorf("paths = %v, want %v", paths, want)
	}
}

// githubAdvisory is a repository security advisory with one vulnerability, shaped like GitHub's answer.
func githubAdvisory(id, eco, name, vulnerable, patched string) string {
	return fmt.Sprintf(`{"ghsa_id":%q,"cve_id":null,"html_url":"https://github.com/x/y/security/advisories/%s",
	"summary":"s","description":"d","severity":"high","identifiers":[{"type":"GHSA","value":%q}],
	"published_at":"2026-10-01T00:00:00Z","updated_at":"2026-10-02T00:00:00Z","withdrawn_at":null,
	"vulnerabilities":[{"package":{"ecosystem":%q,"name":%q},"vulnerable_version_range":%q,"patched_versions":%q}],
	"cvss_severities":{"cvss_v3":null},"cwe_ids":[]}`, id, id, id, eco, name, vulnerable, patched)
}

// A github product asks only the repo's advisories and releases. The advisory shapes are recorded from the live
// API (Sonarr: empty ecosystem, four-field versions; Bazarr: "other", betas, a hand-written "v" and an operator in
// patched_versions).
func TestRealSourcesGitHub(t *testing.T) {
	var (
		mu    sync.Mutex
		paths []string
	)
	advisories := map[string]string{
		"Sonarr/Sonarr": "[" + githubAdvisory("GHSA-sonarr-0001", "", "Sonarr", ">= 4.0, < 4.0.17.2950", "4.0.17.2950") + "," +
			githubAdvisory("GHSA-sonarr-0002", "", "Sonarr", "< 4.0.16.2942", "4.0.16.2942") + "]",
		"morpheus65535/bazarr": "[" + githubAdvisory("GHSA-bazarr-0001", "other", "bazarr", "<= 1.6.3-beta.10", "1.6.3-beta.11") +
			"," + githubAdvisory("GHSA-bazarr-0002", "other", "bazarr", "<= v1.6.3-beta.24", ">= v1.6.3-beta.25") + "]",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		switch {
		case r.URL.Path == "/gh/repos/Sonarr/Sonarr/releases":
			_, _ = w.Write([]byte(`[{"tag_name":"v4.0.17.2950","draft":false,"prerelease":false,` +
				`"published_at":"2026-10-01T00:00:00Z"},{"tag_name":"v5.0.0.3041","draft":false,"prerelease":true,` +
				`"published_at":"2026-11-01T00:00:00Z"}]`))
		case strings.HasSuffix(r.URL.Path, "/security-advisories"):
			repo := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/gh/repos/"), "/security-advisories")
			body, ok := advisories[repo]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(body))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s := NewSources(nil, realConfig(srv.URL))

	type verdicts struct{ affected, clean []string }
	for _, tc := range []struct {
		repo string
		want map[string]verdicts // by advisory id
	}{
		{"Sonarr/Sonarr", map[string]verdicts{
			"GHSA-sonarr-0001": {[]string{"4.0.16.2942", "4.0.0.100"}, []string{"4.0.17.2950", "3.0.10"}},
			"GHSA-sonarr-0002": {[]string{"4.0.15.2941", "3.0.10"}, []string{"4.0.16.2942", "4.0.17.2950"}},
		}},
		{"morpheus65535/bazarr", map[string]verdicts{
			"GHSA-bazarr-0001": {[]string{"1.6.2", "1.6.3-beta.10"}, []string{"1.6.3-beta.11", "1.6.3"}},
			"GHSA-bazarr-0002": {[]string{"1.6.2", "1.6.3-beta.24"}, []string{"1.6.3-beta.25", "1.6.3"}},
		}},
	} {
		pkg := source.PackageRef{Ecosystem: "GitHub", Name: strings.ToLower(tc.repo)}
		p := store.Product{ID: "x", Kind: string(watch.KindGitHub), Repo: tc.repo}
		out, err := s.Advisories(ctx, p, []Target{target("x", store.RoleSelf, nil, pkg)}, time.Time{})
		if err != nil {
			t.Fatalf("%s: %v", tc.repo, err)
		}
		if len(out) != 1 || len(out[SrcGHSA]) != 2 {
			t.Fatalf("%s: advisories = %v, want two from ghsa alone", tc.repo, out)
		}
		for _, a := range out[SrcGHSA] {
			want, ok := tc.want[a.ID]
			if !ok {
				t.Errorf("%s: unexpected advisory %s", tc.repo, a.ID)
				continue
			}
			for _, v := range want.affected {
				if verdict, _ := source.Match(a, pkg, v); verdict != source.AffectedYes {
					t.Errorf("%s %s: %v, want affected", a.ID, v, verdict)
				}
			}
			for _, v := range want.clean {
				if verdict, _ := source.Match(a, pkg, v); verdict != source.NotAffected {
					t.Errorf("%s %s: %v, want not affected", a.ID, v, verdict)
				}
			}
		}
	}
	// Bazarr's beta.10 range is closed by its patched version.
	bazarr := source.PackageRef{Ecosystem: "GitHub", Name: "morpheus65535/bazarr"}
	out, _ := s.Advisories(ctx, store.Product{ID: "b", Kind: "github", Repo: "morpheus65535/bazarr"},
		[]Target{target("b", store.RoleSelf, nil, bazarr)}, time.Time{})
	for _, a := range out[SrcGHSA] {
		if a.ID != "GHSA-bazarr-0001" {
			continue
		}
		if v, fixed := source.Match(a, bazarr, "1.6.2"); v != source.AffectedYes || fixed != "1.6.3-beta.11" {
			t.Errorf("bazarr 1.6.2 = %v %q, want affected, fixed in 1.6.3-beta.11", v, fixed)
		}
	}
	// Since set: NVD does not serve github products.
	if out, err := s.Advisories(ctx, store.Product{ID: "s", Kind: "github", Repo: "Sonarr/Sonarr"},
		[]Target{target("s", store.RoleSelf, nil, source.PackageRef{Ecosystem: "GitHub", Name: "sonarr/sonarr"})},
		time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)); err != nil || len(out) != 0 {
		t.Errorf("nvd pass = %v, %v; want nothing", out, err)
	}

	sonarr := source.PackageRef{Ecosystem: "GitHub", Name: "sonarr/sonarr"}
	rs, err := s.Releases(ctx, store.Product{ID: "sonarr", Kind: "github", Repo: "Sonarr/Sonarr"},
		target("sonarr", store.RoleSelf, nil, sonarr))
	if err != nil || len(rs) != 2 || rs[0].Version != "4.0.17.2950" || rs[1].Version != "5.0.0.3041" || !rs[1].Prerelease {
		t.Errorf("releases = %+v, %v", rs, err)
	}
	if _, err := s.Releases(ctx, store.Product{ID: "gone", Kind: "github", Repo: "Sonarr/Gone"},
		target("gone", store.RoleSelf, nil, sonarr)); err == nil || !strings.Contains(err.Error(), "Sonarr/Gone") ||
		strings.Contains(err.Error(), "ghp_secret") {
		t.Errorf("missing repo = %v, want an error naming the repo without the token", err)
	}

	cs, err := s.Cycles(ctx, store.Product{ID: "sonarr", Kind: "github"})
	if err != nil || cs == nil || len(cs) != 0 {
		t.Errorf("cycles without a slug = %#v, %v; want an empty non-nil slice", cs, err)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, p := range paths {
		if !strings.HasPrefix(p, "/gh/") {
			t.Errorf("request to %s, want GitHub alone", p)
		}
	}
}

// nvdRecord is an NVD 2.0 cve object, shaped like a recorded answer, with one vulnerable cpeMatch below endExcl.
func nvdRecord(id, criteria, endExcl string) string {
	return fmt.Sprintf(`{"cve":{"id":%q,"sourceIdentifier":"f5sirtsecurity@f5.com","published":"2026-10-01T15:15:10.000",
	"lastModified":"2026-11-20T18:00:00.000","vulnStatus":"Analyzed","cveTags":[],
	"descriptions":[{"lang":"en","value":"A vulnerability exists in the NGINX ngx_http_mp4_module."}],
	"metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1",
	"vectorString":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":8.1,"baseSeverity":"HIGH"}}]},
	"weaknesses":[{"source":"nvd@nist.gov","type":"Primary","description":[{"lang":"en","value":"CWE-787"}]}],
	"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,
	"criteria":%q,"versionStartIncluding":"1.1.3","versionEndExcluding":%q,"matchCriteriaId":"X"}]}]}]}}`,
		id, criteria, endExcl)
}

// A github product with CPEs asks NVD once per CPE, in turn, and a CVE several CPEs return is one advisory.
func TestRealSourcesGitHubNVD(t *testing.T) {
	var (
		mu   sync.Mutex
		cpes []string
	)
	answers := map[string][]string{
		"cpe:2.3:a:f5:nginx": {
			nvdRecord("CVE-2026-1001", "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "1.31.9"),
			nvdRecord("CVE-2026-1002", "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "1.29.4"),
		},
		"cpe:2.3:a:f5:nginx_open_source": {
			nvdRecord("CVE-2026-1001", "cpe:2.3:a:f5:nginx_open_source:*:*:*:*:*:*:*:*", "1.31.9"),
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cpe := r.URL.Query().Get("virtualMatchString")
		mu.Lock()
		cpes = append(cpes, cpe)
		mu.Unlock()
		vs := answers[cpe]
		_, _ = fmt.Fprintf(w, `{"resultsPerPage":%d,"startIndex":0,"totalResults":%d,"format":"NVD_CVE",
			"version":"2.0","vulnerabilities":[%s]}`, len(vs), len(vs), strings.Join(vs, ","))
	}))
	defer srv.Close()
	s := NewSources(nil, realConfig(srv.URL))
	pkg := source.PackageRef{Ecosystem: "GitHub", Name: "nginx/nginx"}
	comps := []Target{target("nginx", store.RoleSelf, nil, pkg)}
	since := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)

	nginx := store.Product{ID: "nginx", Kind: "github", Repo: "nginx/nginx", CPEs: []string{"f5:nginx", "f5:nginx_open_source"}}
	out, err := s.Advisories(ctx, nginx, comps, since)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if want := []string{"cpe:2.3:a:f5:nginx", "cpe:2.3:a:f5:nginx_open_source"}; !slices.Equal(cpes, want) {
		t.Errorf("NVD asked for %v, want %v", cpes, want)
	}
	cpes = nil
	mu.Unlock()
	if len(out) != 1 || len(out[SrcNVD]) != 2 {
		t.Fatalf("advisories = %+v, want two from NVD alone", out)
	}
	var merged source.Advisory
	for _, a := range out[SrcNVD] {
		if a.ID == "CVE-2026-1001" {
			merged = a
		}
	}
	if len(merged.Affected) != 2 {
		t.Fatalf("CVE-2026-1001 = %+v, want the entries of both CPEs", merged)
	}
	if v, fixed := source.Match(merged, pkg, "1.31.8"); v != source.AffectedYes || fixed != "1.31.9" {
		t.Errorf("1.31.8 = %v %q, want affected, fixed in 1.31.9", v, fixed)
	}
	if v, _ := source.Match(merged, pkg, "1.31.9"); v != source.NotAffected {
		t.Errorf("1.31.9 = %v, want not affected", v)
	}

	// Without CPEs NVD is not asked, nor is it in the fast pass.
	for _, since := range []time.Time{since, {}} {
		out, err := s.Advisories(ctx, store.Product{ID: "nginx", Kind: "github"}, comps, since)
		if err != nil || len(out[SrcNVD]) != 0 {
			t.Errorf("without cpes (since %v) = %v, %v", since, out, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(cpes) != 0 {
		t.Errorf("NVD asked for %v without cpes", cpes)
	}
}

// A failing CPE fails the NVD source and ends the fetch: no further request spends the rate limit.
func TestRealSourcesGitHubNVDFailure(t *testing.T) {
	var calls int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	defer srv.Close()
	s := NewSources(nil, realConfig(srv.URL))
	pkg := source.PackageRef{Ecosystem: "GitHub", Name: "nginx/nginx"}
	_, err := s.Advisories(ctx, store.Product{ID: "nginx", Kind: "github", CPEs: []string{"f5:nginx", "f5:other"}},
		[]Target{target("nginx", store.RoleSelf, nil, pkg)}, time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC))
	var se *SourceErrors
	if !errors.As(err, &se) || se.Errs[SrcNVD] == nil || strings.Contains(err.Error(), "nvd-secret") {
		t.Errorf("err = %v, want the nvd source failed without the key", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Errorf("requests = %d, want 1", calls)
	}
}

func TestNeedsNVD(t *testing.T) {
	for _, tc := range []struct {
		p    store.Product
		want []string
	}{
		{store.Product{Kind: "jdk"}, []string{"cpe:2.3:a:oracle:jdk"}},
		{store.Product{Kind: "php"}, []string{"cpe:2.3:a:php:php"}},
		{store.Product{Kind: "github", CPEs: []string{"f5:nginx"}}, []string{"cpe:2.3:a:f5:nginx"}},
		{store.Product{Kind: "github"}, nil},
		{store.Product{Kind: "pypi", CPEs: []string{"a:b"}}, nil},
	} {
		if got := nvdCPEs(tc.p); !slices.Equal(got, tc.want) || needsNVD(tc.p) != (tc.want != nil) {
			t.Errorf("nvdCPEs(%+v) = %v, needsNVD %v; want %v", tc.p, got, needsNVD(tc.p), tc.want)
		}
	}
}

func TestRealSourcesGitHubCycles(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "source", "release", "testdata", "eol-php.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/eol/api/nginx.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	s := NewSources(nil, realConfig(srv.URL))
	if cs, err := s.Cycles(ctx, store.Product{ID: "nginx", Kind: "github", Repo: "nginx/nginx", EOL: "nginx"}); err != nil ||
		len(cs) == 0 {
		t.Errorf("cycles = %v, %v", cs, err)
	}
}

func TestRealSourcesFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer srv.Close()
	s := NewSources(source.NewClient(nil), realConfig(srv.URL))
	for _, p := range []store.Product{
		{ID: "java", Kind: "jdk"}, {ID: "wp", Kind: "wordpress"}, {ID: "php", Kind: "php"},
	} {
		comps := []Target{target(p.ID, store.RoleSelf, []string{"1.0"}, source.PackageRef{Ecosystem: "JDK", Name: "temurin-25"}),
			target("plug", store.RolePlugin, nil, source.PackageRef{Ecosystem: "WordPress-plugin", Name: "plug"})}
		_, err := s.Advisories(ctx, p, comps, time.Time{})
		var se *SourceErrors
		if !errors.As(err, &se) || len(se.Errs) == 0 {
			t.Errorf("%s: err = %v", p.ID, err)
			continue
		}
		if strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: credential in %q", p.ID, err)
		}
	}
	if _, err := s.KEV(ctx); err == nil {
		t.Error("kev: no error")
	}
	if _, err := s.Nuclei(ctx); err == nil {
		t.Error("nuclei: no error")
	}
	if _, err := s.EPSS(ctx, []string{"CVE-2026-1"}); err == nil {
		t.Error("epss: no error")
	}
	if _, _, err := s.RedHat(ctx, "CVE-2026-1"); err == nil {
		t.Error("redhat: no error")
	}
	if _, err := s.Cycles(ctx, store.Product{Kind: "php"}); err == nil {
		t.Error("cycles: no error")
	}
}

func TestScrub(t *testing.T) {
	s := NewSources(nil, SourceConfig{GitHubToken: "ghp_tok", NVDKey: "nvdkey"}).(*realSources)
	if err := s.scrub(errors.New("bad ghp_tok and nvdkey")); err.Error() != "bad [redacted] and [redacted]" {
		t.Errorf("scrub = %q", err)
	}
	plain := errors.New("plain")
	if got := s.scrub(plain); !errors.Is(got, plain) || s.scrub(nil) != nil {
		t.Error("scrub changed a clean error")
	}
}

// An OpenJDK page from before the risk-matrix format is skipped with one warning; only when no page parses does the
// source fail.
func TestOpenJDKOldPages(t *testing.T) {
	good, err := os.ReadFile(filepath.Join("..", "source", "openjdk", "testdata", "openjdk-advisory-2026-11-17.html"))
	if err != nil {
		t.Fatal(err)
	}
	goodOK := true
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/groups/vulnerability/advisories/":
			_, _ = w.Write([]byte(`<a href="2026-11-17/">2026-11-17</a> <a href="2020-01-14/">2020-01-14</a>`))
		case "/groups/vulnerability/advisories/2026-11-17":
			if goodOK {
				_, _ = w.Write(good)
				return
			}
			_, _ = w.Write([]byte(`<html><p>maintenance</p></html>`))
		case "/groups/vulnerability/advisories/2020-01-14":
			_, _ = w.Write([]byte(`<html><table><tr><td>CVE-2020-2583</td></tr></table></html>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	var logs strings.Builder
	cfg := SourceConfig{OpenJDKURL: srv.URL, Log: slog.New(slog.NewTextHandler(&logs, nil))}
	s := NewSources(nil, cfg)
	p := store.Product{ID: "java", Kind: "jdk"}
	comps := []Target{target("java", store.RoleSelf, nil, jdkPkg)}

	for range 2 {
		out, err := s.Advisories(ctx, p, comps, time.Time{})
		if err != nil || len(out[SrcOpenJDK]) == 0 {
			t.Fatalf("advisories = %d, err %v", len(out[SrcOpenJDK]), err)
		}
	}
	if n := strings.Count(logs.String(), "date=2020-01-14"); n != 1 || strings.Count(logs.String(), "level=WARN") != 1 {
		t.Errorf("warnings about the old page = %d:\n%s", n, logs.String())
	}

	mu.Lock()
	goodOK = false
	mu.Unlock()
	_, err = s.Advisories(ctx, p, comps, time.Time{})
	var se *SourceErrors
	if !errors.As(err, &se) || se.Errs[SrcOpenJDK] == nil {
		t.Errorf("no page parses: err = %v", err)
	}
}

// A page that cannot be fetched is no old format: the openjdk source fails for the pass.
func TestOpenJDKFetchErrorFailsTheSource(t *testing.T) {
	good, err := os.ReadFile(filepath.Join("..", "source", "openjdk", "testdata", "openjdk-advisory-2026-11-17.html"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/groups/vulnerability/advisories/":
			_, _ = w.Write([]byte(`<a href="2026-11-17/">2026-11-17</a> <a href="2026-10-21/">2026-10-21</a>`))
		case "/groups/vulnerability/advisories/2026-11-17":
			_, _ = w.Write(good)
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	var logs strings.Builder
	s := NewSources(nil, SourceConfig{OpenJDKURL: srv.URL, Log: slog.New(slog.NewTextHandler(&logs, nil))})
	_, err = s.Advisories(ctx, store.Product{ID: "java", Kind: "jdk"},
		[]Target{target("java", store.RoleSelf, nil, jdkPkg)}, time.Time{})
	var se *SourceErrors
	if !errors.As(err, &se) || se.Errs[SrcOpenJDK] == nil || !strings.Contains(se.Errs[SrcOpenJDK].Error(), "502") {
		t.Errorf("err = %v, want the openjdk source failed with the 502", err)
	}
	if strings.Contains(logs.String(), "skipped") {
		t.Errorf("a fetch error was skipped as an old page:\n%s", logs.String())
	}
}

// A repository advisory stored before other majors' entries were skipped carries the v7/v8 ranges under the v9
// package; the next fetch replaces them, and the finding they held open resolves.
func TestRepoAdvisoryReplacesStaleMajors(t *testing.T) {
	gotenberg := watch.Product{ID: "gotenberg", Name: "Gotenberg", Kind: watch.KindGo,
		Package: "github.com/gotenberg/gotenberg/v9", Repo: "gotenberg/gotenberg", Running: []string{"9.12.0"}}
	v9 := source.PackageRef{Ecosystem: "Go", Name: "github.com/gotenberg/gotenberg/v9"}
	e := newEnv(t, gotenberg)
	const id = "GHSA-2M5G-G83X-JQP7"
	// The record as the old code stored it: the id as GitHub writes it, all three majors' ranges under v9.
	stale := source.Advisory{Source: "ghsa", ID: "GHSA-2m5g-g83x-jqp7", Summary: "chromium", Severity: source.SeverityHigh,
		Affected: []source.Affected{{Package: v9, Ranges: []vercmp.Range{
			{Introduced: "9.0.0", LastAffected: "9.9.1", Fixed: "9.9.2"},
			{Introduced: "8.0.0", LastAffected: "8.40.0"},
			{Introduced: "7.0.0"},
		}}}}
	e.src.add("gotenberg", SrcGHSA, stale)
	e.scan(t)
	if f := one(t, e.findings(t, store.FindingQuery{})); f.VulnID != id || f.Version != "9.12.0" {
		t.Fatalf("finding = %+v", f)
	}

	body := `[{"ghsa_id":"GHSA-2m5g-g83x-jqp7","summary":"chromium","severity":"high","vulnerabilities":[
	  {"package":{"ecosystem":"go","name":"github.com/gotenberg/gotenberg/v9"},"vulnerable_version_range":">= 9.0.0, <= 9.9.1","patched_versions":"9.9.2"},
	  {"package":{"ecosystem":"go","name":"github.com/gotenberg/gotenberg/v8"},"vulnerable_version_range":">= 8.0.0, <= 8.40.0","patched_versions":null},
	  {"package":{"ecosystem":"go","name":"github.com/gotenberg/gotenberg/v7"},"vulnerable_version_range":">= 7.0.0","patched_versions":null}]}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
	t.Cleanup(srv.Close)
	fresh, err := ghsa.Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}.Repo(ctx, gotenberg.Repo, v9)
	if err != nil {
		t.Fatal(err)
	}
	e.src.mu.Lock()
	e.src.advs["gotenberg"][SrcGHSA] = fresh
	e.src.mu.Unlock()
	e.run(t, e.p.PassFast)

	recs, err := e.st.Records(ctx, id)
	want := []vercmp.Range{{Introduced: "9.0.0", LastAffected: "9.9.1", Fixed: "9.9.2"}}
	if err != nil || len(recs) != 1 || len(recs[0].Affected) != 1 || !slices.Equal(recs[0].Affected[0].Ranges, want) {
		t.Fatalf("records = %+v, %v", recs, err)
	}
	if open := e.findings(t, store.FindingQuery{}); len(open) != 0 {
		t.Errorf("open findings = %+v", open)
	}
	resolved := e.activity(t, "finding-resolved")
	if len(resolved) != 1 || !strings.Contains(resolved[0].Text, id+" no longer affects") {
		t.Errorf("resolved activity = %+v", resolved)
	}
}
