package poll

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/source/signal"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
	"github.com/trick77/radar/internal/watch"
)

var ctx = context.Background()

// fake is a Sources answering from maps.
type fake struct {
	mu       sync.Mutex
	advs     map[string]map[string][]source.Advisory // product → source → advisories (fast pass)
	nvd      map[string][]source.Advisory            // product → NVD advisories
	nvdSince map[string]time.Time
	advErr   map[string]error            // source → error
	plainErr error                       // an Advisories error that names no source
	releases map[string][]source.Release // "product/component"
	relErr   error
	cycles   map[string][]source.Cycle
	cycleErr error
	boot     map[string]map[string]string // boot version → component → version
	bootErr  error
	kev      map[string]signal.KEVEntry
	kevErr   error
	epss     map[string]signal.EPSSScore
	epssErr  error
	nuclei   map[string]string
	nucErr   error
	redhat   map[string]signal.RedHatRating
	rhErr    error
	rhCalls  []string
}

func newFake() *fake {
	return &fake{
		advs: map[string]map[string][]source.Advisory{}, nvd: map[string][]source.Advisory{},
		nvdSince: map[string]time.Time{}, advErr: map[string]error{}, releases: map[string][]source.Release{},
		cycles: map[string][]source.Cycle{}, boot: map[string]map[string]string{}, kev: map[string]signal.KEVEntry{},
		epss: map[string]signal.EPSSScore{}, nuclei: map[string]string{}, redhat: map[string]signal.RedHatRating{},
	}
}

func (f *fake) add(product, src string, as ...source.Advisory) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.advs[product] == nil {
		f.advs[product] = map[string][]source.Advisory{}
	}
	f.advs[product][src] = append(f.advs[product][src], as...)
}

func (f *fake) Advisories(_ context.Context, p store.Product, _ []Target, since time.Time) (map[string][]source.Advisory, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string][]source.Advisory{}
	if !since.IsZero() {
		f.nvdSince[p.ID] = since
		out[SrcNVD] = f.nvd[p.ID]
		if err := f.advErr[SrcNVD]; err != nil {
			return out, &SourceErrors{Errs: map[string]error{SrcNVD: err}}
		}
		return out, nil
	}
	if f.plainErr != nil {
		return nil, f.plainErr
	}
	errs := map[string]error{}
	for src, as := range f.advs[p.ID] {
		out[src] = as
	}
	for src, err := range f.advErr {
		if src != SrcNVD {
			errs[src] = err
		}
	}
	if len(errs) > 0 {
		return out, &SourceErrors{Errs: errs}
	}
	return out, nil
}

func (f *fake) Releases(_ context.Context, p store.Product, t Target) ([]source.Release, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.relErr != nil {
		return nil, f.relErr
	}
	return f.releases[p.ID+"/"+t.Component.Name], nil
}

func (f *fake) Cycles(_ context.Context, p store.Product) ([]source.Cycle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cycles[p.ID], f.cycleErr
}

func (f *fake) BootVersions(_ context.Context, v string, _ []Target) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.bootErr != nil {
		return nil, f.bootErr
	}
	return f.boot[v], nil
}

func (f *fake) KEV(context.Context) (map[string]signal.KEVEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.kev, f.kevErr
}

func (f *fake) EPSS(_ context.Context, _ []string) (map[string]signal.EPSSScore, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.epss, f.epssErr
}

func (f *fake) Nuclei(context.Context) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.nuclei, f.nucErr
}

func (f *fake) RedHat(_ context.Context, cve string) (signal.RedHatRating, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rhCalls = append(f.rhCalls, cve)
	if f.rhErr != nil {
		return signal.RedHatRating{}, false, f.rhErr
	}
	r, ok := f.redhat[cve]
	return r, ok, nil
}

// clock is a settable time.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type env struct {
	st      *store.Store
	src     *fake
	clk     *clock
	p       *Poller
	changes atomic.Int32
}

func newEnv(t *testing.T, products ...watch.Product) *env {
	t.Helper()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e := &env{st: st, src: newFake(), clk: &clock{t: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}}
	e.sync(t, products...)
	e.p = New(Options{Store: st, Sources: e.src, Now: e.clk.Now, OnChange: func() { e.changes.Add(1) }})
	return e
}

func (e *env) sync(t *testing.T, products ...watch.Product) {
	t.Helper()
	if err := e.st.SyncWatchlist(ctx, watch.Watchlist{Products: products}, e.clk.Now()); err != nil {
		t.Fatal(err)
	}
}

func (e *env) run(t *testing.T, pass func(context.Context) error) {
	t.Helper()
	e.clk.add(time.Minute)
	if err := pass(ctx); err != nil {
		t.Fatal(err)
	}
}

// scan runs the first complete scan, as Run starts: fast, slow, daily.
func (e *env) scan(t *testing.T) {
	t.Helper()
	e.run(t, e.p.PassFast)
	e.run(t, e.p.PassSlow)
	e.run(t, e.p.PassDaily)
}

func (e *env) findings(t *testing.T, q store.FindingQuery) []store.Finding {
	t.Helper()
	fs, err := e.st.Findings(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func (e *env) activity(t *testing.T, kind string) []store.Activity {
	t.Helper()
	all, err := e.st.RecentActivity(ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Activity
	for _, a := range all {
		if a.Kind == kind {
			out = append(out, a)
		}
	}
	return out
}

func (e *env) product(t *testing.T, id string) store.Product {
	t.Helper()
	ps, err := e.st.Products(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("no product %s", id)
	return store.Product{}
}

func (e *env) signal(t *testing.T, vuln string) store.Signal {
	t.Helper()
	sg, err := e.st.Signal(ctx, vuln)
	if err != nil {
		t.Fatal(err)
	}
	return sg
}

func (e *env) state(t *testing.T, src string) store.SourceState {
	t.Helper()
	st, err := e.st.SourceState(ctx, src)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func one(t *testing.T, fs []store.Finding) store.Finding {
	t.Helper()
	if len(fs) != 1 {
		t.Fatalf("findings = %+v, want one", fs)
	}
	return fs[0]
}

var (
	javaProduct = watch.Product{ID: "java", Name: "Java 25", Kind: watch.KindJDK, Major: 25, Distribution: "temurin",
		Running: []string{"25.0.5"}}
	litellmProduct = watch.Product{ID: "litellm", Name: "LiteLLM", Kind: watch.KindPyPI, Package: "litellm",
		Repo: "BerriAI/litellm", Running: []string{"1.82.0"}}
	bootProduct = watch.Product{ID: "spring", Name: "Spring Boot", Kind: watch.KindMavenBoot,
		Components: watch.DefaultBootComponents(), Running: []string{"3.4.0"}}
	jdkPkg     = source.PackageRef{Ecosystem: "JDK", Name: "temurin-25"}
	litellmPkg = source.PackageRef{Ecosystem: "PyPI", Name: "litellm"}
	tomcatPkg  = source.PackageRef{Ecosystem: "Maven", Name: "org.apache.tomcat.embed:tomcat-embed-core"}
)

// openjdkAdvisory is an advisory as the openjdk adapter builds it.
func openjdkAdvisory(id string, score float64, lastAffected string) source.Advisory {
	return source.Advisory{
		Source: "openjdk", ID: id, Summary: "OpenJDK Hotspot", URL: "https://openjdk.org/groups/vulnerability/advisories/2026-10-21",
		CVSSScore: score, Severity: source.SeverityFromScore(score),
		Affected: []source.Affected{{Package: jdkPkg, Ranges: []vercmp.Range{{Introduced: "25", LastAffected: lastAffected}}}},
	}
}

// pypiAdvisory is an OSV-shaped advisory on litellm.
func pypiAdvisory(src, id string, aliases []string, sev source.Severity, r vercmp.Range) source.Advisory {
	return source.Advisory{
		Source: src, ID: id, Aliases: aliases, Summary: id, Severity: sev,
		Affected: []source.Affected{{Package: litellmPkg, Ranges: []vercmp.Range{r}}},
	}
}

func hasTrigger(f store.Finding, tr string) bool { return slices.Contains(f.Triggers, tr) }

// Regression 1: Java 25 with an OpenJDK advisory, Red Hat and EPSS raising its level, then an update resolving it.
func TestJava(t *testing.T) {
	e := newEnv(t, javaProduct)
	e.src.add("java", SrcOpenJDK, openjdkAdvisory("CVE-2026-114938", 8.1, "25.0.5.0.3"))
	e.scan(t)

	f := one(t, e.findings(t, store.FindingQuery{ProductID: "java"}))
	if f.VulnID != "CVE-2026-114938" || f.Verdict != store.VerdictAffected || f.Level != store.LevelSoon ||
		!slices.Equal(f.Triggers, []string{"high"}) || f.Version != "25.0.5" || f.Component != "java" {
		t.Fatalf("finding = %+v", f)
	}

	e.src.redhat["CVE-2026-114938"] = signal.RedHatRating{Severity: source.SeverityCritical, Score: 9.1}
	e.run(t, e.p.PassDaily)
	f = one(t, e.findings(t, store.FindingQuery{ProductID: "java"}))
	if f.Level != store.LevelNow || !slices.Equal(f.Triggers, []string{"critical"}) {
		t.Fatalf("after red hat: %+v", f)
	}
	if ups := e.activity(t, "level-up"); len(ups) != 1 || ups[0].VulnID != "CVE-2026-114938" {
		t.Fatalf("level-up activity = %+v", ups)
	}
	if sg := e.signal(t, "CVE-2026-114938"); sg.RedHatSeverity != source.SeverityCritical || sg.RedHatChecked.IsZero() {
		t.Errorf("signal = %+v", sg)
	}

	e.src.epss["CVE-2026-114938"] = signal.EPSSScore{Score: 0.725, Percentile: 0.99, Date: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	e.run(t, e.p.PassDaily)
	f = one(t, e.findings(t, store.FindingQuery{ProductID: "java"}))
	if !hasTrigger(f, "epss") || !hasTrigger(f, "critical") {
		t.Fatalf("after epss: %+v", f)
	}

	upd := javaProduct
	upd.Running = []string{"25.0.5.1"}
	e.sync(t, upd)
	e.run(t, e.p.PassFast)
	if open := e.findings(t, store.FindingQuery{ProductID: "java"}); len(open) != 0 {
		t.Fatalf("open after update = %+v", open)
	}
	if res := e.activity(t, "finding-resolved"); len(res) != 1 {
		t.Errorf("resolved activity = %+v", res)
	}
}

// Regression 2: one LiteLLM vuln from OSV and GitHub records, merged under its CVE; KEV adds a trigger.
func TestLiteLLM(t *testing.T) {
	e := newEnv(t, litellmProduct)
	e.src.add("litellm", SrcOSV, pypiAdvisory("osv", "GHSA-r75f-5x8p-qvmc", nil, source.SeverityCritical,
		vercmp.Range{Introduced: "1.81.16", Fixed: "1.83.7"}))
	e.src.add("litellm", SrcGHSA, pypiAdvisory("ghsa", "GHSA-r75f-5x8p-qvmc", []string{"CVE-2026-42208"},
		source.SeverityCritical, vercmp.Range{Introduced: "1.81.16", Fixed: "1.83.7"}))
	e.scan(t)

	ids, err := e.st.VulnIDs(ctx)
	if err != nil || !slices.Equal(ids, []string{"CVE-2026-42208"}) {
		t.Fatalf("vulns = %v %v", ids, err)
	}
	f := one(t, e.findings(t, store.FindingQuery{}))
	if f.VulnID != "CVE-2026-42208" || f.Level != store.LevelNow || f.FixedIn != "1.83.7" || !f.Baseline {
		t.Fatalf("finding = %+v", f)
	}

	e.src.kev["CVE-2026-42208"] = signal.KEVEntry{CVE: "CVE-2026-42208", Added: time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)}
	e.run(t, e.p.PassSlow)
	f = one(t, e.findings(t, store.FindingQuery{}))
	if !slices.Equal(f.Triggers, []string{"kev", "critical"}) {
		t.Fatalf("triggers = %v", f.Triggers)
	}
	if kev := e.activity(t, "kev"); len(kev) != 1 {
		t.Errorf("kev activity = %+v", kev)
	}
	// The flag is set once: a second pass writes no new activity.
	e.run(t, e.p.PassSlow)
	if kev := e.activity(t, "kev"); len(kev) != 1 {
		t.Errorf("kev activity after second pass = %+v", kev)
	}
}

// Regression 3: Spring Boot components are judged at the versions the BOM gives.
func TestSpringBoot(t *testing.T) {
	e := newEnv(t, bootProduct)
	e.src.boot["3.4.0"] = map[string]string{"spring-boot": "3.4.0", "spring-framework": "6.2.0", "tomcat": "10.1.33"}
	tomcat := func(id, fixed string) source.Advisory {
		return source.Advisory{Source: "osv", ID: id, Severity: source.SeverityHigh,
			Affected: []source.Affected{{Package: tomcatPkg, Ranges: []vercmp.Range{{Introduced: "10.1.0", Fixed: fixed}}}}}
	}
	e.src.add("spring", SrcOSV, tomcat("CVE-2025-24813", "10.1.35"), tomcat("CVE-2024-50379", "10.1.30"))
	e.run(t, e.p.PassFast)

	f := one(t, e.findings(t, store.FindingQuery{}))
	if f.VulnID != "CVE-2025-24813" || f.Component != "tomcat" || f.Version != "10.1.33" || f.Running != "3.4.0" ||
		f.FixedIn != "10.1.35" {
		t.Fatalf("finding = %+v", f)
	}
	cvs, err := e.st.ComponentVersions(ctx, "spring")
	if err != nil || len(cvs) != 3 {
		t.Errorf("component versions = %+v %v", cvs, err)
	}
}

// Regression 4: the first complete scan is the baseline; a vuln of a later pass is news.
func TestBaseline(t *testing.T) {
	p := litellmProduct
	p.Repo = ""
	e := newEnv(t, p)
	e.src.add("litellm", SrcOSV, pypiAdvisory("osv", "CVE-2026-1", nil, source.SeverityMedium,
		vercmp.Range{Introduced: "1.0", Fixed: "2.0"}))
	e.run(t, e.p.PassFast)
	if e.product(t, "litellm").BaselineAt != nil {
		t.Fatal("baseline set before the signal feeds ran")
	}
	e.run(t, e.p.PassSlow)
	e.run(t, e.p.PassDaily)
	f := one(t, e.findings(t, store.FindingQuery{}))
	if !f.Baseline || f.Level != store.LevelWatch || len(f.Triggers) != 0 {
		t.Fatalf("first finding = %+v", f)
	}
	if n := e.activity(t, "finding-new"); len(n) != 0 {
		t.Fatalf("finding-new on baseline = %+v", n)
	}
	if e.product(t, "litellm").BaselineAt == nil {
		t.Fatal("baseline not set")
	}

	e.src.add("litellm", SrcOSV, pypiAdvisory("osv", "CVE-2026-2", nil, source.SeverityHigh,
		vercmp.Range{Introduced: "1.0", Fixed: "2.0"}))
	e.run(t, e.p.PassFast)
	f = one(t, e.findings(t, store.FindingQuery{VulnID: "CVE-2026-2"}))
	if f.Baseline {
		t.Errorf("second finding = %+v", f)
	}
	if n := e.activity(t, "finding-new"); len(n) != 1 || n[0].VulnID != "CVE-2026-2" || n[0].ProductID != "litellm" {
		t.Errorf("finding-new = %+v", n)
	}
	if e.changes.Load() < 2 {
		t.Errorf("OnChange calls = %d", e.changes.Load())
	}
}

// Regression 5: a failing source does not stop the others; its failure is recorded once per streak.
func TestSourceFailure(t *testing.T) {
	e := newEnv(t, litellmProduct)
	e.src.add("litellm", SrcOSV, pypiAdvisory("osv", "CVE-2026-1", nil, source.SeverityHigh,
		vercmp.Range{Introduced: "1.0", Fixed: "2.0"}))
	e.src.advErr[SrcGHSA] = errors.New("ghsa: BerriAI/litellm: status 502")
	e.run(t, e.p.PassFast)

	one(t, e.findings(t, store.FindingQuery{}))
	if st := e.state(t, SrcGHSA); st.LastErr == nil || st.ErrText != "ghsa: BerriAI/litellm: status 502" || st.LastOK != nil {
		t.Errorf("ghsa state = %+v", st)
	}
	if st := e.state(t, SrcOSV); st.LastOK == nil || st.LastErr != nil {
		t.Errorf("osv state = %+v", st)
	}
	if errs := e.activity(t, "source-error"); len(errs) != 1 {
		t.Fatalf("source-error activity = %+v", errs)
	}
	if e.product(t, "litellm").BaselineAt != nil {
		t.Fatal("baseline set despite a failed source")
	}
	if !e.findings(t, store.FindingQuery{})[0].Baseline {
		t.Error("finding before the baseline is not marked baseline")
	}

	e.run(t, e.p.PassFast) // same streak
	if errs := e.activity(t, "source-error"); len(errs) != 1 {
		t.Fatalf("source-error activity in one streak = %+v", errs)
	}

	delete(e.src.advErr, SrcGHSA)
	e.src.add("litellm", SrcGHSA) // answers, with no advisories
	e.scan(t)
	if e.product(t, "litellm").BaselineAt == nil {
		t.Fatal("baseline not set after recovery")
	}
	if st := e.state(t, SrcGHSA); st.LastOK == nil || st.ErrText != "" {
		t.Errorf("ghsa state after recovery = %+v", st)
	}

	e.src.advErr[SrcGHSA] = errors.New("again")
	e.run(t, e.p.PassFast)
	if errs := e.activity(t, "source-error"); len(errs) != 2 {
		t.Errorf("source-error activity after a new streak = %+v", errs)
	}
}

func TestRun(t *testing.T) {
	p := litellmProduct
	p.Repo = ""
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.SyncWatchlist(ctx, watch.Watchlist{Products: []watch.Product{p}}, time.Unix(1_700_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	src := newFake()
	src.add("litellm", SrcOSV, pypiAdvisory("osv", "CVE-2026-1", nil, source.SeverityHigh,
		vercmp.Range{Introduced: "1.0", Fixed: "2.0"}))
	var passes atomic.Int32
	poller := New(Options{Store: st, Sources: src, Fast: 5 * time.Millisecond, Slow: 7 * time.Millisecond,
		Daily: 11 * time.Millisecond, OnChange: func() { passes.Add(1) }})
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- poller.Run(rctx) }()
	deadline := time.After(5 * time.Second)
	for {
		fs, err := st.Findings(ctx, store.FindingQuery{})
		if err != nil {
			t.Fatal(err)
		}
		if len(fs) == 1 && passes.Load() > 4 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("no finding after Run: %+v, %d changes", fs, passes.Load())
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run = %v", err)
	}
	// An ended context runs no pass.
	poller.logged(rctx, "fast", func(context.Context) error { t.Error("pass ran"); return nil })
}

func TestPassErrorIsLogged(t *testing.T) {
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	p := New(Options{Store: st, Sources: newFake()})
	_ = st.Close()
	for _, pass := range []func(context.Context) error{p.PassFast, p.PassSlow, p.PassDaily} {
		if err := pass(ctx); err == nil {
			t.Error("pass on a closed store succeeded")
		}
	}
	p.logged(ctx, "fast", p.PassFast) // logs, does not panic
	if p.o.Fast != DefaultFast || p.o.Slow != DefaultSlow || p.o.Daily != DefaultDaily {
		t.Errorf("defaults = %v %v %v", p.o.Fast, p.o.Slow, p.o.Daily)
	}
}

func TestReleaseSource(t *testing.T) {
	for kind, want := range map[watch.Kind]string{
		watch.KindPyPI: "pypi", watch.KindMavenBoot: "maven", watch.KindJDK: "adoptium", watch.KindPHP: "php.net",
		watch.KindPackagist: "packagist", watch.KindWordPress: "wordpress.org", "other": "releases",
	} {
		if got := releaseSource(string(kind)); got != want {
			t.Errorf("releaseSource(%s) = %s, want %s", kind, got, want)
		}
	}
}

// A fresh database stays quiet through its first complete scan, although KEV, nuclei, EPSS and Red Hat all report
// hits: no news activity, findings marked baseline, and the alerter queues one summary per product and no
// per-finding alert.
func TestFreshInstallIsQuiet(t *testing.T) {
	lite := litellmProduct
	lite.Repo = ""
	e := newEnv(t, lite, javaProduct)
	e.withAlerter(t)
	e.src.add("litellm", SrcOSV, pypiAdvisory("osv", "GHSA-r75f-5x8p-qvmc", []string{"CVE-2026-42208"},
		source.SeverityHigh, vercmp.Range{Introduced: "1.81.16", Fixed: "1.83.7"}))
	e.src.add("java", SrcOpenJDK, openjdkAdvisory("CVE-2026-114938", 8.1, "25.0.5.0.3"))
	e.src.releases["litellm/litellm"] = []source.Release{{Version: "1.82.0"}, {Version: "1.83.7"}}
	e.src.kev["CVE-2026-42208"] = signal.KEVEntry{CVE: "CVE-2026-42208", Added: time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)}
	e.src.nuclei["CVE-2026-42208"] = "http/cves/2026/CVE-2026-42208.yaml"
	e.src.epss["CVE-2026-114938"] = signal.EPSSScore{Score: 0.725, Percentile: 0.99}
	e.src.redhat["CVE-2026-114938"] = signal.RedHatRating{Severity: source.SeverityCritical, Score: 9.1}

	// No alert before a product is baselined.
	e.run(t, e.p.PassFast)
	e.run(t, e.p.PassSlow)
	pending, err := e.st.PendingAlerts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Errorf("alerts before the first complete scan = %+v", pending)
	}
	e.run(t, e.p.PassDaily)

	for _, id := range []string{"litellm", "java"} {
		if e.product(t, id).BaselineAt == nil {
			t.Fatalf("%s not baselined after the first complete scan", id)
		}
	}
	for _, kind := range []string{"finding-new", "level-up", "kev", "exploit", "release"} {
		if a := e.activity(t, kind); len(a) != 0 {
			t.Errorf("%s activity on a fresh install = %+v", kind, a)
		}
	}
	fs := e.findings(t, store.FindingQuery{})
	if len(fs) != 2 {
		t.Fatalf("findings = %+v", fs)
	}
	for _, f := range fs {
		if !f.Baseline || f.Level != store.LevelNow {
			t.Errorf("finding = %+v", f)
		}
	}

	e.run(t, e.p.PassSlow) // a later pass with the same signals stays quiet too
	if pending, err = e.st.PendingAlerts(ctx); err != nil {
		t.Fatal(err)
	}
	summaries := map[string]int{}
	for _, a := range pending {
		if a.FindingID != 0 || !strings.HasPrefix(a.Dedup, "baseline:") {
			t.Errorf("alert other than a baseline summary = %+v", a)
			continue
		}
		summaries[a.ProductID]++
	}
	if want := map[string]int{"litellm": 1, "java": 1}; !maps.Equal(summaries, want) {
		t.Errorf("summary alerts = %v, want %v", summaries, want)
	}
}

// The fix of a finding is itself hit by another advisory: the finding counts it, points to the next clean release
// once one is stored, and the window around the running version is checked; none of it is news.
func TestUpgradeTargetHitByAnotherAdvisory(t *testing.T) {
	p := litellmProduct
	p.Repo = ""
	e := newEnv(t, p)
	e.src.add("litellm", SrcOSV,
		pypiAdvisory("osv", "CVE-2026-1", nil, source.SeverityHigh, vercmp.Range{Introduced: "1.80.0", Fixed: "1.83.7"}),
		pypiAdvisory("osv", "CVE-2026-2", nil, source.SeverityHigh, vercmp.Range{Introduced: "1.83.0", Fixed: "1.83.9"}))
	e.src.releases["litellm/litellm"] = []source.Release{{Version: "1.82.0"}, {Version: "1.83.7"}, {Version: "1.83.8"}}
	e.scan(t)
	f := one(t, e.findings(t, store.FindingQuery{}))
	if f.VulnID != "CVE-2026-1" || f.FixedIn != "1.83.7" || f.FixKnown == nil || *f.FixKnown != 1 || f.CleanIn != "" {
		t.Fatalf("finding = %+v", f)
	}

	e.src.releases["litellm/litellm"] = append(e.src.releases["litellm/litellm"], source.Release{Version: "1.83.9"},
		source.Release{Version: "1.84.0"})
	e.run(t, e.p.PassFast)
	f = one(t, e.findings(t, store.FindingQuery{}))
	if f.FixedIn != "1.83.7" || f.FixKnown == nil || *f.FixKnown != 1 || f.CleanIn != "1.83.9" {
		t.Errorf("finding after the clean release = %+v", f)
	}
	for _, kind := range []string{"finding-new", "level-up"} {
		if a := e.activity(t, kind); len(a) != 0 {
			t.Errorf("%s activity = %+v", kind, a)
		}
	}
	checks, err := e.st.ReleaseChecks(ctx, "litellm")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, c := range checks {
		got[c.Version] = c.Affected
	}
	want := map[string][]string{"1.82.0": {"CVE-2026-1"}, "1.83.9": nil, "1.84.0": nil}
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("release checks = %+v", checks)
	}
}

// A managed library's fix is checked, but no clean version is searched: the Boot release decides what gets
// installed.
func TestManagedFixIsCheckedNotSearched(t *testing.T) {
	e := newEnv(t, bootProduct)
	e.src.boot["3.4.0"] = map[string]string{"spring-boot": "3.4.0", "tomcat": "10.1.33"}
	tomcat := func(id, introduced, fixed string) source.Advisory {
		return source.Advisory{Source: "osv", ID: id, Severity: source.SeverityHigh, Affected: []source.Affected{
			{Package: tomcatPkg, Ranges: []vercmp.Range{{Introduced: introduced, Fixed: fixed}}}}}
	}
	e.src.add("spring", SrcOSV, tomcat("CVE-2025-24813", "10.1.0", "10.1.35"),
		tomcat("CVE-2025-31650", "10.1.34", "10.1.40"))
	e.src.releases["spring/tomcat"] = []source.Release{{Version: "10.1.35"}, {Version: "10.1.40"}}
	e.run(t, e.p.PassFast)
	f := one(t, e.findings(t, store.FindingQuery{}))
	if f.Component != "tomcat" || f.FixedIn != "10.1.35" || f.FixKnown == nil || *f.FixKnown != 1 || f.CleanIn != "" {
		t.Errorf("finding = %+v", f)
	}
}
