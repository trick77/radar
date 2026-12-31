package poll

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/source/osv"
	"github.com/trick77/radar/internal/source/repofile"
	"github.com/trick77/radar/internal/source/signal"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/store/storetest"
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
	kev      map[string]signal.KEVEntry
	kevErr   error
	epss     map[string]signal.EPSSScore
	nuclei   map[string]string
	redhat   map[string]signal.RedHatRating
	rhErr    error
	rhCalls  []string
	// core answers WordPress core per version (running and window, of a self target) when set; coreErr fails a
	// version, coreAsked lists the versions asked.
	core      map[string][]source.Advisory
	coreErr   map[string]error
	coreAsked []string
	// images answers ImageVersions per product id (watchlist registry) through the real tag rule.
	images map[string]*tagLister
	// content answers InspectImage per digest, inspectErr fails one; inspected lists the digests asked with their
	// arch ("digest arch").
	content    map[string]ImageContent
	inspectErr map[string]error
	inspected  []string
	// latest and latestErr answer LatestImage.
	latest    string
	latestErr error
	// npm answers NPMPackages per "repo@revision", npmNoUI says no ui section, npmErr fails one; npmAsked lists them.
	npm      map[string][]repofile.Package
	npmNoUI  map[string]bool
	npmErr   map[string]error
	npmAsked []string
	// bundled is what OSV knows of bundled packages: BundledAdvisories returns each one naming a queried package
	// (narrowed to the queried ones); batchErr fails the batch, batches lists the queries of every call.
	bundled  []source.Advisory
	batchErr error
	batches  [][]osv.Query
	// texts answers CVEText per CVE, textErr fails one; textAsked lists the CVEs asked.
	texts     map[string]CVEText
	textErr   map[string]error
	textAsked []string
}

func (f *fake) CVEText(_ context.Context, cve string) (CVEText, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.textAsked = append(f.textAsked, cve)
	text, ok := f.texts[cve]
	return text, ok, f.textErr[cve]
}

func (f *fake) LatestImage(context.Context, string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.latest, f.latestErr
}

func (f *fake) InspectImage(_ context.Context, repository, digest, arch string) (ImageContent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inspected = append(f.inspected, digest+" "+arch)
	if err := f.inspectErr[digest]; err != nil {
		return ImageContent{}, err
	}
	c, ok := f.content[digest]
	if !ok {
		return ImageContent{}, errors.New("registry " + repository + ": manifest " + digest + ": status 404")
	}
	return c, nil
}

func (f *fake) NPMPackages(_ context.Context, repo, revision string) ([]repofile.Package, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := repo + "@" + revision
	f.npmAsked = append(f.npmAsked, key)
	if err := f.npmErr[key]; err != nil {
		return nil, false, err
	}
	if f.npmNoUI[key] {
		return nil, false, nil
	}
	return f.npm[key], true, nil
}

func (f *fake) BundledAdvisories(_ context.Context, qs []osv.Query, _ map[string]KnownRecord) ([]source.Advisory,
	error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.batches = append(f.batches, slices.Clone(qs))
	if f.batchErr != nil {
		return nil, f.batchErr
	}
	asked := map[source.PackageRef]bool{}
	for _, q := range qs {
		asked[q.Package] = true
	}
	var out []source.Advisory
	for _, a := range f.bundled {
		var affs []source.Affected
		for _, af := range a.Affected {
			if asked[af.Package] {
				affs = append(affs, af)
			}
		}
		if len(affs) > 0 {
			a.Affected = affs
			out = append(out, a)
		}
	}
	return out, nil
}

// tagLister is an ImageLister over a fixed tag list, ordered and de-duplicated as the registry client does.
type tagLister struct {
	tags  []string
	found bool
}

func (l *tagLister) Versions(_ context.Context, _ string, valid func(string) (string, bool),
	less func(a, b string) bool) ([]string, bool, error) {
	if !l.found {
		return nil, false, nil
	}
	var out []string
	for _, tag := range l.tags {
		if v, ok := valid(tag); ok && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		if less(a, b) {
			return 1
		}
		if less(b, a) {
			return -1
		}
		return 0
	})
	return out, true, nil
}

func (f *fake) ImageVersions(ctx context.Context, p store.Product, sc vercmp.Scheme) ([]string, bool, error) {
	f.mu.Lock()
	l := f.images[p.ID]
	f.mu.Unlock()
	if l == nil {
		return nil, false, nil
	}
	vs, err := listImageVersions(ctx, l, "ghcr.io/x/"+p.ID, sc)
	return vs, true, err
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

func (f *fake) Advisories(_ context.Context, p store.Product, comps []Target, since time.Time) (map[string][]source.Advisory, error) {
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
	window, running := map[string]error{}, map[string]error{}
	for _, t := range comps {
		if f.core == nil || t.Component.Role != store.RoleSelf {
			continue
		}
		out[SrcWPVuln] = slices.Clone(out[SrcWPVuln])
		for _, v := range slices.Concat(t.Running, t.Window) {
			f.coreAsked = append(f.coreAsked, v)
			err := f.coreErr[v]
			switch {
			case err != nil && slices.Contains(t.Running, v):
				errs[SrcWPVuln], running[v] = err, err
			case err != nil:
				window[v] = err
			default:
				out[SrcWPVuln] = append(out[SrcWPVuln], f.core[v]...)
			}
		}
	}
	if len(errs) > 0 || len(window) > 0 {
		return out, &SourceErrors{Errs: errs, Window: window, Running: running}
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
	return f.epss, nil
}

func (f *fake) Nuclei(context.Context) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.nuclei, nil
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
	st := storetest.Open(t)
	e := &env{st: st, src: newFake(), clk: &clock{t: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}}
	e.sync(t, products...)
	e.p = New(Options{Store: st, Sources: e.src, Now: e.clk.Now, OnChange: func() { e.changes.Add(1) }})
	return e
}

// sync makes products the watchlist and their Running the versions in use: the sync seeds only new products, a known
// one gets its versions set as the UI does.
func (e *env) sync(t *testing.T, products ...watch.Product) {
	t.Helper()
	ignored, err := e.st.SyncWatchlist(ctx, watch.Watchlist{Products: products}, e.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	set := func(id, from, to string) {
		t.Helper()
		if _, err := e.st.SetManualRunning(ctx, id, from, to, e.clk.Now()); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range products {
		if !slices.Contains(ignored, p.ID) {
			continue
		}
		have, err := e.st.Running(ctx, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range p.Running {
			set(p.ID, "", v)
		}
		for _, rv := range have {
			if rv.Source == store.SourceManual && !slices.Contains(p.Running, rv.Version) {
				set(p.ID, rv.Version, "")
			}
		}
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
	st := storetest.Open(t)
	if _, err := st.SyncWatchlist(ctx, watch.Watchlist{Products: []watch.Product{p}}, time.Unix(1_700_000_000, 0)); err != nil {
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
	var fs []store.Finding
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("findings last read: %+v, %d changes", fs, passes.Load())
		}
	})
	waittest.For(t, "one finding and more than 4 changes", func() bool {
		var err error
		if fs, err = st.Findings(ctx, store.FindingQuery{}); err != nil {
			t.Fatal(err)
		}
		return len(fs) == 1 && passes.Load() > 4
	})
	cancel()
	if err := waittest.Recv(t, "Run returning", done); err != nil {
		t.Errorf("Run = %v", err)
	}
	// An ended context runs no pass.
	poller.logged(rctx, "fast", func(context.Context) error { t.Error("pass ran"); return nil })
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
	want := map[string][]string{"1.82.0": {"CVE-2026-1"}, "1.83.7": {"CVE-2026-2"}, "1.83.8": {"CVE-2026-2"},
		"1.83.9": nil, "1.84.0": nil}
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("release checks = %+v", checks)
	}
}

// Two records of one vuln disagree on its end: one fixes it in 1.83.7, the other has it last affect 1.83.8. The
// lower bound is the fix, and the vuln itself does not count as a known vulnerability of its own fix.
func TestFixNotHitByItsOwnVuln(t *testing.T) {
	e := newEnv(t, litellmProduct)
	e.src.add("litellm", SrcOSV,
		pypiAdvisory("osv", "CVE-2026-1", nil, source.SeverityHigh, vercmp.Range{Introduced: "1.80.0", Fixed: "1.83.7"}))
	e.src.add("litellm", SrcGHSA, pypiAdvisory("ghsa", "GHSA-aaaa-bbbb-cccc", []string{"CVE-2026-1"},
		source.SeverityHigh, vercmp.Range{Introduced: "1.80.0", LastAffected: "1.83.8"}))
	e.src.releases["litellm/litellm"] = []source.Release{{Version: "1.82.0"}, {Version: "1.83.7"}, {Version: "1.83.9"}}
	e.scan(t)
	f := one(t, e.findings(t, store.FindingQuery{}))
	if f.VulnID != "CVE-2026-1" || f.FixedIn != "1.83.7" || f.FixKnown == nil || *f.FixKnown != 0 ||
		f.CleanIn != f.FixedIn {
		t.Errorf("finding = %+v", f)
	}
}

var wpCorePkg = source.PackageRef{Ecosystem: "WordPress", Name: "core"}

// wpCoreAdvisory is an advisory as WPVulnerability's core endpoint answers for version v.
func wpCoreAdvisory(id, v string) source.Advisory {
	return source.Advisory{Source: "wpvuln", ID: id, Summary: id, Severity: source.SeverityMedium,
		Affected: []source.Affected{{Package: wpCorePkg, Versions: []string{v}}}}
}

// wpChecks maps each stored release check of product wp to its completeness and affected ids.
func (e *env) wpChecks(t *testing.T) (map[string]bool, map[string][]string) {
	t.Helper()
	checks, err := e.st.ReleaseChecks(ctx, "wp")
	if err != nil {
		t.Fatal(err)
	}
	complete, affected := map[string]bool{}, map[string][]string{}
	for _, c := range checks {
		complete[c.Version], affected[c.Version] = c.Complete, c.Affected
	}
	return complete, affected
}

// asked returns and clears the core versions the fake was asked.
func (f *fake) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.coreAsked
	f.coreAsked = nil
	return out
}

// newWordPressEnv is a WordPress product running 7.1.5 with releases 7.1.4 to 7.1.6: S affects 7.1.4 and 7.1.5,
// N only 7.1.4.
func newWordPressEnv(t *testing.T) *env {
	t.Helper()
	wp := watch.Product{ID: "wp", Name: "WordPress", Kind: watch.KindWordPress, Running: []string{"7.1.5"}}
	e := newEnv(t, wp)
	e.src.releases["wp/wp"] = []source.Release{{Version: "7.1.4"}, {Version: "7.1.5"}, {Version: "7.1.6"}}
	e.src.core = map[string][]source.Advisory{
		"7.1.4": {wpCoreAdvisory("S", "7.1.4"), wpCoreAdvisory("N", "7.1.4")},
		"7.1.5": {wpCoreAdvisory("S", "7.1.5")},
	}
	e.src.coreErr = map[string]error{}
	return e
}

// The versions checked around a running WordPress version are fetched from WPVulnerability too, from the pass
// after the one that checked them first, then at most once a day.
func TestWordPressWindowFetch(t *testing.T) {
	e := newWordPressEnv(t)
	all := map[string]bool{"7.1.4": true, "7.1.5": true, "7.1.6": true}
	wantAffected := map[string][]string{"7.1.4": {"N", "S"}, "7.1.5": {"S"}, "7.1.6": nil}

	e.run(t, e.p.PassFast)
	if got := e.src.asked(); !slices.Equal(got, []string{"7.1.5"}) {
		t.Errorf("first pass asked %v", got)
	}
	if complete, _ := e.wpChecks(t); !maps.Equal(complete, map[string]bool{"7.1.4": false, "7.1.5": true, "7.1.6": false}) {
		t.Errorf("first pass complete = %v", complete)
	}

	e.run(t, e.p.PassFast)
	if got := e.src.asked(); !slices.Equal(got, []string{"7.1.5", "7.1.4", "7.1.6"}) {
		t.Errorf("second pass asked %v", got)
	}
	complete, affected := e.wpChecks(t)
	if !maps.Equal(complete, all) || !maps.EqualFunc(affected, wantAffected, slices.Equal) {
		t.Errorf("second pass = %v, %v", complete, affected)
	}

	// A day later the window is asked again; a failed fetch of the running version keeps that version's ids from its
	// last fetch.
	e.clk.add(wpRefetch)
	e.src.coreErr["7.1.5"] = errors.New("down")
	e.run(t, e.p.PassFast)
	if got := e.src.asked(); !slices.Equal(got, []string{"7.1.5", "7.1.4", "7.1.6"}) {
		t.Errorf("pass a day later asked %v", got)
	}
	complete, affected = e.wpChecks(t)
	if !maps.Equal(complete, all) || !maps.EqualFunc(affected, wantAffected, slices.Equal) {
		t.Errorf("pass a day later = %v, %v", complete, affected)
	}
}

// A failed fetch of one window version leaves its row incomplete and fails neither the pass nor the source.
func TestWordPressWindowFetchFails(t *testing.T) {
	e := newWordPressEnv(t)
	e.src.coreErr["7.1.6"] = errors.New("timeout")
	e.run(t, e.p.PassFast)
	e.run(t, e.p.PassFast)
	e.run(t, e.p.PassSlow)
	complete, _ := e.wpChecks(t)
	if !maps.Equal(complete, map[string]bool{"7.1.4": true, "7.1.5": true, "7.1.6": false}) {
		t.Errorf("complete = %v", complete)
	}
	if st := e.state(t, SrcWPVuln); st.LastOK == nil || st.LastErr != nil {
		t.Errorf("wpvuln state = %+v", st)
	}
	if !e.p.fastOK["wp"] {
		t.Error("window failure failed the product's fast fetch")
	}
}

// The real Sources asks WPVulnerability for the window versions too and reports their failures apart, and names
// the running versions whose fetch failed.
func TestRealSourcesWindow(t *testing.T) {
	srv := fixtureServer(t)
	s := NewSources(nil, realConfig(srv.URL))
	wp := store.Product{ID: "wp", Kind: "wordpress"}
	self := target("wp", store.RoleSelf, []string{"7.1.4"}, wpCorePkg)
	one, err := s.Advisories(ctx, wp, []Target{self}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	self.Window = []string{"7.1.3"}
	two, err := s.Advisories(ctx, wp, []Target{self}, time.Time{})
	if err != nil || len(two[SrcWPVuln]) != 2*len(one[SrcWPVuln]) {
		t.Errorf("with window: %d advisories (%d without), %v", len(two[SrcWPVuln]), len(one[SrcWPVuln]), err)
	}

	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer down.Close()
	s = NewSources(nil, realConfig(down.URL))
	_, err = s.Advisories(ctx, wp, []Target{self}, time.Time{})
	var se *SourceErrors
	if !errors.As(err, &se) || len(se.Errs) != 2 || se.Errs[SrcGHSA] == nil || se.Errs[SrcWPVuln] == nil ||
		se.Window["7.1.3"] == nil || len(se.Running) != 1 || se.Running["7.1.4"] == nil ||
		!strings.Contains(err.Error(), "; wpvuln 7.1.3: ") || strings.Contains(err.Error(), "secret") {
		t.Errorf("err = %v", err)
	}
}

// counting is a fake that counts the fast advisory fetches (one per fast pass and product) and the cycle fetches
// (one per daily pass and product).
type counting struct {
	*fake
	fast, daily atomic.Int32
	// hold, when set, blocks every fast advisory fetch until it is closed.
	hold chan struct{}
	// started holds when each fast advisory fetch began.
	mu      sync.Mutex
	started []time.Time
}

func (c *counting) Advisories(ctx context.Context, p store.Product, t []Target, since time.Time) (map[string][]source.Advisory, error) {
	if since.IsZero() {
		c.mu.Lock()
		c.started = append(c.started, time.Now())
		c.mu.Unlock()
		c.fast.Add(1)
		if c.hold != nil {
			select {
			case <-c.hold:
			case <-ctx.Done():
			}
		}
	}
	return c.fake.Advisories(ctx, p, t, since)
}

func (c *counting) start(i int) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.started[i]
}

func (c *counting) Cycles(ctx context.Context, p store.Product) ([]source.Cycle, error) {
	c.daily.Add(1)
	return c.fake.Cycles(ctx, p)
}

// kickEnv runs a poller over one product with intervals that never tick in a test.
func kickEnv(t *testing.T, floor time.Duration) (*Poller, *counting, func()) {
	t.Helper()
	e := newEnv(t, litellmProduct)
	src := &counting{fake: e.src}
	p := New(Options{Store: e.st, Sources: src, Now: e.clk.Now, Fast: time.Hour, Slow: time.Hour, Daily: time.Hour,
		KickFloor: floor})
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- p.Run(rctx) }()
	waittest.For(t, "the first scan", func() bool { return src.daily.Load() == 1 })
	return p, src, func() {
		cancel()
		if err := waittest.Recv(t, "Run returning", done); err != nil {
			t.Errorf("Run = %v", err)
		}
	}
}

// A plain kick runs a fast pass, a full kick all passes.
func TestKick(t *testing.T) {
	p, src, stop := kickEnv(t, time.Nanosecond)
	defer stop()
	p.Kick(false)
	waittest.For(t, "a kicked fast pass", func() bool { return src.fast.Load() >= 2 })
	p.Kick(true)
	waittest.For(t, "a kicked full scan", func() bool { return src.daily.Load() >= 2 })
	if f, d := src.fast.Load(), src.daily.Load(); f != 3 || d != 2 {
		t.Errorf("fast %d, daily %d after a fast and a full kick, want 3, 2", f, d)
	}
}

func TestKick_floorDefers(t *testing.T) {
	const floor = 200 * time.Millisecond
	p, src, stop := kickEnv(t, floor)
	defer stop()
	src.hold = make(chan struct{})
	p.Kick(false)
	waittest.For(t, "the first kicked pass", func() bool { return src.fast.Load() == 2 })
	// The pass is held, so these are all queued before the floor begins at its end.
	p.Kick(false)
	p.Kick(true) // full sticks to the deferred pass
	p.Kick(false)
	released := time.Now() // no later than the pass ends
	close(src.hold)
	waittest.For(t, "the deferred pass", func() bool { return src.daily.Load() == 2 })
	if gap := src.start(2).Sub(released); gap < floor {
		t.Errorf("deferred pass began %v after the first was released, want at least %v", gap, floor)
	}
	time.Sleep(floor + 100*time.Millisecond) // another deferred pass would run in it
	if f, d := src.fast.Load(), src.daily.Load(); f != 3 || d != 2 {
		t.Errorf("fast %d, daily %d, want three kicks inside the floor served by one deferred full scan", f, d)
	}
}

func TestKick_beforeRunDoesNotBlock(t *testing.T) {
	e := newEnv(t, litellmProduct)
	p := New(Options{Store: e.st, Sources: e.src})
	done := make(chan struct{})
	go func() {
		for range 5 {
			p.Kick(true)
		}
		close(done)
	}()
	waittest.Done(t, "Kick returning without Run", done)
}
