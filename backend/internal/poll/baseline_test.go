package poll

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/trick77/toolkit/notify"

	"github.com/trick77/radar/internal/alert"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/source/signal"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
	"github.com/trick77/radar/internal/watch"
)

// holdSender is a channel that never delivers: planned alerts stay pending for the test to read.
type holdSender struct{}

func (holdSender) SendMessage(notify.Message) error { return errors.New("held") }

// withAlerter plans (and keeps) alerts after every pass.
func (e *env) withAlerter(t *testing.T) {
	t.Helper()
	a := alert.New(alert.Options{Store: e.st, Sender: holdSender{}, Now: e.clk.Now})
	e.p.o.AfterPass = func(ctx context.Context) {
		if err := a.Run(ctx); err != nil {
			t.Error(err)
		}
	}
}

func (e *env) pending(t *testing.T) []store.Alert {
	t.Helper()
	as, err := e.st.PendingAlerts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return as
}

// A product added to a running install waits for a slow and a daily pass after its first ingest: the signal states
// of earlier runs do not count, so its old findings do not arrive one by one as KEV, EPSS and Red Hat are applied.
func TestProductAddedLaterWaitsForItsOwnSignalPasses(t *testing.T) {
	lite := litellmProduct
	lite.Repo = ""
	e := newEnv(t, lite)
	e.withAlerter(t)
	e.scan(t)
	if e.product(t, "litellm").BaselineAt == nil {
		t.Fatal("litellm not baselined")
	}

	e.sync(t, lite, javaProduct)
	e.src.add("java", SrcOpenJDK, openjdkAdvisory("CVE-2026-114938", 8.1, "25.0.5.0.3"))
	e.src.redhat["CVE-2026-114938"] = signal.RedHatRating{Severity: source.SeverityCritical, Score: 9.1}
	e.run(t, e.p.PassFast)
	if e.product(t, "java").BaselineAt != nil {
		t.Fatal("java baselined on its first fast pass")
	}
	e.run(t, e.p.PassSlow)
	if e.product(t, "java").BaselineAt != nil {
		t.Fatal("java baselined before a daily pass ran after its ingest")
	}
	e.run(t, e.p.PassDaily)
	if e.product(t, "java").BaselineAt == nil {
		t.Fatal("java not baselined after slow and daily")
	}
	for _, kind := range []string{"finding-new", "level-up"} {
		if a := e.activity(t, kind); len(a) != 0 {
			t.Errorf("%s activity = %+v", kind, a)
		}
	}
	for _, a := range e.pending(t) {
		if a.FindingID != 0 {
			t.Errorf("per-finding alert = %+v", a)
		}
	}
}

// A changed running version keeps what the finding was told: the successor inherits baseline, first_seen, alerts and
// mute; no activity, no new alert.
func TestRunningVersionChangeKeepsAlertsAndMute(t *testing.T) {
	lite := litellmProduct
	lite.Repo = ""
	e := newEnv(t, lite)
	e.withAlerter(t)
	e.scan(t)
	e.src.add("litellm", SrcOSV, pypiAdvisory("osv", "CVE-2026-5", nil, source.SeverityCritical,
		vercmp.Range{Introduced: "1.0", Fixed: "2.0"}))
	e.run(t, e.p.PassFast)
	old := one(t, e.findings(t, store.FindingQuery{}))
	if old.Baseline {
		t.Fatalf("finding after the baseline = %+v", old)
	}
	if as, _ := e.st.AlertsFor(ctx, old.ID); len(as) != 1 {
		t.Fatalf("alerts = %+v, want the push", as)
	}
	if err := e.st.SetMute(ctx, store.Mute{FindingID: old.ID, MutedAt: e.clk.Now(), Level: old.Level,
		Note: "known"}); err != nil {
		t.Fatal(err)
	}
	pendingBefore := len(e.pending(t))
	newsBefore := len(e.activity(t, "finding-new"))

	upd := lite
	upd.Running = []string{"1.82.1"}
	e.sync(t, upd)
	e.run(t, e.p.PassFast)
	nu := one(t, e.findings(t, store.FindingQuery{}))
	if nu.ID == old.ID || nu.Running != "1.82.1" || !nu.FirstSeen.Equal(old.FirstSeen) || nu.Baseline {
		t.Fatalf("successor = %+v, old %+v", nu, old)
	}
	if m, ok, _ := e.st.Mute(ctx, nu.ID); !ok || m.Note != "known" {
		t.Errorf("mute = %+v, %v", m, ok)
	}
	as, _ := e.st.AlertsFor(ctx, nu.ID)
	if len(as) != 1 || !strings.HasPrefix(as[0].Dedup, "f") || !strings.HasSuffix(as[0].Dedup, ":critical") ||
		as[0].Dedup == "f"+itoa(old.ID)+":critical" {
		t.Errorf("successor alerts = %+v", as)
	}
	if n := len(e.activity(t, "finding-new")); n != newsBefore {
		t.Errorf("finding-new activity for an inherited finding")
	}
	if n := len(e.pending(t)); n != pendingBefore {
		t.Errorf("pending alerts %d → %d after the version change", pendingBefore, n)
	}
}

// A plugin added to a baselined product is summarised once; its findings do not push one by one.
func TestComponentAddedLaterIsSummarisedOnce(t *testing.T) {
	wp := watch.Product{ID: "wp", Name: "WordPress", Kind: watch.KindWordPress, Running: []string{"7.1.5"}}
	e := newEnv(t, wp)
	e.withAlerter(t)
	e.scan(t)
	if e.product(t, "wp").BaselineAt == nil {
		t.Fatal("wp not baselined")
	}

	wp.Plugins = []string{"elementor"}
	e.sync(t, wp)
	plugin := source.PackageRef{Ecosystem: "WordPress-plugin", Name: "elementor"}
	for _, id := range []string{"CVE-2026-7", "CVE-2026-8"} {
		e.src.add("wp", SrcWPVuln, source.Advisory{Source: "wpvuln", ID: id, Summary: id,
			Severity: source.SeverityCritical,
			Affected: []source.Affected{{Package: plugin, Ranges: []vercmp.Range{{Fixed: "3.30.0"}}}}})
	}
	e.src.releases["wp/elementor"] = []source.Release{{Version: "3.29.1"}}
	e.run(t, e.p.PassFast)
	if fs := e.findings(t, store.FindingQuery{}); len(fs) != 2 || !fs[0].Baseline || !fs[1].Baseline {
		t.Fatalf("plugin findings = %+v", fs)
	}
	// The product summary is pending since the first scan; only the plugin's alerts count here.
	pluginAlerts := func() []store.Alert {
		var out []store.Alert
		for _, a := range e.pending(t) {
			if a.FindingID != 0 || strings.HasPrefix(a.Dedup, "component:") {
				out = append(out, a)
			}
		}
		return out
	}
	if p := pluginAlerts(); len(p) != 0 {
		t.Fatalf("pending while the plugin waits for its baseline = %+v", p)
	}
	e.run(t, e.p.PassSlow)
	if p := pluginAlerts(); len(p) != 0 {
		t.Fatalf("pending before a daily pass after the plugin's ingest = %+v", p)
	}
	e.run(t, e.p.PassDaily)
	bs, err := e.st.ComponentBaselines(ctx, "wp")
	if err != nil || bs["elementor"].IsZero() {
		t.Fatalf("component baselines = %v, %v", bs, err)
	}
	pending := pluginAlerts()
	if len(pending) != 1 || !strings.HasPrefix(pending[0].Dedup, "component:wp:elementor:") {
		t.Fatalf("pending = %+v, want one component summary", pending)
	}
	e.run(t, e.p.PassDaily)
	if p := pluginAlerts(); len(p) != 1 {
		t.Errorf("pending after another pass = %+v, want the summary once", p)
	}
	for _, f := range e.findings(t, store.FindingQuery{}) {
		as, _ := e.st.AlertsFor(ctx, f.ID)
		if len(as) != 1 || !as[0].Covered {
			t.Errorf("%s alerts = %+v, want its trigger covered", f.VulnID, as)
		}
	}
	if a := e.activity(t, "finding-new"); len(a) != 0 {
		t.Errorf("finding-new for the new plugin = %+v", a)
	}

	// A later vuln of the plugin is news.
	e.src.add("wp", SrcWPVuln, source.Advisory{Source: "wpvuln", ID: "CVE-2026-9", Severity: source.SeverityCritical,
		Affected: []source.Affected{{Package: plugin, Ranges: []vercmp.Range{{Fixed: "3.30.0"}}}}})
	e.clk.add(time.Hour)
	e.run(t, e.p.PassFast)
	if a := e.activity(t, "finding-new"); len(a) != 1 {
		t.Errorf("finding-new after the plugin's baseline = %+v", a)
	}
}

// cpes added to a baselined github product backfill years of old CVEs: they are told in one component summary, not
// a push each; a CVE published after that is news again.
func TestNVDBackfillIsSummarisedOnce(t *testing.T) {
	nginx := watch.Product{ID: "nginx", Name: "nginx", Kind: watch.KindGitHub, Repo: "nginx/nginx",
		Running: []string{"1.31.8"}}
	e := newEnv(t, nginx)
	e.withAlerter(t)
	e.scan(t)
	if e.product(t, "nginx").BaselineAt == nil {
		t.Fatal("nginx not baselined")
	}
	pkg := source.PackageRef{Ecosystem: "GitHub", Name: "nginx/nginx"}
	old := func(id string) source.Advisory {
		return source.Advisory{Source: "nvd", ID: id, Summary: id, Severity: source.SeverityCritical,
			Affected: []source.Affected{{Package: pkg, Ranges: []vercmp.Range{{Fixed: "1.31.9"}}}}}
	}
	for i := range 5 {
		e.src.nvd["nginx"] = append(e.src.nvd["nginx"], old("CVE-2019-"+strconv.Itoa(1000+i)))
	}
	pushes := func() []store.Alert {
		var out []store.Alert
		for _, a := range e.pending(t) {
			if a.FindingID != 0 || strings.HasPrefix(a.Dedup, "component:") {
				out = append(out, a)
			}
		}
		return out
	}

	nginx.CPEs = []string{"f5:nginx"}
	e.sync(t, nginx)
	for range 2 {
		e.scan(t)
	}
	if fs := e.findings(t, store.FindingQuery{ProductID: "nginx"}); len(fs) != 5 {
		t.Fatalf("findings = %d, want the 5 backfilled", len(fs))
	}
	got := pushes()
	if len(got) != 1 || !strings.HasPrefix(got[0].Dedup, "component:nginx:nginx:") {
		t.Fatalf("pending = %+v, want one component summary", got)
	}
	if e.product(t, "nginx").NVDCPEs == nil {
		t.Error("backfill not marked")
	}

	// The next CVE is pushed on its own.
	e.src.nvd["nginx"] = append(e.src.nvd["nginx"], old("CVE-2026-2000"))
	e.clk.add(time.Hour)
	e.scan(t)
	if got := pushes(); len(got) != 2 {
		t.Errorf("pending after a new CVE = %d, want the summary and one push", len(got))
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// A plugin without a stored release at the product's baseline is not judged yet: it stays out of the baseline and,
// once judged, is summarised like a component added later instead of pushing each finding.
func TestComponentNotJudgedAtBaselineIsSummarisedLater(t *testing.T) {
	wp := watch.Product{ID: "wp", Name: "WordPress", Kind: watch.KindWordPress, Running: []string{"7.1.5"},
		Plugins: []string{"elementor"}}
	e := newEnv(t, wp)
	e.withAlerter(t)
	plugin := source.PackageRef{Ecosystem: "WordPress-plugin", Name: "elementor"}
	e.src.add("wp", SrcWPVuln, source.Advisory{Source: "wpvuln", ID: "CVE-2026-7", Severity: source.SeverityCritical,
		Affected: []source.Affected{{Package: plugin, Ranges: []vercmp.Range{{Fixed: "3.30.0"}}}}})
	e.scan(t)
	if e.product(t, "wp").BaselineAt == nil {
		t.Fatal("wp not baselined")
	}
	if bs, _ := e.st.ComponentBaselines(ctx, "wp"); len(bs) != 1 || bs["wp"].IsZero() {
		t.Fatalf("component baselines = %v, want only the judged core", bs)
	}

	e.src.releases["wp/elementor"] = []source.Release{{Version: "3.29.1"}}
	e.run(t, e.p.PassFast)
	f := one(t, e.findings(t, store.FindingQuery{}))
	if !f.Baseline {
		t.Fatalf("finding of the plugin judged after the baseline = %+v", f)
	}
	e.run(t, e.p.PassSlow)
	e.run(t, e.p.PassDaily)
	var summaries, pushes int
	for _, a := range e.pending(t) {
		switch {
		case a.FindingID != 0:
			pushes++
		case strings.HasPrefix(a.Dedup, "component:wp:elementor:"):
			summaries++
		}
	}
	if summaries != 1 || pushes != 0 {
		t.Errorf("component summaries %d, per-finding pushes %d; want 1, 0", summaries, pushes)
	}
}
