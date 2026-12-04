package httpapi

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/trick77/radar/internal/patch"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
)

func TestSupport(t *testing.T) {
	at := func(d time.Duration) store.Cycle { return store.Cycle{EOL: now.Add(d), EOLKnown: true} }
	for _, c := range []struct {
		name  string
		cycle store.Cycle
		ok    bool
		want  string
		eol   bool
	}{
		{"no cycle", store.Cycle{}, false, "unknown", false},
		{"no end date", store.Cycle{EOLKnown: true}, true, "supported", false},
		{"ended", at(-time.Hour), true, "eol", true},
		{"ends now", at(0), true, "eol", true},
		{"ends in 90 days", at(90 * 24 * time.Hour), true, "ending", true},
		{"ends in 91 days", at(91 * 24 * time.Hour), true, "supported", true},
	} {
		state, eol := support(c.cycle, c.ok, now)
		if state != c.want || (eol != nil) != c.eol {
			t.Errorf("%s: %q, %v; want %q, eol %v", c.name, state, str(eol), c.want, c.eol)
		}
	}
}

func TestTrend_weekBucketing(t *testing.T) {
	snaps := []store.Snapshot{
		{Day: "2026-09-13", ProductID: "a", Now: 9},            // the Sunday before the 12 weeks
		{Day: "2026-09-14", ProductID: "a", Now: 1},            // the first Monday of the 12 weeks
		{Day: "2026-11-23", ProductID: "a", Now: 5},            // Monday
		{Day: "2026-11-29", ProductID: "a", Now: 2, Soon: 1},   // Sunday, same week: wins for a
		{Day: "2026-11-24", ProductID: "b", Watch: 3},          // b's last day in that week
		{Day: "2026-11-30", ProductID: "a", Now: 1},            // the current week
		{Day: "bad", ProductID: "a", Now: 99},                  // unparsable, skipped
		{Day: "2026-12-02", ProductID: "b", Soon: 2, Watch: 1}, // today
		{Day: "2026-12-01", ProductID: "b", Soon: 7, Watch: 7}, // earlier than b's today
	}
	got := trend(snaps, now)
	want := []TrendPoint{
		{Week: "2026-09-14", Now: 1},
		{Week: "2026-11-23", Now: 2, Soon: 1, Watch: 3},
		{Week: "2026-11-30", Now: 1, Soon: 2, Watch: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("trend = %+v, want %+v", got, want)
	}
	if got := trend(nil, now); got == nil || len(got) != 0 {
		t.Errorf("empty trend = %#v, want []", got)
	}
	if from := trendFrom(time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)); from != "2026-09-14" {
		t.Errorf("trendFrom(Monday) = %s", from)
	}
	if m := monday(time.Date(2026, 12, 6, 23, 0, 0, 0, time.UTC)); m.Format(time.DateOnly) != "2026-11-30" {
		t.Errorf("monday(Sunday) = %s", m)
	}
}

func TestHealthy(t *testing.T) {
	early, late := now.Add(-time.Hour), now
	for _, c := range []struct {
		st   store.SourceState
		want bool
	}{
		{store.SourceState{}, true},
		{store.SourceState{LastOK: &late}, true},
		{store.SourceState{LastErr: &late}, false},
		{store.SourceState{LastOK: &early, LastErr: &late}, false},
		{store.SourceState{LastOK: &late, LastErr: &early}, true},
		{store.SourceState{LastOK: &late, LastErr: &late}, false},
	} {
		if got := healthy(c.st); got != c.want {
			t.Errorf("healthy(%+v) = %v", c.st, got)
		}
	}
}

func TestNewestFirst(t *testing.T) {
	got := newestFirst(vercmp.Dotted, []string{"8.1", "8.10", "x", "8.9", "a"})
	if want := []string{"8.10", "8.9", "8.1", "x", "a"}; !reflect.DeepEqual(got, want) {
		t.Errorf("newestFirst = %v, want %v", got, want)
	}
	for kind, want := range map[string]vercmp.Scheme{"pypi": vercmp.PEP440, "maven-boot": vercmp.Maven,
		"jdk": vercmp.JDK, "php": vercmp.Dotted, "wordpress": vercmp.Dotted, "go": vercmp.Dotted,
		"github": vercmp.Dotted} {
		if got := patch.Scheme(kind); got != want {
			t.Errorf("patch.Scheme(%s) = %s", kind, got)
		}
	}
}

func TestHighest(t *testing.T) {
	resolved := now
	fs := []store.Finding{
		{ID: 1, Level: store.LevelSoon, FirstSeen: now},
		{ID: 2, Level: store.LevelNow, FirstSeen: now.Add(-2 * time.Hour)},
		{ID: 3, Level: store.LevelNow, FirstSeen: now.Add(-time.Hour)},
		{ID: 4, Level: store.LevelNow, FirstSeen: now, ResolvedAt: &resolved},
	}
	// Without its product known, a finding's action is its level.
	r := &reader{byID: map[string]store.Product{}}
	if got, action, err := r.highest(fs); err != nil || got == nil || got.ID != 3 || action != store.LevelNow {
		t.Errorf("highest = %+v %q %v, want 3", got, action, err)
	}
	if got, _, err := r.highest(fs[3:]); err != nil || got != nil {
		t.Errorf("highest(resolved only) = %+v %v", got, err)
	}
	if lvl, triggers, err := r.vulnLevel(fs[3:]); err != nil || lvl != "clear" || triggers == nil ||
		len(triggers) != 0 {
		t.Errorf("vulnLevel(resolved only) = %q %#v %v", lvl, triggers, err)
	}
}

func TestTimeline_kindsAndOrder(t *testing.T) {
	sent, unsent := now.Add(-time.Minute), (*time.Time)(nil)
	resolved := now.Add(-30 * time.Minute)
	f := store.Finding{ProductID: "boot", Component: "spring-core", Version: "6.2.1", Running: "3.4.1",
		FirstSeen: now.Add(-2 * time.Hour), ResolvedAt: &resolved}
	got := timeline(store.Vuln{}, []store.SourceRecord{{Source: "nvd", FetchedAt: now.Add(-3 * time.Hour)}},
		store.Signal{}, []findingEvents{{finding: f, product: "Spring Boot", alerts: []store.Alert{
			{Title: "sent", SentAt: &sent}, {Title: "pending", SentAt: unsent}}}})
	var texts []string
	for _, e := range got {
		texts = append(texts, e.Kind+": "+e.Text)
	}
	want := []string{"source: First seen at nvd", "found: Found in Spring Boot 3.4.1 (spring-core 6.2.1)",
		"resolved: Resolved in Spring Boot 3.4.1 (spring-core 6.2.1)", "alert: Alert sent: sent"}
	if !reflect.DeepEqual(texts, want) {
		t.Errorf("timeline = %v, want %v", texts, want)
	}
	if got := timeline(store.Vuln{}, nil, store.Signal{}, nil); got == nil {
		t.Error("empty timeline is nil, want []")
	}
}

// LiteLLM 1.98.4 is not in the release list; the newest release decides whether it is behind, and an older release
// of its line is no upgrade.
func TestRunningBehindLatest(t *testing.T) {
	fx := newFixture(t)
	_, err := fx.st.PutReleases(ctx, "litellm", "litellm", []source.Release{{Version: "1.98.1"}, {Version: "1.112.1"}}, now)
	must(t, err)
	var ov Overview
	fx.getJSON(t, "/api/v1/overview", &ov)
	r := ov.Products[0].Running[0]
	if r.Version != "1.98.4" || !r.Behind || r.Latest != "1.112.1" || r.LatestInLine != "" {
		t.Errorf("litellm running = %+v", r)
	}
}

// PHP runs 8.3.30 (checked) and 8.1.2 (not checked); 8.3.31 and an unparsable build were checked too.
func TestVersionRows(t *testing.T) {
	fx := newFixture(t)
	_, err := fx.st.PutReleaseChecks(ctx, "php", []store.ReleaseCheck{
		// GHSA-gone names no vuln; GHSA-aaaa-bbbb-cccc was merged into CVE-2026-1111 and is only an alias now.
		{Component: "php", Version: "8.3.31", Unknown: []string{"PYSEC-2026-1", "GHSA-gone", "GHSA-aaaa-bbbb-cccc"},
			Complete: true, CheckedAt: now},
		{Component: "php", Version: "8.3.30", Affected: []string{"PYSEC-2026-1"}, Complete: true, CheckedAt: now},
		{Component: "php", Version: "nightly", Affected: []string{"GHSA-gone", "GHSA-XXXX-YYYY-ZZZZ", "PYSEC-2026-1"},
			CheckedAt: now},
	})
	must(t, err)
	rd, err := newReader(ctx, fx.st, now)
	must(t, err)
	got, vulns, err := rd.versionRows(rd.byID["php"])
	must(t, err)
	want := []VersionRow{
		{Version: "8.3.31", Line: "8.3", Latest: true, LatestInLine: true, Checked: true, Complete: true,
			Affected: []string{}, Unknown: []string{"PYSEC-2026-1"}},
		{Version: "8.3.30", Line: "8.3", Running: true, Checked: true, Complete: true,
			Affected: []string{"PYSEC-2026-1"}, Unknown: []string{}},
		{Version: "8.1.2", Line: "8.1", Running: true, LatestInLine: true, Affected: []string{},
			Unknown: []string{}},
		{Version: "nightly", Checked: true, Affected: []string{"GHSA-XXXX-YYYY-ZZZZ", "PYSEC-2026-1"},
			Unknown: []string{}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("versions =\n%+v\nwant\n%+v", got, want)
	}
	// PYSEC-2026-1 sits in three rows and is sent once; the merged and the unknown id are in neither.
	wantVulns := map[string]VulnRef{
		"PYSEC-2026-1":        {ID: "PYSEC-2026-1", Summary: "Header leak", Severity: "medium"},
		"GHSA-XXXX-YYYY-ZZZZ": {ID: "GHSA-XXXX-YYYY-ZZZZ", Summary: "Path traversal in spring-core", Severity: "high"},
	}
	if !reflect.DeepEqual(vulns, wantVulns) {
		t.Errorf("version vulns =\n%+v\nwant\n%+v", vulns, wantVulns)
	}

	// No check row lists a vuln: the map is empty, not nil.
	if _, vulns, err := rd.versionRows(rd.byID["litellm"]); err != nil || vulns == nil || len(vulns) != 0 {
		t.Errorf("litellm version vulns = %v, %v", vulns, err)
	}

	// A failing vuln read fails the rows, in either list; so does a failing check read, and the overview's check
	// counts.
	for _, id := range []string{"php", "boot"} {
		cctx, cancel := context.WithCancel(ctx)
		rd, err := newReader(cctx, fx.st, now)
		must(t, err)
		pf, err := rd.productFacts(rd.byID[id])
		must(t, err)
		_, err = rd.releaseChecks(rd.byID[id], pf)
		must(t, err)
		cancel()
		if _, _, err := rd.versionRows(rd.byID[id]); err == nil {
			t.Errorf("%s: versionRows on a cancelled read succeeded", id)
		}
		pf.checks = nil
		if _, _, err := rd.versionRows(rd.byID[id]); err == nil {
			t.Errorf("%s: versionRows with a cancelled check read succeeded", id)
		}
		if _, err := rd.productRow(rd.byID[id], nil); err == nil {
			t.Errorf("%s: productRow with a cancelled count read succeeded", id)
		}
		if _, _, err := rd.versionRows(rd.byID["quiet"]); err == nil {
			t.Errorf("%s: versionRows without product facts succeeded", id)
		}
	}
}

func TestTargetCheck_nilWhenUnchecked(t *testing.T) {
	counts := map[string]store.ReleaseCheckCount{
		"1.0": {Affected: 2, Unknown: 1},
		"":    {Complete: true},
	}
	if got := targetCheck(counts, "1.0"); got == nil || *got != (TargetCheck{Affected: 2, Unknown: 1}) {
		t.Errorf("check(1.0) = %+v", got)
	}
	for _, v := range []string{"2.0", ""} {
		if got := targetCheck(counts, v); got != nil {
			t.Errorf("check(%q) = %+v, want nil", v, got)
		}
	}
}

// Boot manages spring-framework, so its checks cover spring-boot alone; a check row of the managed component is
// no row of the product's versions.
func TestCheckScope(t *testing.T) {
	fx := newFixture(t)
	_, err := fx.st.PutReleaseChecks(ctx, "boot", []store.ReleaseCheck{
		{Component: "spring-boot", Version: "3.5.0", Complete: true, CheckedAt: now},
		{Component: "spring-framework", Version: "6.2.1", Affected: []string{"PYSEC-2026-1"}, CheckedAt: now},
	})
	must(t, err)
	rd, err := newReader(ctx, fx.st, now)
	must(t, err)
	for id, want := range map[string]string{"boot": "self", "php": "full", "litellm": "full"} {
		row, err := rd.productRow(rd.byID[id], nil)
		must(t, err)
		if row.CheckScope != want {
			t.Errorf("%s scope = %q, want %q", id, row.CheckScope, want)
		}
	}
	vs, _, err := rd.versionRows(rd.byID["boot"])
	must(t, err)
	var got []string
	for _, v := range vs {
		got = append(got, v.Version)
	}
	if !reflect.DeepEqual(got, []string{"3.5.0", "3.4.1"}) {
		t.Errorf("boot versions = %v", got)
	}
}

func TestTimeline_leavesOutCoveredAlerts(t *testing.T) {
	sent := now.Add(-time.Minute)
	f := store.Finding{ProductID: "litellm", Component: "litellm", Version: "1.0", Running: "1.0",
		FirstSeen: now.Add(-2 * time.Hour)}
	got := timeline(store.Vuln{}, nil, store.Signal{}, []findingEvents{{finding: f, product: "LiteLLM",
		alerts: []store.Alert{{Title: "pushed", SentAt: &sent},
			{Title: "covered by the baseline summary", SentAt: &sent, Covered: true}}}})
	var alerts []string
	for _, e := range got {
		if e.Kind == eventAlert {
			alerts = append(alerts, e.Text)
		}
	}
	if !reflect.DeepEqual(alerts, []string{"Alert sent: pushed"}) {
		t.Errorf("alert events = %v", alerts)
	}
}

func TestRecordRow_onlyWatchedPackages(t *testing.T) {
	jdk := func(n string) source.PackageRef { return source.PackageRef{Ecosystem: "JDK", Name: n} }
	rec := store.SourceRecord{Source: "openjdk", Affected: []source.Affected{
		{Package: jdk("temurin-17")}, {Package: jdk("temurin-25"), Versions: []string{"25.0.1"}},
		{Package: jdk("temurin-27")}}}
	row := recordRow(rec, map[source.PackageRef]bool{jdk("temurin-25"): true})
	if len(row.Affected) != 1 || row.Affected[0].Package != "temurin-25" {
		t.Errorf("affected = %+v", row.Affected)
	}
}
