package httpapi

import (
	"reflect"
	"testing"
	"time"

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
		"jdk": vercmp.JDK, "php": vercmp.Dotted, "wordpress": vercmp.Dotted} {
		if got := schemeFor(kind); got != want {
			t.Errorf("schemeFor(%s) = %s", kind, got)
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
	if got := highest(fs); got == nil || got.ID != 3 {
		t.Errorf("highest = %+v, want 3", got)
	}
	if got := highest(fs[3:]); got != nil {
		t.Errorf("highest(resolved only) = %+v", got)
	}
	if lvl, triggers := vulnLevel(fs[3:]); lvl != "clear" || triggers == nil || len(triggers) != 0 {
		t.Errorf("vulnLevel(resolved only) = %q %#v", lvl, triggers)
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
