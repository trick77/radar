package store

import (
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/watch"
)

func TestFinding_lifecycle(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	id, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-1"}, t0)

	zero := 0
	f := Finding{VulnID: id, ProductID: "p", Component: "core", Running: "1.0", Version: "1.0", Verdict: VerdictAffected,
		FixedIn: "1.1", CleanIn: "1.2", FixKnown: &zero, Level: LevelWatch, Triggers: []string{"cvss"}, Baseline: true,
		LastSeen: t0}
	isNew, prev, err := s.SaveFinding(ctx, &f)
	if err != nil || !isNew || prev != "" || f.ID == 0 || !f.FirstSeen.Equal(t0) {
		t.Fatalf("new = %v, %q, %v; f = %+v", isNew, prev, err, f)
	}
	firstID := f.ID
	// A checked fix without known vulnerabilities (0) stays apart from an unchecked one (nil).
	if got, _, _ := s.Finding(ctx, firstID); got.FixKnown == nil || *got.FixKnown != 0 || got.CleanIn != "1.2" {
		t.Errorf("fix known %v, clean in %q", got.FixKnown, got.CleanIn)
	}

	t1 := t0.Add(time.Hour)
	g := Finding{VulnID: id, ProductID: "p", Component: "core", Running: "1.0", Version: "1.0.1", Verdict: VerdictUnknown,
		Level: LevelNow, Triggers: []string{"kev", "cvss"}, FirstSeen: t1, LastSeen: t1}
	isNew, prev, err = s.SaveFinding(ctx, &g)
	if err != nil || isNew || prev != LevelWatch || g.ID != firstID || !g.FirstSeen.Equal(t0) || !g.Baseline {
		t.Fatalf("update = %v, %q, %v; g = %+v", isNew, prev, err, g)
	}
	got, ok, err := s.Finding(ctx, firstID)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	want := Finding{ID: firstID, VulnID: id, ProductID: "p", Component: "core", Running: "1.0", Version: "1.0.1",
		Verdict: VerdictUnknown, Level: LevelNow, Triggers: []string{"kev", "cvss"}, Baseline: true, FirstSeen: t0,
		LastSeen: t1}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("finding = %+v\nwant      %+v", got, want)
	}

	if err := s.ResolveFinding(ctx, firstID, t1); err != nil {
		t.Fatal(err)
	}
	if fs, _ := s.Findings(ctx, FindingQuery{}); len(fs) != 0 {
		t.Errorf("open findings = %v, want none", fs)
	}
	fs, _ := s.Findings(ctx, FindingQuery{IncludeResolved: true, ProductID: "p"})
	if len(fs) != 1 || fs[0].ResolvedAt == nil || !fs[0].ResolvedAt.Equal(t1) {
		t.Errorf("resolved findings = %+v", fs)
	}
}

func TestSnapshots(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	v1, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-1"}, t0)
	v2, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-2"}, t0)
	saveAt(t, s, v1, "1", t0)
	gone := saveAt(t, s, v2, "1", t0)
	if err := s.ResolveFinding(ctx, gone.ID, t0); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.PutSnapshot(ctx, "2026-12-02"); err != nil {
			t.Fatal(err)
		}
	}
	want := []Snapshot{{"2026-12-02", "p", 1, 0, 0}}
	if got, err := s.Snapshots(ctx, "", ""); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("snapshots = %v, %v; want %v", got, err, want)
	}
}

func TestFindings_filterAndProductCascade(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	addProduct(t, s, "q")
	v1, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-1"}, t0)
	v2, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-2"}, t0)
	add := func(vulnID, product, level string, seen time.Time) int64 {
		f := Finding{VulnID: vulnID, ProductID: product, Component: "c", Running: "1", Version: "1",
			Verdict: VerdictAffected, Level: level, FirstSeen: seen, LastSeen: seen}
		if _, _, err := s.SaveFinding(ctx, &f); err != nil {
			t.Fatal(err)
		}
		return f.ID
	}
	add(v1, "p", LevelWatch, t0)
	add(v2, "p", LevelNow, t0)
	c := add(v1, "q", LevelNow, t0.Add(time.Hour))
	if fs, _ := s.Findings(ctx, FindingQuery{VulnID: v1, ProductID: "q"}); len(fs) != 1 || fs[0].ID != c {
		t.Errorf("filtered = %+v", fs)
	}

	// Removing a product drops its findings, their alerts and mutes.
	if _, err := s.QueueAlert(ctx, &Alert{FindingID: c, ProductID: "q", Dedup: "x", Level: LevelNow, Title: "t", Body: "b", CreatedAt: t0}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMute(ctx, Mute{FindingID: c, MutedAt: t0, Level: LevelNow}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutReleases(ctx, "q", "c", []source.Release{{Version: "2"}}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().ExecContext(ctx, `DELETE FROM product WHERE id = 'q'`); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := s.DB().QueryRowContext(ctx, `SELECT (SELECT count(*) FROM finding WHERE product_id = 'q') +
		(SELECT count(*) FROM alert) + (SELECT count(*) FROM mute) + (SELECT count(*) FROM release)`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Errorf("%d rows of the deleted product left", left)
	}
}

func TestMuteGroup(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	v, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-1"}, t0)
	save := func(component, running string, seen time.Time) Finding {
		f := Finding{VulnID: v, ProductID: "p", Component: component, Running: running, Version: running,
			Verdict: VerdictAffected, Level: LevelSoon, FirstSeen: seen, LastSeen: seen}
		if _, _, err := s.SaveFinding(ctx, &f); err != nil {
			t.Fatal(err)
		}
		return f
	}
	a := save("c", "1", t0.Add(time.Hour))
	b := save("c", "2", t0)
	c := save("c", "3", t0.Add(2*time.Hour))
	other := save("d", "1", t0)
	gone := save("c", "4", t0)
	if err := s.ResolveFinding(ctx, gone.ID, t0); err != nil {
		t.Fatal(err)
	}
	sibs, err := s.OpenSiblings(ctx, a)
	if err != nil || len(sibs) != 2 || sibs[0].ID != b.ID || sibs[1].ID != c.ID {
		t.Fatalf("siblings = %+v, %v", sibs, err)
	}
	m := Mute{FindingID: a.ID, MutedAt: t0, Level: LevelSoon, Note: "n"}
	if err := s.SetMuteGroup(ctx, m); err != nil {
		t.Fatal(err)
	}
	ms, err := s.Mutes(ctx)
	if err != nil || len(ms) != 3 {
		t.Fatalf("mutes = %v, %v", ms, err)
	}
	for _, id := range []int64{a.ID, b.ID, c.ID} {
		want := m
		want.FindingID = id
		if ms[id] != want {
			t.Errorf("mute of %d = %+v", id, ms[id])
		}
	}
	if err := s.SetMute(ctx, Mute{FindingID: other.ID, MutedAt: t0, Level: LevelSoon}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ClearMuteGroup(ctx, b.ID); err != nil || n != 3 {
		t.Errorf("cleared = %d, %v", n, err)
	}
	if ms, _ := s.Mutes(ctx); len(ms) != 1 || ms[other.ID].Level != LevelSoon {
		t.Errorf("mutes after clear = %v", ms)
	}
}

// saveAt saves a finding of vuln id on product p, component core, at running version run.
func saveAt(t *testing.T, s *Store, vulnID, run string, at time.Time) Finding {
	t.Helper()
	f := Finding{VulnID: vulnID, ProductID: "p", Component: "core", Running: run, Version: run,
		Verdict: VerdictAffected, Level: LevelNow, Triggers: []string{"kev"}, LastSeen: at}
	if _, _, err := s.SaveFinding(t.Context(), &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestFinding_reopenForgetsOldAlertsAndResolveDropsMute(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	id, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-1"}, t0)
	f := saveAt(t, s, id, "1.0", t0)
	if _, err := s.QueueAlert(ctx, &Alert{FindingID: f.ID, ProductID: "p", Dedup: "f1:kev", Level: LevelNow,
		Title: "t", Body: "b", CreatedAt: t0}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMute(ctx, Mute{FindingID: f.ID, MutedAt: t0, Level: LevelNow}); err != nil {
		t.Fatal(err)
	}
	if err := s.ResolveFinding(ctx, f.ID, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Mute(ctx, f.ID); ok {
		t.Error("mute kept after resolve")
	}
	if as, _ := s.AlertsFor(ctx, f.ID); len(as) != 1 {
		t.Errorf("alerts after resolve = %v, want kept until a re-open", as)
	}
	g := saveAt(t, s, id, "1.0", t0.Add(2*time.Hour))
	if g.ID != f.ID {
		t.Fatalf("re-open made a new row %d", g.ID)
	}
	if as, _ := s.AlertsFor(ctx, f.ID); len(as) != 0 {
		t.Errorf("alerts after re-open = %v, want none", as)
	}
}

func TestInheritFinding_movesAlertsMuteBaselineFirstSeen(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	id, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-1"}, t0)
	old := Finding{VulnID: id, ProductID: "p", Component: "core", Running: "1.0", Version: "1.0",
		Verdict: VerdictAffected, Level: LevelNow, Triggers: []string{"kev"}, Baseline: true, LastSeen: t0}
	if _, _, err := s.SaveFinding(ctx, &old); err != nil {
		t.Fatal(err)
	}
	sent := Alert{FindingID: old.ID, ProductID: "p", Dedup: "f" + itoa(old.ID) + ":kev", Level: LevelNow,
		Title: "t", Body: "b", CreatedAt: t0}
	if _, err := s.QueueAlert(ctx, &sent); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMute(ctx, Mute{FindingID: old.ID, MutedAt: t0, Level: LevelNow, Note: "n"}); err != nil {
		t.Fatal(err)
	}
	t1 := t0.Add(time.Hour)
	nu := saveAt(t, s, id, "1.1", t1)
	if err := s.InheritFinding(ctx, old.ID, nu.ID); err != nil {
		t.Fatal(err)
	}
	got, _, _ := s.Finding(ctx, nu.ID)
	if !got.Baseline || !got.FirstSeen.Equal(t0) {
		t.Errorf("successor = %+v, want baseline and first_seen of the old one", got)
	}
	as, _ := s.AlertsFor(ctx, nu.ID)
	if len(as) != 1 || as[0].ID != sent.ID || as[0].Dedup != "f"+itoa(nu.ID)+":kev" {
		t.Errorf("successor alerts = %+v", as)
	}
	if m, ok, _ := s.Mute(ctx, nu.ID); !ok || m.Note != "n" {
		t.Errorf("successor mute = %+v, %v", m, ok)
	}
}

// A link to a finding that was replaced by a running-version change resolves to the newest successor.
func TestLatestFinding_followsSuccessors(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	id, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-1"}, t0)
	a := saveAt(t, s, id, "1.0", t0)
	b := saveAt(t, s, id, "1.1", t0.Add(time.Hour))
	c := saveAt(t, s, id, "1.2", t0.Add(2*time.Hour))
	for _, step := range [][2]int64{{a.ID, b.ID}, {b.ID, c.ID}} {
		if err := s.InheritFinding(ctx, step[0], step[1]); err != nil {
			t.Fatal(err)
		}
	}
	for _, from := range []int64{a.ID, b.ID, c.ID} {
		if got, ok, err := s.LatestFinding(ctx, from); err != nil || !ok || got.ID != c.ID {
			t.Errorf("LatestFinding(%d) = %d, %v, %v; want %d", from, got.ID, ok, err, c.ID)
		}
	}
	// A cycle ends instead of looping.
	if _, err := s.db.ExecContext(ctx, `UPDATE finding SET successor_id = ? WHERE id = ?`, a.ID, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.LatestFinding(ctx, a.ID); err != nil || !ok {
		t.Errorf("LatestFinding on a cycle = %v, %v", ok, err)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestComponentBaselines(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	w := watch.Watchlist{Products: []watch.Product{{ID: "wp", Name: "WordPress", Kind: watch.KindWordPress,
		Running: []string{"7.0"}, Plugins: []string{"akismet"}}}}
	if _, err := s.SyncWatchlist(ctx, w, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.SetBaseline(ctx, "wp", t0); err != nil {
		t.Fatal(err)
	}
	bs, err := s.ComponentBaselines(ctx, "wp")
	if err != nil || len(bs) != 2 || !bs["akismet"].Equal(t0) {
		t.Fatalf("baselines = %v, %v", bs, err)
	}
	w.Products[0].Plugins = []string{"jetpack"}
	if _, err := s.SyncWatchlist(ctx, w, t0); err != nil {
		t.Fatal(err)
	}
	if bs, _ := s.ComponentBaselines(ctx, "wp"); len(bs) != 1 || !bs["wp"].Equal(t0) {
		t.Errorf("after the plugin swap = %v, want only the product's own component", bs)
	}
	t1 := t0.Add(time.Hour)
	if err := s.SetComponentBaseline(ctx, "wp", "jetpack", t1); err != nil {
		t.Fatal(err)
	}
	if err := s.SetComponentBaseline(ctx, "wp", "jetpack", t1.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if bs, _ := s.ComponentBaselines(ctx, "wp"); !bs["jetpack"].Equal(t1) {
		t.Errorf("jetpack = %v, want the first baseline kept", bs["jetpack"])
	}
}
