package store

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
)

func TestLevelRank(t *testing.T) {
	for level, want := range map[string]int{LevelWatch: 1, LevelSoon: 2, LevelNow: 3, "": 0, "other": 0} {
		if got := LevelRank(level); got != want {
			t.Errorf("LevelRank(%q) = %d, want %d", level, got, want)
		}
	}
}

func TestFinding_lifecycle(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	id, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-1"}, t0)

	f := Finding{VulnID: id, ProductID: "p", Component: "core", Running: "1.0", Version: "1.0", Verdict: VerdictAffected,
		FixedIn: "1.1", Level: LevelWatch, Triggers: []string{"cvss"}, Baseline: true, LastSeen: t0}
	isNew, prev, err := s.SaveFinding(ctx, &f)
	if err != nil || !isNew || prev != "" || f.ID == 0 || !f.FirstSeen.Equal(t0) {
		t.Fatalf("new = %v, %q, %v; f = %+v", isNew, prev, err, f)
	}
	firstID := f.ID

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

	h := g
	h.LastSeen = t1.Add(time.Hour)
	isNew, prev, err = s.SaveFinding(ctx, &h)
	if err != nil || !isNew || prev != LevelNow || h.ID != firstID || h.ResolvedAt != nil {
		t.Errorf("reopen = %v, %q, %v", isNew, prev, err)
	}
	if got, _, _ := s.Finding(ctx, firstID); got.ResolvedAt != nil {
		t.Error("reopened finding still resolved")
	}
	if _, ok, err := s.Finding(ctx, 999); ok || err != nil {
		t.Errorf("missing finding = %v, %v", ok, err)
	}

	bad := Finding{VulnID: id, ProductID: "p", Component: "x", Running: "1", Version: "1", Verdict: "maybe", Level: LevelNow, LastSeen: t0}
	if _, _, err := s.SaveFinding(ctx, &bad); err == nil {
		t.Error("an invalid verdict was stored")
	}
}

func TestFindings_orderAndFilter(t *testing.T) {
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
	a := add(v1, "p", LevelWatch, t0)
	b := add(v2, "p", LevelNow, t0)
	c := add(v1, "q", LevelNow, t0.Add(time.Hour))
	fs, err := s.Findings(ctx, FindingQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(fs, func(f Finding) string { return f.VulnID + "/" + f.ProductID }); !reflect.DeepEqual(got,
		[]string{v1 + "/q", v2 + "/p", v1 + "/p"}) {
		t.Errorf("order = %v (ids %d %d %d)", got, a, b, c)
	}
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

func TestMute(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	v, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-1"}, t0)
	f := Finding{VulnID: v, ProductID: "p", Component: "c", Running: "1", Version: "1", Verdict: VerdictAffected, Level: LevelSoon, LastSeen: t0}
	if _, _, err := s.SaveFinding(ctx, &f); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Mute(ctx, f.ID); ok || err != nil {
		t.Errorf("unmuted = %v, %v", ok, err)
	}
	m := Mute{FindingID: f.ID, MutedAt: t0, Level: LevelSoon, Note: "accepted"}
	if err := s.SetMute(ctx, m); err != nil {
		t.Fatal(err)
	}
	m.Note = "still accepted"
	if err := s.SetMute(ctx, m); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := s.Mute(ctx, f.ID); err != nil || !ok || got != m {
		t.Errorf("mute = %+v, %v, %v", got, ok, err)
	}
	if ms, err := s.Mutes(ctx); err != nil || !reflect.DeepEqual(ms, map[int64]Mute{f.ID: m}) {
		t.Errorf("mutes = %v, %v", ms, err)
	}
	if err := s.ClearMute(ctx, f.ID); err != nil {
		t.Fatal(err)
	}
	if ms, _ := s.Mutes(ctx); len(ms) != 0 {
		t.Errorf("mutes after clear = %v", ms)
	}
	if err := s.SetMute(ctx, Mute{FindingID: 999, MutedAt: t0, Level: LevelNow}); err == nil {
		t.Error("mute of a missing finding stored")
	}
}

func TestSnapshots(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	addProduct(t, s, "q")
	v1, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-1"}, t0)
	v2, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-2"}, t0)
	v3, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-3"}, t0)
	var resolved int64
	for i, f := range []Finding{
		{VulnID: v1, Level: LevelNow}, {VulnID: v2, Level: LevelNow}, {VulnID: v3, Level: LevelWatch},
		{VulnID: v1, Level: LevelSoon, Running: "2"},
	} {
		f.ProductID, f.Component, f.Version, f.Verdict, f.LastSeen = "p", "c", "1", VerdictAffected, t0
		if f.Running == "" {
			f.Running = "1"
		}
		if _, _, err := s.SaveFinding(ctx, &f); err != nil {
			t.Fatal(err)
		}
		if i == 3 {
			resolved = f.ID
		}
	}
	if err := s.ResolveFinding(ctx, resolved, t0); err != nil {
		t.Fatal(err)
	}
	for _, day := range []string{"2026-12-01", "2026-12-02", "2026-12-02"} {
		if err := s.PutSnapshot(ctx, day); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Snapshots(ctx, "", "2026-12-02")
	if err != nil {
		t.Fatal(err)
	}
	want := []Snapshot{{"2026-12-02", "p", 2, 0, 1}, {"2026-12-02", "q", 0, 0, 0}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("snapshots = %v, want %v", got, want)
	}
	if got, _ := s.Snapshots(ctx, "q", ""); len(got) != 2 {
		t.Errorf("q snapshots = %v, want both days", got)
	}
}

func TestFindingQueries_closedStore(t *testing.T) {
	s := open(t)
	_ = s.Close()
	ctx := context.Background()
	checks := map[string]error{}
	_, _, checks["SaveFinding"] = s.SaveFinding(ctx, &Finding{})
	checks["ResolveFinding"] = s.ResolveFinding(ctx, 1, t0)
	_, _, checks["Finding"] = s.Finding(ctx, 1)
	_, checks["Findings"] = s.Findings(ctx, FindingQuery{})
	checks["SetMute"] = s.SetMute(ctx, Mute{})
	checks["ClearMute"] = s.ClearMute(ctx, 1)
	_, _, checks["Mute"] = s.Mute(ctx, 1)
	_, checks["Mutes"] = s.Mutes(ctx)
	checks["PutSnapshot"] = s.PutSnapshot(ctx, "2026-01-01")
	_, checks["Snapshots"] = s.Snapshots(ctx, "", "")
	for name, err := range checks {
		if err == nil {
			t.Errorf("%s on a closed store succeeded", name)
		}
	}
}
