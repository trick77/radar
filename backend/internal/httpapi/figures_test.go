package httpapi

import (
	"slices"
	"testing"
	"time"

	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/store/storetest"
)

func (fx *fixture) figures(t *testing.T) Figures {
	t.Helper()
	var ov Overview
	fx.getJSON(t, "/api/v1/overview", &ov)
	return ov.Figures
}

func TestFigures_hosts(t *testing.T) {
	fx := newFixture(t)
	if got := fx.figures(t).Hosts; got != (HostFigures{Total: 1}) {
		t.Errorf("before the first report: %+v", got)
	}
	// web1 reports, web2 is stale, web0 never reported, web3 is dropped.
	fx.seedHosts(t)
	if got, want := fx.figures(t).Hosts, (HostFigures{Total: 4, Reporting: 1, Containers: 4}); got != want {
		t.Errorf("hosts = %+v, want %+v", got, want)
	}
	// What a dropped host last ran is not counted.
	web4, err := fx.st.AddHost(ctx, "web4", []byte("hash-web4-0123456789abcdef"), now)
	must(t, err)
	at := now.Add(-8 * 24 * time.Hour)
	_, err = fx.st.PutHostReport(ctx, web4.ID, store.HostReport{HasImages: true, Images: []store.HostImage{{
		Socket: "/run/docker.sock", Container: "old", Runtime: "docker", Image: "old:1"}}}, at, time.Time{},
		at.Add(-7*24*time.Hour))
	must(t, err)
	if got, want := fx.figures(t).Hosts, (HostFigures{Total: 5, Reporting: 1, Containers: 4}); got != want {
		t.Errorf("with a dropped host = %+v, want %+v", got, want)
	}

	for _, h := range []string{"web0", "web1", "web2", "web3", "web4"} {
		must(t, fx.st.DeleteHost(ctx, h))
	}
	if got := fx.figures(t).Hosts; got != (HostFigures{}) {
		t.Errorf("without a host = %+v", got)
	}
}

func TestFigures_open(t *testing.T) {
	fx := newFixture(t)
	// f1, f2 and f3 are open. Without a snapshot only today is known.
	got := fx.figures(t).Open
	if len(got) != figureDays || got[figureDays-1] == nil || *got[figureDays-1] != 3 {
		t.Fatalf("open = %v, want %d days, 3 today", got, figureDays)
	}
	if n := len(slices.DeleteFunc(slices.Clone(got), func(v *int) bool { return v == nil })); n != 1 {
		t.Errorf("%d days known without a snapshot, want today", n)
	}

	// The first day that counts, the one before it, a week ago and today, whose snapshot is older than its findings.
	for _, d := range []string{"2026-11-02", "2026-11-03", "2026-11-25", "2026-12-02"} {
		must(t, fx.st.PutSnapshot(ctx, d))
	}
	must(t, fx.st.ResolveFinding(ctx, fx.f2.ID, now.Add(-30*time.Minute)))
	got = fx.figures(t).Open
	want := map[int]int{0: 3, figureDays - 8: 3, figureDays - 1: 2}
	for i, v := range got {
		if w, ok := want[i]; ok != (v != nil) || ok && *v != w {
			t.Errorf("day %d = %v, want %v (known: %v)", i, v, w, ok)
		}
	}
}

func TestFigures_closed(t *testing.T) {
	fx := newFixture(t)
	// closed is a finding of php open from from to to days ago.
	closed := func(running string, from, to int) store.Finding {
		t.Helper()
		f := store.Finding{VulnID: fx.f1.VulnID, ProductID: "php", Component: "php", Running: running, Version: running,
			Verdict: store.VerdictAffected, Level: store.LevelWatch, FirstSeen: now.AddDate(0, 0, -from), LastSeen: now}
		_, _, err := fx.st.SaveFinding(ctx, &f)
		must(t, err)
		must(t, fx.st.ResolveFinding(ctx, f.ID, now.AddDate(0, 0, -to)))
		return f
	}
	// f4 was open for 95 hours and closed today.
	got := fx.figures(t)
	if got.Closed[figureDays-1] != 1 || got.ClosedMedianHours == nil || *got.ClosedMedianHours != 95 {
		t.Fatalf("closed = %v, median %v", got.Closed, got.ClosedMedianHours)
	}

	closed("8.0.1", 40, 30) // the day before the first that counts
	closed("8.0.2", 39, 29) // the first: 10 days
	closed("8.0.3", 25, 5)  // 20 days
	old := closed("8.0.4", 50, 4)
	// Went on as another finding, so it did not close.
	must(t, fx.st.InheritFinding(ctx, old.ID, fx.f1.ID))
	got = fx.figures(t)
	want := make([]int, figureDays)
	want[0], want[figureDays-6], want[figureDays-1] = 1, 1, 1
	if !slices.Equal(got.Closed, want) {
		t.Errorf("closed = %v, want %v", got.Closed, want)
	}
	if h := got.ClosedMedianHours; h == nil || *h != 240 {
		t.Errorf("median = %v, want 240", h)
	}

	closed("8.0.5", 31, 1) // 30 days: the median lies between 10 and 20
	if h := fx.figures(t).ClosedMedianHours; h == nil || *h != 15*24 {
		t.Errorf("median of an even number = %v, want 360", h)
	}
}

func TestFigures_empty(t *testing.T) {
	a := &api{d: Deps{Store: storetest.Open(t)}}
	got, err := a.figures(ctx, now, 0, nil)
	must(t, err)
	if v := got.Open[figureDays-1]; v == nil || *v != 0 {
		t.Errorf("open today = %v, want 0", v)
	}
	if !slices.Equal(got.Closed, make([]int, figureDays)) || got.ClosedMedianHours != nil {
		t.Errorf("closed = %v, median %v, want nothing", got.Closed, got.ClosedMedianHours)
	}
	if got.Hosts != (HostFigures{}) {
		t.Errorf("hosts = %+v", got.Hosts)
	}
}
