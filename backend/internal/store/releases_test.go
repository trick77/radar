package store

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
)

func TestReleases(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	t1 := t0.Add(time.Hour)
	added, err := s.PutReleases(ctx, "p", "core", []source.Release{{Version: "1.0", Published: t0}, {Version: "1.1-rc1", Prerelease: true}}, t0)
	if err != nil || !reflect.DeepEqual(added, []string{"1.0", "1.1-rc1"}) {
		t.Fatalf("added = %v, %v", added, err)
	}
	added, err = s.PutReleases(ctx, "p", "core", []source.Release{{Version: "1.0", Published: t0, Yanked: true}, {Version: "1.1"}}, t1)
	if err != nil || !reflect.DeepEqual(added, []string{"1.1"}) {
		t.Fatalf("added = %v, %v", added, err)
	}
	rs, err := s.Releases(ctx, "p", "core")
	if err != nil {
		t.Fatal(err)
	}
	want := []Release{
		{ProductID: "p", Component: "core", Version: "1.0", Published: t0, Yanked: true, FirstSeen: t0},
		{ProductID: "p", Component: "core", Version: "1.1", FirstSeen: t1},
		{ProductID: "p", Component: "core", Version: "1.1-rc1", Prerelease: true, FirstSeen: t0},
	}
	if !reflect.DeepEqual(rs, want) {
		t.Errorf("releases = %+v\nwant %+v", rs, want)
	}
	if _, err := s.PutReleases(ctx, "missing", "core", []source.Release{{Version: "1"}}, t0); err == nil {
		t.Error("release of a missing product stored")
	}
}

func TestPutReleasesNoImage(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	if _, err := s.PutReleases(ctx, "p", "core", []source.Release{{Version: "1.0"}, {Version: "1.1", NoImage: true}},
		t0); err != nil {
		t.Fatal(err)
	}
	noImage := func() map[string]bool {
		t.Helper()
		rs, err := s.Releases(ctx, "p", "core")
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, r := range rs {
			out[r.Version] = r.NoImage
		}
		return out
	}
	if got := noImage(); !reflect.DeepEqual(got, map[string]bool{"1.0": false, "1.1": true}) {
		t.Fatalf("inserted: no_image = %v", got)
	}
	// The flag follows every fetch both ways; a release whose image appeared counts as newly stable.
	added, err := s.PutReleases(ctx, "p", "core", []source.Release{{Version: "1.0", NoImage: true}, {Version: "1.1"}}, t0)
	if err != nil || !reflect.DeepEqual(added, []string{"1.1"}) {
		t.Fatalf("image out: added = %v, %v; want [1.1]", added, err)
	}
	if got := noImage(); !reflect.DeepEqual(got, map[string]bool{"1.0": true, "1.1": false}) {
		t.Fatalf("updated: no_image = %v", got)
	}

	// SetNoImage changes the stored rows named, skips unknown versions and counts the changed rows only.
	n, err := s.SetNoImage(ctx, "p", "core", map[string]bool{"1.0": true, "1.1": true, "9.9": true})
	if err != nil || n != 1 {
		t.Fatalf("SetNoImage = %d, %v; want 1 row", n, err)
	}
	if got := noImage(); !reflect.DeepEqual(got, map[string]bool{"1.0": true, "1.1": true}) {
		t.Fatalf("set: no_image = %v", got)
	}
	n, err = s.ClearNoImage(ctx, "p", "core")
	if err != nil || n != 2 {
		t.Fatalf("ClearNoImage = %d, %v; want 2 rows", n, err)
	}
	if got := noImage(); !reflect.DeepEqual(got, map[string]bool{"1.0": false, "1.1": false}) {
		t.Fatalf("cleared: no_image = %v", got)
	}
	if n, err := s.ClearNoImage(ctx, "p", "core"); err != nil || n != 0 {
		t.Fatalf("ClearNoImage again = %d, %v; want 0", n, err)
	}
}

func TestPutReleasesReportsAPromotion(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	if _, err := s.PutReleases(ctx, "p", "core", []source.Release{{Version: "2.0", Prerelease: true},
		{Version: "1.9", Prerelease: true}}, t0); err != nil {
		t.Fatal(err)
	}
	added, err := s.PutReleases(ctx, "p", "core", []source.Release{{Version: "2.0"}, {Version: "1.9", Prerelease: true}}, t0)
	if err != nil || !reflect.DeepEqual(added, []string{"2.0"}) {
		t.Fatalf("promoted: added = %v, %v; want [2.0]", added, err)
	}
	added, err = s.PutReleases(ctx, "p", "core", []source.Release{{Version: "2.0"}, {Version: "1.9", Prerelease: true}}, t0)
	if err != nil || added != nil {
		t.Fatalf("again: added = %v, %v; want none", added, err)
	}
	if rs, err := s.Releases(ctx, "p", "core"); err != nil || rs[1].Version != "2.0" || rs[1].Prerelease {
		t.Fatalf("releases = %+v, %v; want 2.0 stable", rs, err)
	}
}

func TestPutReleasesKeepsAStoredDate(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	t1, t2 := t0.Add(time.Hour), t0.Add(2*time.Hour)
	if _, err := s.PutReleases(ctx, "p", "core", []source.Release{{Version: "1.0", Published: t0}}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutReleases(ctx, "p", "core", []source.Release{{Version: "1.0"}}, t1); err != nil {
		t.Fatal(err)
	}
	if rs, err := s.Releases(ctx, "p", "core"); err != nil || len(rs) != 1 || !rs[0].Published.Equal(t0) {
		t.Fatalf("after an unknown date: %+v, %v; want published %v kept", rs, err, t0)
	}
	if _, err := s.PutReleases(ctx, "p", "core", []source.Release{{Version: "1.0", Published: t2}}, t2); err != nil {
		t.Fatal(err)
	}
	if rs, err := s.Releases(ctx, "p", "core"); err != nil || len(rs) != 1 || !rs[0].Published.Equal(t2) {
		t.Fatalf("after a new date: %+v, %v; want published %v", rs, err, t2)
	}
}

func TestCycles(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	if err := s.PutCycles(ctx, "p", []source.Cycle{{Line: "old"}}); err != nil {
		t.Fatal(err)
	}
	cs := []source.Cycle{
		{Line: "3.4", Released: t0, EOL: t0.Add(time.Hour), EOLKnown: true, Latest: "3.4.2", LTS: true},
		{Line: "3.5", Released: t0.Add(time.Hour), Latest: "3.5.0"},
		{Line: "2.0"},
	}
	if err := s.PutCycles(ctx, "p", cs); err != nil {
		t.Fatal(err)
	}
	got, err := s.Cycles(ctx, "p")
	if err != nil {
		t.Fatal(err)
	}
	want := []Cycle{
		{ProductID: "p", Line: "3.5", Released: t0.Add(time.Hour), Latest: "3.5.0"},
		{ProductID: "p", Line: "3.4", Released: t0, EOL: t0.Add(time.Hour), EOLKnown: true, Latest: "3.4.2", LTS: true},
		{ProductID: "p", Line: "2.0"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("cycles = %+v\nwant %+v", got, want)
	}
	if err := s.PutCycles(ctx, "missing", cs); err == nil {
		t.Error("cycles of a missing product stored")
	}
}

func TestComponentVersions(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "boot")
	if err := s.PutComponentVersions(ctx, "boot", "3.4.0", map[string]string{"tomcat": "10.1.0", "gone": "1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutComponentVersions(ctx, "boot", "3.3.0", map[string]string{"tomcat": "10.0.0"}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutComponentVersions(ctx, "boot", "3.4.0", map[string]string{"tomcat": "10.1.1", "spring-core": "6.2.0"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ComponentVersions(ctx, "boot")
	if err != nil {
		t.Fatal(err)
	}
	want := []ComponentVersion{
		{"boot", "tomcat", "3.3.0", "10.0.0"},
		{"boot", "spring-core", "3.4.0", "6.2.0"},
		{"boot", "tomcat", "3.4.0", "10.1.1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("component versions = %v, want %v", got, want)
	}
	if err := s.PutComponentVersions(ctx, "missing", "1", map[string]string{"a": "1"}); err == nil {
		t.Error("component versions of a missing product stored")
	}
}

func TestReleaseChecks(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	t1 := t0.Add(time.Hour)
	checks := []ReleaseCheck{
		{ProductID: "p", Component: "core", Version: "1.1", Complete: true, CheckedAt: t0},
		{ProductID: "p", Component: "core", Version: "1.0", Affected: []string{"CVE-1", "CVE-2"}, Unknown: []string{"GHSA-x"},
			Complete: false, CheckedAt: t0},
	}
	changed, err := s.PutReleaseChecks(ctx, "p", checks)
	if err != nil || !changed {
		t.Fatalf("first put = %v, %v", changed, err)
	}
	want := []ReleaseCheck{checks[1], checks[0]}
	got, err := s.ReleaseChecks(ctx, "p")
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("checks = %+v, %v\nwant %+v", got, err, want)
	}

	// The same set at a later time writes nothing: checked_at stays.
	later := []ReleaseCheck{checks[0], checks[1]}
	later[0].CheckedAt, later[1].CheckedAt = t1, t1
	if changed, err := s.PutReleaseChecks(ctx, "p", later); err != nil || changed {
		t.Errorf("unchanged put = %v, %v", changed, err)
	}
	if got, _ := s.ReleaseChecks(ctx, "p"); !reflect.DeepEqual(got, want) {
		t.Errorf("checks after unchanged put = %+v", got)
	}

	// A changed set replaces every row: 1.0 is gone.
	next := []ReleaseCheck{{ProductID: "p", Component: "core", Version: "1.1", Affected: []string{"CVE-3"}, Complete: true,
		CheckedAt: t1}}
	if changed, err := s.PutReleaseChecks(ctx, "p", next); err != nil || !changed {
		t.Fatalf("replace = %v, %v", changed, err)
	}
	if got, _ := s.ReleaseChecks(ctx, "p"); !reflect.DeepEqual(got, next) {
		t.Errorf("checks after replace = %+v", got)
	}

	if _, err := s.PutReleaseChecks(ctx, "missing", next); err == nil {
		t.Error("release checks of a missing product stored")
	}
	if _, err := s.DB().ExecContext(ctx, `UPDATE release_check SET unknown = 'x'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReleaseChecks(ctx, "p"); err == nil {
		t.Error("a bad unknown list was read")
	}
	if _, err := s.PutReleaseChecks(ctx, "p", next); err == nil {
		t.Error("a bad stored row was compared")
	}
	if _, err := s.DB().ExecContext(ctx, `UPDATE release_check SET affected = 'x'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReleaseChecks(ctx, "p"); err == nil {
		t.Error("a bad affected list was read")
	}

	if _, err := s.DB().ExecContext(ctx, `DELETE FROM product WHERE id = 'p'`); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := s.DB().QueryRowContext(ctx, `SELECT count(*) FROM release_check`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d release checks of the deleted product left, %v", left, err)
	}
}

func TestReleaseCheckCounts(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	if got, err := s.ReleaseCheckCounts(ctx, "p", "core", nil); err != nil || len(got) != 0 {
		t.Errorf("no versions = %v, %v", got, err)
	}
	if _, err := s.PutReleaseChecks(ctx, "p", []ReleaseCheck{
		{ProductID: "p", Component: "core", Version: "1.0", Affected: []string{"CVE-1", "CVE-2"}, Unknown: []string{"CVE-3"},
			Complete: true, CheckedAt: t0},
		{ProductID: "p", Component: "core", Version: "1.1", CheckedAt: t0},
		{ProductID: "p", Component: "lib", Version: "1.0", Affected: []string{"CVE-4"}, CheckedAt: t0},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ReleaseCheckCounts(ctx, "p", "core", []string{"1.0", "1.1", "2.0"})
	want := map[string]ReleaseCheckCount{"1.0": {Affected: 2, Unknown: 1, Complete: true}, "1.1": {}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("counts = %+v, %v", got, err)
	}
	if _, err := s.DB().ExecContext(ctx, `UPDATE release_check SET affected = 'x'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReleaseCheckCounts(ctx, "p", "core", []string{"1.0"}); err == nil {
		t.Error("a bad affected list was counted")
	}
}

func TestCoreFetches(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	t1 := t0.Add(time.Hour)
	for _, f := range []CoreFetch{
		{ProductID: "p", Version: "7.1.5", TriedAt: t0, Fails: 2},
		{ProductID: "p", Version: "7.1.4", FetchedAt: &t0, TriedAt: t0, IDs: []string{"A", "B"}},
		{ProductID: "p", Version: "7.1.5", FetchedAt: &t1, TriedAt: t1, IDs: []string{"C"}},
		{ProductID: "p", Version: "7.1.6", FetchedAt: &t0, TriedAt: t1, Fails: 1, IDs: []string{"D"}},
	} {
		if err := s.PutCoreFetch(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	want := []CoreFetch{
		{ProductID: "p", Version: "7.1.4", FetchedAt: &t0, TriedAt: t0, IDs: []string{"A", "B"}},
		{ProductID: "p", Version: "7.1.5", FetchedAt: &t1, TriedAt: t1, IDs: []string{"C"}},
		{ProductID: "p", Version: "7.1.6", FetchedAt: &t0, TriedAt: t1, Fails: 1, IDs: []string{"D"}},
	}
	if got, err := s.CoreFetches(ctx, "p"); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("fetches = %+v, %v\nwant %+v", got, err, want)
	}
	if err := s.PruneCoreFetches(ctx, "p", []string{"7.1.5", "7.1.9"}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.CoreFetches(ctx, "p"); err != nil || !reflect.DeepEqual(got, want[1:2]) {
		t.Errorf("fetches after prune = %+v, %v", got, err)
	}
	if err := s.PutCoreFetch(ctx, CoreFetch{ProductID: "missing", Version: "1", TriedAt: t0}); err == nil {
		t.Error("core fetch of a missing product stored")
	}
	if _, err := s.DB().ExecContext(ctx, `UPDATE core_fetch SET ids = 'x'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CoreFetches(ctx, "p"); err == nil {
		t.Error("a bad id list was read")
	}
	if err := s.PruneCoreFetches(ctx, "p", nil); err != nil {
		t.Fatal(err)
	}
	if got, err := s.CoreFetches(ctx, "p"); err != nil || len(got) != 0 {
		t.Errorf("fetches after pruning all = %+v, %v", got, err)
	}
}

func TestReleaseQueries_closedStore(t *testing.T) {
	s := open(t)
	_ = s.Close()
	ctx := context.Background()
	checks := map[string]error{}
	_, checks["PutReleases"] = s.PutReleases(ctx, "p", "c", nil, t0)
	_, checks["Releases"] = s.Releases(ctx, "p", "c")
	_, checks["ClearNoImage"] = s.ClearNoImage(ctx, "p", "c")
	_, checks["SetNoImage"] = s.SetNoImage(ctx, "p", "c", map[string]bool{"1": true})
	checks["PutCycles"] = s.PutCycles(ctx, "p", nil)
	_, checks["Cycles"] = s.Cycles(ctx, "p")
	checks["PutComponentVersions"] = s.PutComponentVersions(ctx, "p", "1", nil)
	_, checks["ComponentVersions"] = s.ComponentVersions(ctx, "p")
	_, checks["PutReleaseChecks"] = s.PutReleaseChecks(ctx, "p", nil)
	_, checks["ReleaseChecks"] = s.ReleaseChecks(ctx, "p")
	_, checks["ReleaseCheckCounts"] = s.ReleaseCheckCounts(ctx, "p", "c", []string{"1"})
	checks["PutCoreFetch"] = s.PutCoreFetch(ctx, CoreFetch{ProductID: "p", Version: "1"})
	_, checks["CoreFetches"] = s.CoreFetches(ctx, "p")
	checks["PruneCoreFetches"] = s.PruneCoreFetches(ctx, "p", nil)
	for name, err := range checks {
		if err == nil {
			t.Errorf("%s on a closed store succeeded", name)
		}
	}
}
