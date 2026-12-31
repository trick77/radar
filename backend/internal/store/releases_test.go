package store

import (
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
	added, err = s.PutReleases(ctx, "p", "core", []source.Release{{Version: "1.0", Yanked: true}, {Version: "1.1"}}, t1)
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
	if n, err := s.SetNoImage(ctx, "p", "core", map[string]bool{"1.1": true}); err != nil || n != 1 {
		t.Fatalf("SetNoImage = %d, %v; want 1 row", n, err)
	}
	if n, err := s.ClearNoImage(ctx, "p", "core"); err != nil || n != 2 {
		t.Fatalf("ClearNoImage = %d, %v; want 2 rows", n, err)
	}
	if got := noImage(); !reflect.DeepEqual(got, map[string]bool{"1.0": false, "1.1": false}) {
		t.Fatalf("cleared: no_image = %v", got)
	}
}

func TestCycles(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	if err := s.PutCycles(ctx, "p", []source.Cycle{{Line: "old"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutCycles(ctx, "p", []source.Cycle{{Line: "3.4", Released: t0, EOL: t0.Add(time.Hour),
		EOLKnown: true, Latest: "3.4.2", LTS: true}}); err != nil {
		t.Fatal(err)
	}
	want := []Cycle{{ProductID: "p", Line: "3.4", Released: t0, EOL: t0.Add(time.Hour), EOLKnown: true,
		Latest: "3.4.2", LTS: true}}
	if got, err := s.Cycles(ctx, "p"); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("cycles = %+v, %v; want %+v", got, err, want)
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
		{"boot", "tomcat", "3.3.0", "10.0.0", ""},
		{"boot", "spring-core", "3.4.0", "6.2.0", ""},
		{"boot", "tomcat", "3.4.0", "10.1.1", ""},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("component versions = %v, want %v", got, want)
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
	counts, err := s.ReleaseCheckCounts(ctx, "p", "core", []string{"1.1", "2.0"})
	if want := map[string]ReleaseCheckCount{"1.1": {Affected: 1, Complete: true}}; err != nil ||
		!reflect.DeepEqual(counts, want) {
		t.Errorf("counts = %+v, %v; want %+v", counts, err, want)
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
}
