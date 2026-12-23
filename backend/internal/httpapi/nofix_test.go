package httpapi

import (
	"slices"
	"testing"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
)

// TestNoFix_countsAndRowLevel: f1 (litellm, now, fixed in 1.99.0) has only a release candidate to go to, so it is
// counted and shown as nofix while its stored level stays now; a stable 1.99.0 makes f1 now again by itself.
func TestNoFix_countsAndRowLevel(t *testing.T) {
	fx := newFixture(t)
	_, err := fx.st.PutReleases(ctx, "litellm", "litellm", []source.Release{{Version: "1.98.4"},
		{Version: "1.99.0rc1", Prerelease: true}}, now)
	must(t, err)
	overview := func() Overview {
		t.Helper()
		var ov Overview
		fx.getJSON(t, "/api/v1/overview", &ov)
		return ov
	}
	findings := func(query string) []int64 {
		t.Helper()
		var got FindingList
		fx.getJSON(t, "/api/v1/findings?"+query, &got)
		return findingIDs(got.Findings)
	}

	ov := overview()
	if want := (Counts{Soon: 1, NoFix: 1, Watch: 1}); ov.Counts != want {
		t.Errorf("overview counts = %+v, want %+v", ov.Counts, want)
	}
	if r := ov.Products[0]; r.Level != "nofix" {
		t.Errorf("litellm row level = %q", r.Level)
	}
	// by action: soon before nofix before watch
	if got, want := findings(""), []int64{fx.f3.ID, fx.f1.ID, fx.f2.ID}; !slices.Equal(got, want) {
		t.Errorf("findings = %v, want %v", got, want)
	}
	if got := findings("level=nofix"); !slices.Equal(got, []int64{fx.f1.ID}) {
		t.Errorf("findings?level=nofix = %v", got)
	}
	if r := fx.f1row(t); r.Level != store.LevelNow || r.Action != "nofix" {
		t.Errorf("f1 level %q action %q, want now and nofix", r.Level, r.Action)
	}

	_, err = fx.st.PutReleases(ctx, "litellm", "litellm", []source.Release{{Version: "1.99.0"}}, now)
	must(t, err)
	if got := findings("level=now"); !slices.Equal(got, []int64{fx.f1.ID}) {
		t.Errorf("findings?level=now with a stable fix = %v", got)
	}
	if want := (Counts{Now: 1, Soon: 1, Watch: 1}); overview().Counts != want {
		t.Errorf("overview counts with a stable fix = %+v, want %+v", overview().Counts, want)
	}
}

// f1row is f1's row on the findings route.
func (fx *fixture) f1row(t *testing.T) FindingRow {
	t.Helper()
	var list FindingList
	fx.getJSON(t, "/api/v1/findings?product=litellm", &list)
	for _, r := range list.Findings {
		if r.ID == fx.f1.ID {
			return r
		}
	}
	t.Fatal("f1 not listed")
	return FindingRow{}
}

// TestNoFix_reason: f1 (litellm 1.98.4, now, fixed in 1.99.0) says why it has no stable fix.
func TestNoFix_reason(t *testing.T) {
	fx := newFixture(t)
	put := func(rs ...source.Release) {
		t.Helper()
		_, err := fx.st.PutReleases(ctx, "litellm", "litellm", rs, now)
		must(t, err)
	}
	put(source.Release{Version: "1.98.4"}, source.Release{Version: "1.99.1rc1", Prerelease: true})
	if got := fx.f1row(t).NoFixReason; got != "prerelease" {
		t.Errorf("reason with a pre-release above the fix = %q", got)
	}
	// A watch finding keeps its action and says so too.
	w := fx.f1
	w.Level = store.LevelWatch
	_, _, err := fx.st.SaveFinding(ctx, &w)
	must(t, err)
	if r := fx.f1row(t); r.Action != store.LevelWatch || r.NoFixReason != "prerelease" {
		t.Errorf("watch = %q %q", r.Action, r.NoFixReason)
	}
	// Fixed on an older line only; a newer stable release is no evidence of the fix.
	f := fx.f1
	f.FixedIn = "1.97.3"
	_, _, err = fx.st.SaveFinding(ctx, &f)
	must(t, err)
	put(source.Release{Version: "1.98.5"})
	if r := fx.f1row(t); r.Action != "nofix" || r.NoFixReason != "older-line" {
		t.Errorf("older-line = %q %q", r.Action, r.NoFixReason)
	}
}

// TestNoFix_noImage: f1 whose fix release has no image yet is nofix for reason noimage and names that release; once
// the image is out it is now again.
func TestNoFix_noImage(t *testing.T) {
	fx := newFixture(t)
	_, err := fx.st.PutReleases(ctx, "litellm", "litellm", []source.Release{{Version: "1.98.4"},
		{Version: "1.99.2", NoImage: true}, {Version: "1.99.1", NoImage: true}}, now)
	must(t, err)
	if r := fx.f1row(t); r.Action != "nofix" || r.NoFixReason != "noimage" || r.NoFixRelease != "1.99.1" {
		t.Errorf("f1 = action %q reason %q release %q; want nofix noimage 1.99.1", r.Action, r.NoFixReason,
			r.NoFixRelease)
	}
	_, err = fx.st.PutReleases(ctx, "litellm", "litellm", []source.Release{{Version: "1.99.1"}}, now)
	must(t, err)
	// FixedIn is 1.99.0, which never shipped: the release to install is 1.99.1.
	if r := fx.f1row(t); r.Action != store.LevelNow || r.FixRelease != "1.99.1" {
		t.Errorf("f1 with the image out = action %q release %q", r.Action, r.FixRelease)
	}
}
