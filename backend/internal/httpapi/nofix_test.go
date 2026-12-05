package httpapi

import (
	"slices"
	"testing"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
)

// TestNoFix_countsAndRowLevel: f1 (litellm, now, fixed in 1.99.0) has only a release candidate to go to, so it is
// counted and shown as nofix; f3 (boot, soon, a managed component's fix) stays soon. A stable 1.99.0 makes f1 now
// again by itself.
func TestNoFix_countsAndRowLevel(t *testing.T) {
	fx := newFixture(t)
	_, err := fx.st.PutReleases(ctx, "litellm", "litellm", []source.Release{{Version: "1.98.4"},
		{Version: "1.99.0rc1", Prerelease: true}}, now)
	must(t, err)

	var ov Overview
	fx.getJSON(t, "/api/v1/overview", &ov)
	if want := (Counts{Soon: 1, NoFix: 1, Watch: 1}); ov.Counts != want {
		t.Errorf("overview counts = %+v, want %+v", ov.Counts, want)
	}
	rows := map[string]ProductRow{}
	for _, p := range ov.Products {
		rows[p.ID] = p
	}
	if r := rows["litellm"]; r.Level != "nofix" || r.Counts != (Counts{NoFix: 1, Watch: 1}) ||
		r.Newest == nil || r.Newest.Level != "nofix" {
		t.Errorf("litellm row = level %q counts %+v newest %+v", r.Level, r.Counts, r.Newest)
	}
	if r := rows["boot"]; r.Level != store.LevelSoon || r.Counts != (Counts{Soon: 1}) {
		t.Errorf("boot row = level %q counts %+v", r.Level, r.Counts)
	}

	var d ProductDetail
	fx.getJSON(t, "/api/v1/products/litellm", &d)
	if d.Product.Level != "nofix" {
		t.Errorf("detail level = %q", d.Product.Level)
	}
	for _, f := range d.Findings {
		want := f.Level
		if f.ID == fx.f1.ID {
			want = "nofix"
			if f.Level != store.LevelNow {
				t.Errorf("f1 stored level = %q, want now", f.Level)
			}
		}
		if f.Action != want {
			t.Errorf("finding %s action = %q, want %q", f.VulnID, f.Action, want)
		}
	}
	if len(d.Components) != 1 || d.Components[0].Counts != (Counts{NoFix: 1, Watch: 1}) {
		t.Errorf("components = %+v", d.Components)
	}

	findings := func(query string) []int64 {
		t.Helper()
		var got FindingList
		fx.getJSON(t, "/api/v1/findings?"+query, &got)
		return findingIDs(got.Findings)
	}
	for query, want := range map[string][]int64{
		"level=nofix": {fx.f1.ID},
		"level=now":   {},
		"level=soon":  {fx.f3.ID},
		// by action: soon before nofix before watch
		"": {fx.f3.ID, fx.f1.ID, fx.f2.ID},
	} {
		if got := findings(query); !slices.Equal(got, want) {
			t.Errorf("findings?%s = %v, want %v", query, got, want)
		}
	}
	var v VulnDetail
	fx.getJSON(t, "/api/v1/vulns/GHSA-aaaa-bbbb-cccc", &v)
	if v.Level != "nofix" {
		t.Errorf("vuln level = %q, want nofix", v.Level)
	}

	_, err = fx.st.PutReleases(ctx, "litellm", "litellm", []source.Release{{Version: "1.99.0"}}, now)
	must(t, err)
	if got := findings("level=now"); !slices.Equal(got, []int64{fx.f1.ID}) {
		t.Errorf("findings?level=now with a stable fix = %v", got)
	}
	if got := findings("level=nofix"); len(got) != 0 {
		t.Errorf("findings?level=nofix with a stable fix = %v", got)
	}
	v = VulnDetail{}
	fx.getJSON(t, "/api/v1/vulns/GHSA-aaaa-bbbb-cccc", &v)
	if v.Level != store.LevelNow {
		t.Errorf("vuln level with a stable fix = %q, want now", v.Level)
	}
	ov = Overview{}
	fx.getJSON(t, "/api/v1/overview", &ov)
	if want := (Counts{Now: 1, Soon: 1, Watch: 1}); ov.Counts != want {
		t.Errorf("overview counts with a stable fix = %+v, want %+v", ov.Counts, want)
	}
	var list FindingList
	fx.getJSON(t, "/api/v1/findings?product=litellm", &list)
	for _, f := range list.Findings {
		if f.ID == fx.f1.ID && f.Action != store.LevelNow {
			t.Errorf("f1 action with a stable fix = %q", f.Action)
		}
	}
}

// TestNoFix_reason: f1 (litellm 1.98.4, now, fixed in 1.99.0) says why it has no stable fix, on the findings route
// and the vuln page; other findings carry no reason.
func TestNoFix_reason(t *testing.T) {
	fx := newFixture(t)
	put := func(rs ...source.Release) {
		t.Helper()
		_, err := fx.st.PutReleases(ctx, "litellm", "litellm", rs, now)
		must(t, err)
	}
	reason := func() map[int64]string {
		t.Helper()
		var list FindingList
		fx.getJSON(t, "/api/v1/findings", &list)
		out := map[int64]string{}
		for _, f := range list.Findings {
			out[f.ID] = f.NoFixReason
		}
		var v VulnDetail
		fx.getJSON(t, "/api/v1/vulns/GHSA-aaaa-bbbb-cccc", &v)
		for _, f := range v.Findings {
			if f.ID == fx.f1.ID && f.NoFixReason != out[f.ID] {
				t.Errorf("vuln page reason = %q, findings route %q", f.NoFixReason, out[f.ID])
			}
		}
		return out
	}
	// A release candidate below the fix, nothing at or above it: the fix's release is not known.
	put(source.Release{Version: "1.98.4"}, source.Release{Version: "1.99.0rc1", Prerelease: true})
	if got := reason(); got[fx.f1.ID] != "unknown" || got[fx.f2.ID] != "" || got[fx.f3.ID] != "" {
		t.Errorf("reasons = %v", got)
	}
	put(source.Release{Version: "1.99.1rc1", Prerelease: true})
	if got := reason()[fx.f1.ID]; got != "prerelease" {
		t.Errorf("reason with a pre-release above the fix = %q", got)
	}
	// Fixed on an older line only; a newer stable release is no evidence of the fix.
	f := fx.f1
	f.FixedIn = "1.97.3"
	_, _, err := fx.st.SaveFinding(ctx, &f)
	must(t, err)
	put(source.Release{Version: "1.98.5"})
	if got := reason()[fx.f1.ID]; got != "older-line" {
		t.Errorf("older-line reason = %q", got)
	}
	// Nor is the finding's clean version, a stable release above the running one: still older-line.
	f.CleanIn = "1.98.5"
	_, _, err = fx.st.SaveFinding(ctx, &f)
	must(t, err)
	var list FindingList
	fx.getJSON(t, "/api/v1/findings?product=litellm", &list)
	for _, r := range list.Findings {
		if r.ID == fx.f1.ID && (r.Action != "nofix" || r.NoFixReason != "older-line") {
			t.Errorf("f1 with a clean newer release = %q %q", r.Action, r.NoFixReason)
		}
	}
}

// TestNoFix_noImage: f1 (litellm 1.98.4, now, fixed in 1.99.0) whose fix release has no image yet is nofix for
// reason noimage and names that release; once the image is out it is now again.
func TestNoFix_noImage(t *testing.T) {
	fx := newFixture(t)
	_, err := fx.st.PutReleases(ctx, "litellm", "litellm", []source.Release{{Version: "1.98.4"},
		{Version: "1.99.0rc1", Prerelease: true}, {Version: "1.99.2", NoImage: true}, {Version: "1.99.1", NoImage: true}}, now)
	must(t, err)
	f1 := func() FindingRow {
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
	if r := f1(); r.Action != "nofix" || r.NoFixReason != "noimage" || r.NoFixRelease != "1.99.1" {
		t.Errorf("f1 = action %q reason %q release %q; want nofix noimage 1.99.1", r.Action, r.NoFixReason,
			r.NoFixRelease)
	}
	_, err = fx.st.PutReleases(ctx, "litellm", "litellm", []source.Release{{Version: "1.99.1"}}, now)
	must(t, err)
	if r := f1(); r.Action != store.LevelNow || r.NoFixReason != "" || r.NoFixRelease != "" {
		t.Errorf("f1 with the image out = action %q reason %q release %q", r.Action, r.NoFixReason, r.NoFixRelease)
	}
}
