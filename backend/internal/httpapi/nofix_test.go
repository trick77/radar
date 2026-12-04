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
