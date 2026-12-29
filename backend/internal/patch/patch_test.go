package patch

import (
	"slices"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/store/storetest"
	"github.com/trick77/radar/internal/vercmp"
	"github.com/trick77/radar/internal/watch"
)

func rel(v string, pre, yanked bool) store.Release {
	return store.Release{Version: v, Prerelease: pre, Yanked: yanked}
}

func TestPatchable(t *testing.T) {
	// The Bazarr shape: running 1.6.2 is the latest stable, everything above it is a beta.
	betas := []store.Release{rel("1.6.1", false, false), rel("1.6.2", false, false),
		rel("1.6.3-beta.11", true, false), rel("1.6.3-beta.47", true, false)}
	with := func(rs ...store.Release) []store.Release { return append(slices.Clone(betas), rs...) }
	finding := func(component, running, fixed string) store.Finding {
		return store.Finding{Component: component, Running: running, Version: running, FixedIn: fixed,
			Level: store.LevelNow}
	}
	older := []store.Release{rel("2.4.9", false, false), rel("2.5.1", false, false), rel("2.5.2", false, false), rel("2.5.3", false, false)}
	clean := finding("bazarr", "2.5.1", "2.4.9")
	clean.CleanIn = "2.5.3"
	tests := []struct {
		name    string
		rels    []store.Release
		f       store.Finding
		want    bool
		release string
	}{
		{"stable fix above running", with(rel("1.6.3", false, false)), finding("bazarr", "1.6.2", "1.6.3-beta.11"), true, "1.6.3"},
		{"only prereleases", betas, finding("bazarr", "1.6.2", "1.6.3-beta.11"), false, ""},
		{"prerelease by its version", []store.Release{rel("1.6.2", false, false), rel("1.6.4-rc1", false, false)},
			finding("bazarr", "1.6.2", "1.6.3"), false, ""},
		{"empty fixed_in", with(rel("1.6.3", false, false)), finding("bazarr", "1.6.2", ""), false, ""},
		{"yanked stable", with(rel("1.6.3", false, true)), finding("bazarr", "1.6.2", "1.6.3-beta.11"), false, ""},
		{"lowest qualifying release", with(rel("1.6.4", false, false), rel("1.6.3", false, false)),
			finding("bazarr", "1.6.2", "1.6.3"), true, "1.6.3"},
		{"stable below fixed_in", with(rel("1.6.3", false, false)), finding("bazarr", "1.6.2", "1.6.4"), false, ""},
		// The fix landed on an older line only: a newer release shipped for another reason is no evidence of the fix.
		{"fixed_in below running's line", older, finding("bazarr", "2.5.1", "2.4.9"), false, ""},
		// Nor is the clean version: its check leaves out the finding's own vuln.
		{"fixed_in below running's line, clean newer stable", older, clean, false, ""},
		{"non-self component", betas, finding("spring-framework", "1.6.2", "6.2.2"), true, ""},
		{"non-self component, empty fixed_in", betas, finding("spring-framework", "1.6.2", ""), false, ""},
		{"no releases known", nil, finding("bazarr", "1.6.2", "1.6.3"), true, ""},
		{"no releases known, empty fixed_in", nil, finding("bazarr", "1.6.2", ""), false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := New(vercmp.Dotted, "bazarr", tt.rels)
			if got := p.Patchable(tt.f); got != tt.want {
				t.Errorf("Patchable = %v, want %v", got, tt.want)
			}
			if got := p.Release(tt.f); got != tt.release {
				t.Errorf("Release = %q, want %q", got, tt.release)
			}
		})
	}
}

func TestTarget(t *testing.T) {
	stored := New(vercmp.Dotted, "php", []store.Release{rel("8.4.0", false, false), rel("99.0-rc1", true, false)})
	stored.Libs = LibSchemes(map[string][]store.ComponentPackage{
		"tomcat": {{Ecosystem: "made-up"}, {Ecosystem: "Maven"}}, "odd": {{Ecosystem: "made-up"}}, "bare": nil})
	none := New(vercmp.Dotted, "php", nil)
	f := func(component, running, version, fixed string) store.Finding {
		return store.Finding{Component: component, Running: running, Version: version, FixedIn: fixed}
	}
	for _, tt := range []struct {
		name string
		p    Product
		f    store.Finding
		want string
		// reason is what Reason says where there is no target.
		reason string
	}{
		{"stored release", stored, f("php", "8.3.1", "8.3.1", "8.4.0RC1"), "8.4.0", ""},
		{"release list without the fix", stored, f("php", "8.3.1", "8.3.1", "100.1"), "", ReasonUnknown},
		{"no releases", none, f("php", "8.3.1", "8.3.1", "8.4.0"), "8.4.0", ""},
		{"no releases, pre-release", none, f("php", "8.3.1", "8.3.1", "8.4.0RC1"), "", ReasonPrerelease},
		{"no releases, older line", none, f("php", "8.3.1", "8.3.1", "8.2.9"), "", ReasonOlderLine},
		{"no fixed version", none, f("php", "8.3.1", "8.3.1", ""), "", ReasonUnknown},
		// A library goes by its own version, not by the product's.
		{"library", stored, f("tomcat", "80.0", "10.1.1", "10.1.2"), "10.1.2", ""},
		{"library pre-release", stored, f("tomcat", "3.0", "10.1.1", "11.0.0-M1"), "", ReasonPrerelease},
		{"library older line", stored, f("tomcat", "3.0", "10.1.1", "9.0.9"), "", ReasonOlderLine},
		{"library, unparsable", stored, f("tomcat", "3.0", "10.1.1", "next one"), "", ReasonUnknown},
		// Without a scheme nothing orders: any other version than the installed one is a fix.
		{"library of an unknown ecosystem", stored, f("odd", "3.0", "10.1.1", "10.1.2"), "10.1.2", ""},
		{"library without packages", stored, f("bare", "3.0", "10.1.1", "10.1.2"), "10.1.2", ""},
		{"library that is no component", none, f("gone", "3.0", "10.1.1", "10.1.2"), "10.1.2", ""},
		{"library of an unknown ecosystem at the fix", stored, f("odd", "3.0", "10.1.1", "10.1.1"), "", ReasonUnknown},
		{"bundled", Product{Scheme: vercmp.Semver, Bundled: true}, f("x", "1.0", "1:2-3", "1:2-4"), "1:2-4", ""},
	} {
		if got := tt.p.Target(tt.f); got != tt.want {
			t.Errorf("%s: Target = %q, want %q", tt.name, got, tt.want)
		}
		if got := tt.p.Patchable(tt.f); got != (tt.want != "") {
			t.Errorf("%s: Patchable = %v beside target %q", tt.name, got, tt.want)
		}
		if tt.reason != "" {
			if got := tt.p.Reason(tt.f); got != tt.reason {
				t.Errorf("%s: Reason = %q, want %q", tt.name, got, tt.reason)
			}
		}
	}
}

func TestUrgency(t *testing.T) {
	f := func(verdict string, triggers ...string) store.Finding {
		return store.Finding{Level: store.LevelNow, Verdict: verdict, Triggers: triggers}
	}
	kev, critical := f(store.VerdictAffected, "critical", "kev"), f(store.VerdictAffected, "critical")
	got := []int{Urgency(store.LevelNow, critical), Urgency(ActionNoFix, kev), Urgency(store.LevelSoon, critical),
		Urgency(ActionNoFix, f(store.VerdictUnknown, "kev")), Urgency(ActionNoFix, critical),
		Urgency(store.LevelWatch, critical), Urgency("clear", critical)}
	for i := 1; i < len(got); i++ {
		if got[i] >= got[i-1] {
			t.Errorf("Urgency = %v, want it falling", got)
		}
	}
	if Urgency(store.LevelNow, kev) != Urgency(store.LevelNow, critical) {
		t.Error("what can be patched now is ranked by its triggers")
	}
}

func TestShield(t *testing.T) {
	p := New(vercmp.Dotted, "bazarr", nil)
	for _, tt := range []struct {
		name string
		f    store.Finding
		want bool
	}{
		{"exploited, no fix", store.Finding{Level: store.LevelNow, Triggers: []string{"critical", "kev"}}, true},
		{"exploited, fix known", store.Finding{Level: store.LevelNow, FixedIn: "2", Triggers: []string{"kev"}}, false},
		{"not exploited", store.Finding{Level: store.LevelNow, Triggers: []string{"critical"}}, false},
		{"exploited, only a pre-release fixes it", store.Finding{Component: "bazarr", Running: "1.0", FixedIn: "1.1-rc1",
			Level: store.LevelNow, Triggers: []string{"kev"}}, true},
		{"exploited, not verified to be affected", store.Finding{Level: store.LevelNow, Verdict: store.VerdictUnknown,
			Triggers: []string{"kev"}}, false},
		{"soon", store.Finding{Level: store.LevelSoon, Triggers: []string{"exploit"}}, false},
	} {
		if got := p.Shield(tt.f); got != tt.want {
			t.Errorf("%s: Shield = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestAction(t *testing.T) {
	for _, tt := range []struct {
		level     string
		patchable bool
		want      string
	}{
		{store.LevelNow, true, store.LevelNow},
		{store.LevelNow, false, ActionNoFix},
		{store.LevelSoon, false, ActionNoFix},
		{store.LevelWatch, false, store.LevelWatch},
	} {
		if got := Action(tt.level, tt.patchable); got != tt.want {
			t.Errorf("Action(%s, %v) = %s, want %s", tt.level, tt.patchable, got, tt.want)
		}
	}
	order := []string{"clear", store.LevelWatch, ActionNoFix, store.LevelSoon, store.LevelNow}
	for i := 1; i < len(order); i++ {
		if ActionRank(order[i]) <= ActionRank(order[i-1]) {
			t.Errorf("ActionRank(%s) <= ActionRank(%s)", order[i], order[i-1])
		}
	}
}

func TestStable(t *testing.T) {
	rels := []store.Release{rel("1.10", false, false), rel("1.9", false, false), rel("1.12", false, false),
		rel("2.0-rc1", false, false), rel("2.0", true, false), rel("1.11", false, true), rel("x", false, false)}
	rels[2].NoImage = true
	if got, want := Stable(vercmp.Dotted, rels), []string{"1.9", "1.10"}; !slices.Equal(got, want) {
		t.Errorf("Stable = %v, want %v", got, want)
	}
}

func TestNoImageRelease(t *testing.T) {
	rels := []store.Release{rel("1.110.4", false, false), rel("1.112.2", false, false), rel("1.111.0", false, false),
		rel("1.111.5", false, true), rel("1.113.0rc1", true, false)}
	rels[1].NoImage, rels[2].NoImage, rels[3].NoImage = true, true, true
	p := New(vercmp.PEP440, "litellm", rels)
	f := func(fixed, running string) store.Finding {
		return store.Finding{Component: "litellm", Running: running, FixedIn: fixed, Level: store.LevelNow}
	}
	for _, tt := range []struct {
		name        string
		f           store.Finding
		release     string
		wantRelease string
		reason      string
	}{
		// The lowest image-less release at or above the fix; the yanked one never counts.
		{"lowest without image", f("1.111.1", "1.100.0"), "", "1.112.2", ReasonNoImage},
		{"a stable release with image wins", f("1.110.0", "1.100.0"), "1.110.4", "", ""},
		{"older line beats noimage", f("1.99.0", "1.110.4"), "", "", ReasonOlderLine},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := p.Release(tt.f); got != tt.release {
				t.Errorf("Release = %q, want %q", got, tt.release)
			}
			if got := p.NoImageRelease(tt.f); got != tt.wantRelease {
				t.Errorf("NoImageRelease = %q, want %q", got, tt.wantRelease)
			}
			if tt.reason != "" {
				if got := p.Reason(tt.f); got != tt.reason {
					t.Errorf("Reason = %q, want %q", got, tt.reason)
				}
			}
		})
	}
}

func TestReason(t *testing.T) {
	rels := []store.Release{rel("1.6.2", false, false), rel("1.6.3-beta.11", true, false),
		rel("1.7.0", true, false), rel("1.8.0-rc1", false, true)}
	p := New(vercmp.Dotted, "bazarr", rels)
	f := func(fixed, running string) store.Finding {
		return store.Finding{Component: "bazarr", Running: running, FixedIn: fixed, Level: store.LevelNow}
	}
	for _, tt := range []struct {
		name string
		f    store.Finding
		want string
	}{
		{"unparsable fixed_in", f("next", "1.6.2"), ReasonUnknown},
		{"fixed_in is a prerelease not stored", f("1.6.4-rc1", "1.6.2"), ReasonPrerelease},
		{"only a prerelease at or above fixed_in", f("1.6.5", "1.6.2"), ReasonPrerelease},
		{"only a yanked prerelease", f("1.7.5", "1.6.2"), ReasonUnknown},
		{"older line", f("1.5.9", "1.6.2"), ReasonOlderLine},
	} {
		if got := p.Reason(tt.f); got != tt.want {
			t.Errorf("%s: Reason = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestLoad(t *testing.T) {
	ctx := t.Context()
	st := storetest.Open(t)
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	wl := watch.Watchlist{Products: []watch.Product{
		{ID: "bazarr", Name: "Bazarr", Kind: watch.KindGitHub, Repo: "morpheus65535/bazarr",
			Running: []string{"1.6.2"}},
	}}
	if _, err := st.SyncWatchlist(ctx, wl, now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutReleases(ctx, "bazarr", "bazarr", []source.Release{{Version: "1.6.2"},
		{Version: "1.6.3-beta.11", Prerelease: true}}, now); err != nil {
		t.Fatal(err)
	}
	prods, err := st.Products(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Load(ctx, st, prods[0])
	if err != nil {
		t.Fatal(err)
	}
	f := store.Finding{Component: "bazarr", Running: "1.6.2", FixedIn: "1.6.3-beta.11", Level: store.LevelNow}
	if p.Self != "bazarr" || !slices.Equal(p.Stable, []string{"1.6.2"}) || p.Patchable(f) {
		t.Errorf("Load = %+v, patchable %v", p, p.Patchable(f))
	}
}

// An own image's finding is patchable once a fixed version is known, and that version is its release; else its
// action is nofix with reason unknown. Its versions order as semver.
func TestBundled(t *testing.T) {
	ctx := t.Context()
	st := storetest.Open(t)
	if _, err := st.UpsertImageProduct(ctx, store.ImageProduct{ID: "trick77-radar", Name: "radar",
		Image: "ghcr.io/trick77/radar"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	prods, err := st.Products(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Load(ctx, st, prods[0])
	if err != nil {
		t.Fatal(err)
	}
	if !p.Bundled || p.Scheme != vercmp.Semver || p.Self != "" || !ForProduct(prods[0]).Bundled {
		t.Fatalf("Load = %+v, ForProduct %+v", p, ForProduct(prods[0]))
	}
	fixed := store.Finding{Component: "golang.org/x/net", Running: "1.2.0", Version: "v0.22.0", FixedIn: "0.23.0",
		Level: store.LevelNow}
	if !p.Patchable(fixed) || p.Release(fixed) != "0.23.0" || Action(fixed.Level, p.Patchable(fixed)) != store.LevelNow {
		t.Errorf("with fix: patchable %v, release %q", p.Patchable(fixed), p.Release(fixed))
	}
	nofix := fixed
	nofix.FixedIn = ""
	if p.Patchable(nofix) || Action(nofix.Level, p.Patchable(nofix)) != ActionNoFix || p.Reason(nofix) != ReasonUnknown {
		t.Errorf("without fix: patchable %v, reason %q", p.Patchable(nofix), p.Reason(nofix))
	}
	if ForProduct(store.Product{Kind: string(watch.KindGo)}).Bundled {
		t.Error("a watchlist product is bundled")
	}
}
