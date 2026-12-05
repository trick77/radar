package patch

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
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
	finding := func(component, running, fixed string) store.Finding {
		return store.Finding{Component: component, Running: running, Version: running, FixedIn: fixed,
			Level: store.LevelNow}
	}
	tests := []struct {
		name    string
		rels    []store.Release
		f       store.Finding
		want    bool
		release string
	}{
		{"stable fix above running", append(slices.Clone(betas), rel("1.6.3", false, false)),
			finding("bazarr", "1.6.2", "1.6.3-beta.11"), true, "1.6.3"},
		{"only prereleases", betas, finding("bazarr", "1.6.2", "1.6.3-beta.11"), false, ""},
		{"prerelease by its version", []store.Release{rel("1.6.2", false, false), rel("1.6.4-rc1", false, false)},
			finding("bazarr", "1.6.2", "1.6.3"), false, ""},
		{"empty fixed_in", append(slices.Clone(betas), rel("1.6.3", false, false)),
			finding("bazarr", "1.6.2", ""), false, ""},
		{"unparsable fixed_in", append(slices.Clone(betas), rel("1.6.3", false, false)),
			finding("bazarr", "1.6.2", "next"), false, ""},
		{"yanked stable", append(slices.Clone(betas), rel("1.6.3", false, true)),
			finding("bazarr", "1.6.2", "1.6.3-beta.11"), false, ""},
		{"lowest qualifying release", append(slices.Clone(betas), rel("1.6.4", false, false),
			rel("1.6.3", false, false)), finding("bazarr", "1.6.2", "1.6.3"), true, "1.6.3"},
		{"stable below fixed_in", append(slices.Clone(betas), rel("1.6.3", false, false)),
			finding("bazarr", "1.6.2", "1.6.4"), false, ""},
		// The fix landed on an older line only: no stable release above the running version carries it.
		{"fixed_in below running's line", []store.Release{rel("2.4.9", false, false), rel("2.5.1", false, false)},
			finding("bazarr", "2.5.1", "2.4.9"), false, ""},
		// A newer release shipped for another reason is no evidence of the fix.
		{"fixed_in below running's line, unrelated newer stable", []store.Release{rel("2.4.9", false, false),
			rel("2.5.1", false, false), rel("2.5.2", false, false)}, finding("bazarr", "2.5.1", "2.4.9"), false, ""},
		// Nor is the clean version: its check leaves out the finding's own vuln.
		{"fixed_in below running's line, clean newer stable", []store.Release{rel("2.4.9", false, false),
			rel("2.5.1", false, false), rel("2.5.2", false, false), rel("2.5.3", false, false)},
			withClean(finding("bazarr", "2.5.1", "2.4.9"), "2.5.3"), false, ""},
		{"fixed_in below running's line, clean on the older line", []store.Release{rel("2.4.9", false, false),
			rel("2.5.1", false, false), rel("2.5.2", false, false)},
			withClean(finding("bazarr", "2.5.1", "2.4.9"), "2.4.9"), false, ""},
		{"fixed_in below running's line, clean not stored", []store.Release{rel("2.4.9", false, false),
			rel("2.5.1", false, false)}, withClean(finding("bazarr", "2.5.1", "2.4.9"), "2.5.3"), false, ""},
		{"non-self component", betas, finding("spring-framework", "1.6.2", "6.2.2"), true, ""},
		{"no releases known", nil, finding("bazarr", "1.6.2", "1.6.3"), true, ""},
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
	if !(Product{Scheme: vercmp.Dotted}).Patchable(finding("bazarr", "1.6.2", "")) {
		t.Error("a product without a self component is patchable")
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
		{store.LevelSoon, true, store.LevelSoon},
		{store.LevelSoon, false, ActionNoFix},
		{store.LevelWatch, true, store.LevelWatch},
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
	got := Stable(vercmp.Dotted, []store.Release{rel("1.10", false, false), rel("1.9", false, false),
		rel("2.0-rc1", false, false), rel("2.0", true, false), rel("1.11", false, true), rel("x", false, false)})
	if want := []string{"1.9", "1.10"}; !slices.Equal(got, want) {
		t.Errorf("Stable = %v, want %v", got, want)
	}
}

func TestStableDropsNoImage(t *testing.T) {
	rels := []store.Release{rel("1.110.4", false, false), rel("1.112.2", false, false)}
	rels[1].NoImage = true
	if got, want := Stable(vercmp.PEP440, rels), []string{"1.110.4"}; !slices.Equal(got, want) {
		t.Errorf("Stable = %v, want %v", got, want)
	}
	p := New(vercmp.PEP440, "litellm", rels)
	f := store.Finding{Component: "litellm", Running: "1.100.0", FixedIn: "1.112.0"}
	if got := p.Release(f); got != "" {
		t.Errorf("Release = %q, want none: the fix has no image yet", got)
	}
	if got := p.Reason(f); got != ReasonNoImage {
		t.Errorf("Reason = %q, want %q", got, ReasonNoImage)
	}
	if got := p.NoImageRelease(f); got != "1.112.2" {
		t.Errorf("NoImageRelease = %q, want 1.112.2", got)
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
		{"ascending, not stored order", f("1.111.0", "1.100.0"), "", "1.111.0", ReasonNoImage},
		{"a stable release with image wins", f("1.110.0", "1.100.0"), "1.110.4", "", ""},
		{"fix only in a pre-release", f("1.113.0rc1", "1.100.0"), "", "", ReasonPrerelease},
		{"older line beats noimage", f("1.99.0", "1.110.4"), "", "", ReasonOlderLine},
		{"other component", store.Finding{Component: "x", FixedIn: "1.111.0"}, "", "", ""},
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

func TestScheme(t *testing.T) {
	for kind, want := range map[string]vercmp.Scheme{"pypi": vercmp.PEP440, "maven-boot": vercmp.Maven,
		"jdk": vercmp.JDK, "php": vercmp.Dotted, "github": vercmp.Dotted} {
		if got := Scheme(kind); got != want {
			t.Errorf("Scheme(%s) = %s, want %s", kind, got, want)
		}
	}
}

func TestLoad(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "radar.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	wl := watch.Watchlist{Products: []watch.Product{
		{ID: "bazarr", Name: "Bazarr", Kind: watch.KindGitHub, Repo: "morpheus65535/bazarr",
			Running: []string{"1.6.2"}},
	}}
	if err := st.SyncWatchlist(ctx, wl, now); err != nil {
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

func TestFixedBelow(t *testing.T) {
	p := New(vercmp.Dotted, "bazarr", nil)
	for _, tt := range []struct {
		fixed, running string
		want           bool
	}{
		{"2.4.9", "2.5.1", true},
		{"2.5.1", "2.5.1", true},
		{"1.6.3-beta.11", "1.6.2", false},
		{"", "1.6.2", false},
		{"next", "1.6.2", false},
	} {
		if got := p.FixedBelow(store.Finding{FixedIn: tt.fixed, Running: tt.running}); got != tt.want {
			t.Errorf("FixedBelow(%q, %q) = %v, want %v", tt.fixed, tt.running, got, tt.want)
		}
	}
}

func withClean(f store.Finding, clean string) store.Finding {
	f.CleanIn = clean
	return f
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
		{"empty fixed_in", f("", "1.6.2"), ReasonUnknown},
		{"unparsable fixed_in", f("next", "1.6.2"), ReasonUnknown},
		{"fixed_in is a prerelease", f("1.6.3-beta.11", "1.6.2"), ReasonPrerelease},
		{"fixed_in is a prerelease not stored", f("1.6.4-rc1", "1.6.2"), ReasonPrerelease},
		{"only a prerelease at or above fixed_in", f("1.6.5", "1.6.2"), ReasonPrerelease},
		{"fixed_in not stored", f("1.9.0", "1.6.2"), ReasonUnknown},
		{"only a yanked prerelease", f("1.7.5", "1.6.2"), ReasonUnknown},
		{"older line", f("1.5.9", "1.6.2"), ReasonOlderLine},
	} {
		if got := p.Reason(tt.f); got != tt.want {
			t.Errorf("%s: Reason = %q, want %q", tt.name, got, tt.want)
		}
	}
}
