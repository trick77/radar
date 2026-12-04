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
		{"fixed_in below running's line, newer stable", []store.Release{rel("2.4.9", false, false),
			rel("2.5.1", false, false), rel("2.5.2", false, false)}, finding("bazarr", "2.5.1", "2.4.9"), true,
			"2.5.2"},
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
