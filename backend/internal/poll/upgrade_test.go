package poll

import (
	"fmt"
	"slices"
	"testing"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
)

func TestCheckVersion(t *testing.T) {
	adv := func(src string, rs ...vercmp.Range) source.Advisory {
		return source.Advisory{Source: src, ID: src, Affected: []source.Affected{{Package: litellmPkg, Ranges: rs}}}
	}
	idx := recordIndex{litellmPkg: {
		{vulnID: "V3", adv: adv("a", vercmp.Range{Introduced: "1.0", Fixed: "1.5"})},
		{vulnID: "V1", adv: adv("b", vercmp.Range{Introduced: "1.0"})},
		{vulnID: "V2", adv: adv("c")}, // no ranges: unknown for every version
		{vulnID: "V0", adv: adv("d")},
		{vulnID: "V4", adv: adv("e", vercmp.Range{Introduced: "2.0"})},
	}}
	got := checkVersion(idx, []source.PackageRef{litellmPkg}, "1.2")
	if !slices.Equal(got.affected, []string{"V1", "V3"}) || !slices.Equal(got.unknown, []string{"V0", "V2"}) {
		t.Errorf("check = %+v", got)
	}
}

func TestWindow(t *testing.T) {
	var stable []string
	for i := range 15 {
		stable = append(stable, fmt.Sprintf("1.0.%d", i))
	}
	stable = append(stable, "1.1.0", "1.1.1", "1.2.0", "1.3.0", "1.4.0", "1.5.0", "1.6.0", "1.7.0", "2.0.0", "2.0.1")
	seq := func(from, to int) []string {
		var out []string
		for i := from; i <= to; i++ {
			out = append(out, fmt.Sprintf("1.0.%d", i))
		}
		return out
	}
	join := func(parts ...[]string) []string { return slices.Concat(parts...) }
	higher := stable[15:] // every release above the 1.0 line
	for _, c := range []struct {
		name    string
		stable  []string
		running []string
		want    []string
	}{
		{"all above across lines, three below", stable, []string{"1.0.5"}, join(seq(2, 14), higher)},
		{"several running", stable, []string{"1.5.0", "1.0.1"}, join(seq(0, 14), higher)},
		{"none running", stable, nil, []string{"1.3.0", "1.4.0", "1.5.0", "1.6.0", "1.7.0", "2.0.1"}},
		{"unparsable running", stable, []string{"bogus", "1.7.0"}, []string{"1.7.0", "2.0.0", "2.0.1", "bogus"}},
		{"running not in stable", []string{"1.0.0", "1.0.2", "1.1.0"}, []string{"1.0.1"},
			[]string{"1.0.0", "1.0.1", "1.0.2", "1.1.0"}},
	} {
		if got := window(vercmp.PEP440, c.stable, c.running); !slices.Equal(got, c.want) {
			t.Errorf("%s: window = %v\nwant %v", c.name, got, c.want)
		}
	}
}

func TestCleanTarget(t *testing.T) {
	hitsOf := func(m map[string]int) func(string) int { return func(v string) int { return m[v] } }
	stable := []string{"1.0", "1.1", "1.2", "1.3"}
	if got := cleanTarget(vercmp.PEP440, stable, "1.0", hitsOf(nil)); got != "1.0" {
		t.Errorf("fix clean = %q", got)
	}
	if got := cleanTarget(vercmp.PEP440, stable, "1.0", hitsOf(map[string]int{"1.0": 1, "1.1": 2})); got != "1.2" {
		t.Errorf("next clean = %q", got)
	}
	all := map[string]int{"1.0": 1, "1.1": 1, "1.2": 1, "1.3": 1}
	if got := cleanTarget(vercmp.PEP440, stable, "1.0", hitsOf(all)); got != "" {
		t.Errorf("none clean = %q", got)
	}
	if got := cleanTarget(vercmp.PEP440, []string{"1.0.4", "1.0.6"}, "1.0.5",
		hitsOf(map[string]int{"1.0.4": 0, "1.0.5": 1})); got != "1.0.6" {
		t.Errorf("fix not in the release list = %q", got)
	}
}

// An unparsable running version gets no row, a core fetch of a version outside the window is dropped, and without
// a self component the stored checks and core fetches are dropped.
func TestCheckReleasesSkips(t *testing.T) {
	e := newEnv(t, litellmProduct)
	ps := e.p.begin()
	prod := e.product(t, "litellm")
	ck := newChecker(recordIndex{})
	self := store.Component{Name: "litellm", Role: store.RoleSelf}
	tg := []Target{{Component: self, Packages: []source.PackageRef{litellmPkg}, Running: []string{"bogus", "1.0"}}}
	fetch := func(versions ...string) {
		t.Helper()
		for _, v := range versions {
			if err := e.st.PutCoreFetch(ctx, store.CoreFetch{ProductID: "litellm", Version: v, TriedAt: ps.now}); err != nil {
				t.Fatal(err)
			}
		}
	}
	fetch("1.0", "0.9")
	if err := e.p.checkReleases(ctx, ps, prod, tg, nil, ck); err != nil {
		t.Fatal(err)
	}
	got, err := e.st.ReleaseChecks(ctx, "litellm")
	if err != nil || len(got) != 1 || got[0].Version != "1.0" || !got[0].Complete || !ps.changed {
		t.Errorf("release checks = %+v, %v", got, err)
	}
	if fs, err := e.st.CoreFetches(ctx, "litellm"); err != nil || len(fs) != 1 || fs[0].Version != "1.0" {
		t.Errorf("core fetches = %+v, %v", fs, err)
	}

	ps.changed = false
	if err := e.p.checkReleases(ctx, ps, prod, nil, nil, ck); err != nil {
		t.Fatal(err)
	}
	got, err = e.st.ReleaseChecks(ctx, "litellm")
	if err != nil || len(got) != 0 || !ps.changed {
		t.Errorf("release checks without a self component = %+v, %v", got, err)
	}
	if fs, err := e.st.CoreFetches(ctx, "litellm"); err != nil || len(fs) != 0 {
		t.Errorf("core fetches without a self component = %+v, %v", fs, err)
	}
}
