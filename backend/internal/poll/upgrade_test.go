package poll

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
	"github.com/trick77/radar/internal/watch"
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
	if got := checkVersion(idx, nil, "1.2"); got.affected != nil || got.unknown != nil {
		t.Errorf("check without packages = %+v", got)
	}

	ck := newChecker(idx)
	tg := Target{Component: store.Component{Name: "litellm"}, Packages: []source.PackageRef{litellmPkg}}
	first := ck.version(tg, "1.2")
	delete(idx, litellmPkg) // a memoised answer does not read the index again
	if again := ck.version(tg, "1.2"); !slices.Equal(again.affected, first.affected) {
		t.Errorf("memoised check = %+v", again)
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
		{"near the top of its line", stable, []string{"1.0.13"}, join(seq(10, 14), higher)},
		{"several running", stable, []string{"1.5.0", "1.0.1"}, join(seq(0, 14), higher)},
		{"higher running below the lowest", stable, []string{"1.0.6", "1.0.5"}, join(seq(2, 14), higher)},
		{"sparse list", []string{"1.0.3", "1.0.0"}, []string{"1.0.3"}, []string{"1.0.0", "1.0.3"}},
		{"running above the latest", stable, []string{"3.0.0"}, []string{"3.0.0"}},
		{"none running", stable, nil, []string{"1.3.0", "1.4.0", "1.5.0", "1.6.0", "1.7.0", "2.0.1"}},
		{"unparsable running", stable, []string{"bogus", "1.7.0"}, []string{"1.7.0", "2.0.0", "2.0.1", "bogus"}},
		{"only unparsable running", stable, []string{"bogus"},
			[]string{"1.3.0", "1.4.0", "1.5.0", "1.6.0", "1.7.0", "2.0.1", "bogus"}},
		{"running not in stable", []string{"1.0.0", "1.0.2", "1.1.0"}, []string{"1.0.1"},
			[]string{"1.0.0", "1.0.1", "1.0.2", "1.1.0"}},
		{"nothing", nil, nil, []string{}},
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

	var many []string
	hit := map[string]int{"1.0.0": 1}
	for i := 1; i <= 30; i++ {
		v := fmt.Sprintf("1.0.%d", i)
		many = append(many, v)
		hit[v] = 1
	}
	hit["1.0.26"] = 0 // the 26th candidate: beyond the cap
	if got := cleanTarget(vercmp.PEP440, many, "1.0.0", hitsOf(hit)); got != "" {
		t.Errorf("cap reached = %q", got)
	}
	hit["1.0.25"] = 0
	if got := cleanTarget(vercmp.PEP440, many, "1.0.0", hitsOf(hit)); got != "1.0.25" {
		t.Errorf("last candidate within the cap = %q", got)
	}
}

func TestSameCount(t *testing.T) {
	one, two, otherOne := 1, 2, 1
	if !sameCount(nil, nil) || sameCount(&one, nil) || sameCount(nil, &one) || sameCount(&one, &two) ||
		!sameCount(&one, &otherOne) {
		t.Error("sameCount")
	}
}

// WordPress core advisories are fetched per version, on the first pass for the running ones only: the other
// checked versions are incomplete until a later pass fetches them.
func TestWordPressReleaseChecks(t *testing.T) {
	wp := watch.Product{ID: "wp", Name: "WordPress", Kind: watch.KindWordPress, Running: []string{"7.1.5"}}
	e := newEnv(t, wp)
	e.src.releases["wp/wp"] = []source.Release{{Version: "7.1.4"}, {Version: "7.1.5"}, {Version: "7.1.6"}}
	e.run(t, e.p.PassFast)
	got, err := e.st.ReleaseChecks(ctx, "wp")
	if err != nil {
		t.Fatal(err)
	}
	complete := map[string]bool{}
	for _, c := range got {
		complete[c.Version] = c.Complete
	}
	if len(got) != 3 || !complete["7.1.5"] || complete["7.1.4"] || complete["7.1.6"] {
		t.Errorf("release checks = %+v", got)
	}
}

// An unparsable running version gets no row, a core fetch of a version outside the window is dropped, and without
// a self component of a known scheme the stored checks and core fetches are dropped.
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

	for _, targets := range [][]Target{
		nil,
		{{Component: store.Component{Name: "x", Role: store.RoleManaged}, Packages: []source.PackageRef{litellmPkg}}},
		{{Component: self}},
	} {
		if err := e.p.checkReleases(ctx, ps, prod, tg, nil, ck); err != nil {
			t.Fatal(err)
		}
		fetch("1.0")
		ps.changed = false
		if err := e.p.checkReleases(ctx, ps, prod, targets, nil, ck); err != nil {
			t.Fatal(err)
		}
		got, err := e.st.ReleaseChecks(ctx, "litellm")
		if err != nil || len(got) != 0 || !ps.changed {
			t.Errorf("release checks of %+v = %+v, %v", targets, got, err)
		}
		if fs, err := e.st.CoreFetches(ctx, "litellm"); err != nil || len(fs) != 0 {
			t.Errorf("core fetches of %+v = %+v, %v", targets, fs, err)
		}
	}

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "closed.db"))
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	closed := New(Options{Store: st, Sources: newFake()})
	if err := closed.checkReleases(ctx, ps, prod, tg, nil, ck); err == nil {
		t.Error("checkReleases on a closed store succeeded")
	}
	if err := closed.checkReleases(ctx, ps, prod, nil, nil, ck); err == nil {
		t.Error("dropping the checks on a closed store succeeded")
	}
	if _, err := e.st.DB().ExecContext(ctx, `DROP TABLE core_fetch`); err != nil {
		t.Fatal(err)
	}
	if err := e.p.checkReleases(ctx, ps, prod, nil, nil, ck); err == nil {
		t.Error("dropping the checks without the core fetches succeeded")
	}
}

// A target's releases are read once, its stable list derived once; a failed read is an error.
func TestTargetReleases(t *testing.T) {
	e := newEnv(t, litellmProduct)
	if _, err := e.st.PutReleases(ctx, "litellm", "litellm", []source.Release{{Version: "1.1"}, {Version: "1.0"},
		{Version: "1.2rc1"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	r := &targetReleases{st: e.st, productID: "litellm", component: "litellm"}
	if s, err := r.stableSorted(ctx, vercmp.PEP440); err != nil || !slices.Equal(s, []string{"1.0", "1.1"}) {
		t.Errorf("stable = %v, %v", s, err)
	}
	if _, err := e.st.DB().ExecContext(ctx, `DELETE FROM release`); err != nil {
		t.Fatal(err)
	}
	if all, err := r.all(ctx); err != nil || len(all) != 3 {
		t.Errorf("releases read again: %v, %v", all, err)
	}
	if s, _ := r.stableSorted(ctx, vercmp.PEP440); len(s) != 2 {
		t.Errorf("stable derived again: %v", s)
	}

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "closed.db"))
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	closed := &targetReleases{st: st, productID: "litellm", component: "litellm"}
	if _, err := closed.stableSorted(ctx, vercmp.PEP440); err == nil {
		t.Error("stable of a closed store succeeded")
	}
}

func TestOtherHits(t *testing.T) {
	c := check{affected: []string{"A", "B"}, unknown: []string{"C"}}
	if otherHits(c, "A") != 1 || otherHits(c, "C") != 2 || otherHits(check{}, "A") != 0 {
		t.Error("otherHits")
	}
}
