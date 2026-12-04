package poll

import (
	"context"
	"slices"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
	"github.com/trick77/radar/internal/watch"
)

// Bounds of the versions checked around the running ones.
const (
	// windowBelow and windowAbove are the releases of a running version's line checked below and above it.
	windowBelow = 3
	windowAbove = 8
	// windowLines is how many higher lines (or, without a running version, newest lines) get their latest checked.
	windowLines = 6
	// cleanCap is how many releases above a fix are tried for one without a known vulnerability.
	cleanCap = 25
)

// check is a version's known vulnerabilities: the vuln ids that affect it and those whose affectedness is unknown,
// both sorted.
type check struct{ affected, unknown []string }

// checkVersion judges ver of a component with packages pkgs against every record of idx.
func checkVersion(idx recordIndex, pkgs []source.PackageRef, ver string) check {
	var c check
	for id, vd := range judgeComponent(idx, pkgs, ver) {
		if vd.v == source.AffectedYes {
			c.affected = append(c.affected, id)
		} else {
			c.unknown = append(c.unknown, id)
		}
	}
	slices.Sort(c.affected)
	slices.Sort(c.unknown)
	return c
}

// checker memoises checkVersion per component and version for one judge run.
type checker struct {
	idx  recordIndex
	memo map[[2]string]check
}

func newChecker(idx recordIndex) *checker { return &checker{idx: idx, memo: map[[2]string]check{}} }

// version is checkVersion of ver on t's component.
func (c *checker) version(t Target, ver string) check {
	key := [2]string{t.Component.Name, ver}
	if r, ok := c.memo[key]; ok {
		return r
	}
	r := checkVersion(c.idx, t.Packages, ver)
	c.memo[key] = r
	return r
}

// schemeOf is the version scheme of a target's packages; ok is false without a package of a known ecosystem.
func schemeOf(t Target) (vercmp.Scheme, bool) {
	if len(t.Packages) == 0 {
		return "", false
	}
	return vercmp.ForEcosystem(t.Packages[0].Ecosystem)
}

// stableVersions is the releases that count as "latest": not pre-release, not yanked, parsable; ascending.
func stableVersions(sc vercmp.Scheme, rels []store.Release) []string {
	var vs []string
	for _, r := range rels {
		if r.Prerelease || r.Yanked || vercmp.Prerelease(sc, r.Version) {
			continue
		}
		vs = append(vs, r.Version)
	}
	sorted, _ := vercmp.Sort(sc, vs)
	return sorted
}

// lineGroup is one release line of a sorted version list: its versions, ascending.
type lineGroup struct {
	line string
	vs   []string
}

// groupLines splits ascending versions into their release lines, in order.
func groupLines(sc vercmp.Scheme, sorted []string) []lineGroup {
	var out []lineGroup
	for _, v := range sorted {
		l, _ := vercmp.Line(sc, v) // sorted holds parsable versions only
		if n := len(out); n > 0 && out[n-1].line == l {
			out[n-1].vs = append(out[n-1].vs, v)
			continue
		}
		out = append(out, lineGroup{line: l, vs: []string{v}})
	}
	return out
}

// window is the versions checked around the running ones, deduplicated and ascending (unparsable running versions
// last, by text): every running version; per running version, the nearest windowBelow releases below and
// windowAbove above it in its line and the line's latest; the latest of the nearest windowLines lines above the
// highest running line; the overall latest. Without a parsable running version, the latest of the newest
// windowLines lines. stable is the self component's stable releases.
func window(sc vercmp.Scheme, stable, running []string) []string {
	stable, _ = vercmp.Sort(sc, stable)
	lines := groupLines(sc, stable)
	set := map[string]bool{}
	for _, r := range running {
		set[r] = true
	}
	runSorted, _ := vercmp.Sort(sc, running)
	for _, r := range runSorted {
		l, _ := vercmp.Line(sc, r)
		for _, g := range lines {
			if g.line != l {
				continue
			}
			var below, above []string
			for _, v := range g.vs {
				if lower(sc, v, r) {
					below = append(below, v)
				} else if lower(sc, r, v) {
					above = append(above, v)
				}
			}
			for _, v := range below[max(0, len(below)-windowBelow):] {
				set[v] = true
			}
			for _, v := range above[:min(len(above), windowAbove)] {
				set[v] = true
			}
			set[g.vs[len(g.vs)-1]] = true
		}
	}
	if n := len(runSorted); n > 0 {
		top := runSorted[n-1]
		topLine, _ := vercmp.Line(sc, top)
		taken := 0
		for _, g := range lines {
			if taken == windowLines {
				break
			}
			if g.line == topLine || !lower(sc, top, g.vs[0]) {
				continue
			}
			set[g.vs[len(g.vs)-1]] = true
			taken++
		}
	} else {
		for _, g := range lines[max(0, len(lines)-windowLines):] {
			set[g.vs[len(g.vs)-1]] = true
		}
	}
	if n := len(stable); n > 0 {
		set[stable[n-1]] = true
	}
	all := make([]string, 0, len(set))
	for v := range set {
		all = append(all, v)
	}
	sorted, invalid := vercmp.Sort(sc, all)
	slices.Sort(invalid)
	return append(sorted, invalid...)
}

// cleanTarget is the version to upgrade to for a fix in fixed: fixed itself when hits(fixed) is 0, else the lowest
// stable release above fixed with no hit, out of the cleanCap lowest above it; "" when none.
func cleanTarget(sc vercmp.Scheme, stable []string, fixed string, hits func(string) int) string {
	if hits(fixed) == 0 {
		return fixed
	}
	sorted, _ := vercmp.Sort(sc, stable)
	tried := 0
	for _, v := range sorted {
		if !lower(sc, fixed, v) {
			continue
		}
		if tried == cleanCap {
			break
		}
		tried++
		if hits(v) == 0 {
			return v
		}
	}
	return ""
}

// checkReleases checks the window of prod's self component and stores it as the product's release checks; an
// unparsable version is not stored. A WordPress version other than a running one is incomplete: WPVulnerability's
// core data is fetched per running version only.
func (p *Poller) checkReleases(ctx context.Context, ps *pass, prod store.Product, targets []Target,
	compVer map[[2]string]string, ck *checker) error {
	i := slices.IndexFunc(targets, func(t Target) bool { return t.Component.Role == store.RoleSelf })
	if i < 0 {
		return nil
	}
	t := targets[i]
	sc, ok := schemeOf(t)
	if !ok {
		return nil
	}
	rels, err := p.o.Store.Releases(ctx, prod.ID, t.Component.Name)
	if err != nil {
		return err
	}
	running := selfVersions(t, compVer)
	isRunning := map[string]bool{}
	for _, v := range running {
		isRunning[v] = true
	}
	wordpress := prod.Kind == string(watch.KindWordPress)
	var rows []store.ReleaseCheck
	for _, v := range window(sc, stableVersions(sc, rels), running) {
		if !vercmp.Valid(sc, v) {
			continue
		}
		c := ck.version(t, v)
		rows = append(rows, store.ReleaseCheck{ProductID: prod.ID, Component: t.Component.Name, Version: v,
			Affected: c.affected, Unknown: c.unknown, Complete: !wordpress || isRunning[v], CheckedAt: ps.now})
	}
	changed, err := p.o.Store.PutReleaseChecks(ctx, prod.ID, rows)
	if changed {
		ps.changed = true
	}
	return err
}

// selfVersions is the self component's version at each running version: the stored component version, else the
// running version itself.
func selfVersions(t Target, compVer map[[2]string]string) []string {
	out := make([]string, 0, len(t.Running))
	for _, run := range t.Running {
		if v, ok := compVer[[2]string{run, t.Component.Name}]; ok {
			out = append(out, v)
			continue
		}
		out = append(out, run)
	}
	return out
}

// sameCount reports whether two optional counts are equal: both nil, or both set to the same number.
func sameCount(a, b *int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
