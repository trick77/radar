package poll

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
	"github.com/trick77/radar/internal/watch"
)

// Bounds of the versions checked around the running ones.
const (
	// windowBelow is the releases of a running version's line checked below it.
	windowBelow = 3
	// windowLines is how many newest lines get their latest checked without a parsable running version.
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
// last, by text): every running version; every release above the lowest parsable running version, so no version
// to upgrade to is left out; per running version, the nearest windowBelow releases below it in its line. Without a
// parsable running version, the latest of the newest windowLines lines. stable is the self component's stable
// releases.
func window(sc vercmp.Scheme, stable, running []string) []string {
	stable, _ = vercmp.Sort(sc, stable)
	lines := groupLines(sc, stable)
	set := map[string]bool{}
	for _, r := range running {
		set[r] = true
	}
	runSorted, _ := vercmp.Sort(sc, running)
	if len(runSorted) == 0 {
		for _, g := range lines[max(0, len(lines)-windowLines):] {
			set[g.vs[len(g.vs)-1]] = true
		}
	}
	for _, r := range runSorted {
		l, _ := vercmp.Line(sc, r)
		for _, g := range lines {
			if g.line != l {
				continue
			}
			var below []string
			for _, v := range g.vs {
				if lower(sc, v, r) {
					below = append(below, v)
				}
			}
			for _, v := range below[max(0, len(below)-windowBelow):] {
				set[v] = true
			}
		}
	}
	if len(runSorted) > 0 {
		for _, v := range stable {
			if lower(sc, runSorted[0], v) {
				set[v] = true
			}
		}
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

// wpRefetch is how long a successful WPVulnerability core fetch of a checked version other than a running one
// stands before the version is asked again; running versions are asked every fast pass.
const wpRefetch = 24 * time.Hour

// wpFetch is one version's last successful WPVulnerability core fetch: when (unix seconds) and the ids of the
// advisories it returned.
type wpFetch struct {
	At  int64    `json:"at"`
	IDs []string `json:"ids,omitempty"`
}

// wpFetches maps product id → version → its last successful core fetch. It is kept as JSON in the cursor of the
// wpvuln source_state row, so it is stored only by a pass whose wpvuln source succeeded; after a failed one the
// versions it fetched are asked again.
type wpFetches map[string]map[string]wpFetch

// wpPlan is one WordPress product's core fetch in a fast pass.
type wpPlan struct {
	core    source.PackageRef
	running []string
	// window is the versions of the stored release checks other than the running ones, asked those of them asked
	// this pass: the due ones, at most wpWindowPerPass.
	window, asked []string
	rec           wpFetches
}

// wpFetchRecord reads the core fetch record: the one this pass updated, else the stored one; an unreadable cursor
// counts as empty.
func (p *Poller) wpFetchRecord(ctx context.Context, ps *pass) (wpFetches, error) {
	raw := ps.cursor[SrcWPVuln]
	if raw == "" {
		st, err := p.o.Store.SourceState(ctx, SrcWPVuln)
		if err != nil {
			return nil, err
		}
		raw = st.Cursor
	}
	rec := wpFetches{}
	if err := json.Unmarshal([]byte(raw), &rec); err != nil || rec == nil {
		rec = wpFetches{}
	}
	return rec, nil
}

// wpWindowPerPass is how many window versions one fast pass asks WPVulnerability for at most; running versions do
// not count. The window holds every release above the lowest running version, dozens on an old install.
const wpWindowPerPass = 10

// planWordPress returns targets with the self component's Window set to the versions checked in the previous pass
// (other than the running ones) whose last successful core fetch is missing or wpRefetch old: at most
// wpWindowPerPass of them, the never fetched first, then the oldest fetch first; the rest wait for a later pass.
// The release checks of the current pass are made after its advisories, hence the previous pass's. targets itself
// is not changed; plan is nil without a self component with a package.
func (p *Poller) planWordPress(ctx context.Context, ps *pass, prod store.Product, targets []Target) ([]Target, *wpPlan, error) {
	i := slices.IndexFunc(targets, func(t Target) bool { return t.Component.Role == store.RoleSelf && len(t.Packages) > 0 })
	if i < 0 {
		return targets, nil, nil
	}
	self := targets[i]
	rec, err := p.wpFetchRecord(ctx, ps)
	if err != nil {
		return nil, nil, err
	}
	checks, err := p.o.Store.ReleaseChecks(ctx, prod.ID)
	if err != nil {
		return nil, nil, err
	}
	plan := &wpPlan{core: self.Packages[0], running: self.Running, rec: rec}
	// due holds the versions to ask with the time of their last fetch; never fetched sorts first, as math.MinInt64.
	type dueVersion struct {
		v  string
		at int64
	}
	var due []dueVersion
	for _, c := range checks {
		if c.Component != self.Component.Name || slices.Contains(self.Running, c.Version) {
			continue
		}
		plan.window = append(plan.window, c.Version)
		f, ok := rec[prod.ID][c.Version]
		switch {
		case !ok:
			due = append(due, dueVersion{v: c.Version, at: math.MinInt64})
		case ps.now.Sub(time.Unix(f.At, 0)) >= wpRefetch:
			due = append(due, dueVersion{v: c.Version, at: f.At})
		}
	}
	slices.SortStableFunc(due, func(a, b dueVersion) int { return cmp.Compare(a.at, b.at) })
	for _, d := range due[:min(len(due), wpWindowPerPass)] {
		plan.asked = append(plan.asked, d.v)
	}
	targets = slices.Clone(targets)
	targets[i].Window = plan.asked
	return targets, plan, nil
}

// recordWordPress logs the failed window fetches, records the pass's successful core fetches in ps's wpvuln cursor
// and merges the core advisories that share an id into one naming all their versions, plus the versions not fetched
// this pass whose last fetch returned that id: one record per advisory id is stored, so the versions of a skipped
// fetch would drop out of it. Running versions count as fetched only when the wpvuln source did not fail.
func (p *Poller) recordWordPress(ps *pass, prod store.Product, plan *wpPlan, advs map[string][]source.Advisory,
	se *SourceErrors) map[string][]source.Advisory {
	var failed map[string]error
	if se != nil {
		failed = se.Window
	}
	for _, v := range slices.Sorted(maps.Keys(failed)) {
		p.o.Log.Warn("source failed", "source", SrcWPVuln, "product", prod.ID, "version", v, logging.Err(failed[v]))
	}
	got, answered := advs[SrcWPVuln]
	fetched := map[string]bool{}
	if answered {
		if se == nil || se.Errs[SrcWPVuln] == nil {
			for _, v := range plan.running {
				fetched[v] = true
			}
		}
		for _, v := range plan.asked {
			fetched[v] = failed[v] == nil
		}
	}
	ids := map[string][]string{}
	for _, a := range got {
		for _, v := range coreVersions(a, plan.core) {
			if fetched[v] {
				ids[v] = append(ids[v], a.ID)
			}
		}
	}
	prior := plan.rec[prod.ID]
	now := map[string]wpFetch{}
	extra := map[string][]string{}
	for _, v := range slices.Concat(plan.running, plan.window) {
		if fetched[v] {
			slices.Sort(ids[v])
			now[v] = wpFetch{At: ps.now.Unix(), IDs: slices.Compact(ids[v])}
			continue
		}
		if f, ok := prior[v]; ok {
			now[v] = f
			for _, id := range f.IDs {
				extra[id] = append(extra[id], v)
			}
		}
	}
	plan.rec[prod.ID] = now
	b, _ := json.Marshal(plan.rec) // maps of strings and ints always marshal
	ps.cursor[SrcWPVuln] = string(b)
	if answered {
		advs[SrcWPVuln] = mergeCore(got, plan.core, extra)
	}
	return advs
}

// coreVersions is the versions a per-version WPVulnerability core advisory names (one affected entry on core, no
// ranges); nil for any other advisory.
func coreVersions(a source.Advisory, core source.PackageRef) []string {
	if len(a.Affected) != 1 || a.Affected[0].Package != core || len(a.Affected[0].Ranges) > 0 {
		return nil
	}
	return a.Affected[0].Versions
}

// mergeCore merges the per-version core advisories of one id into the first of them, naming their versions plus
// extra[id], sorted; other advisories pass unchanged. The input is not modified.
func mergeCore(advs []source.Advisory, core source.PackageRef, extra map[string][]string) []source.Advisory {
	out := make([]source.Advisory, 0, len(advs))
	at := map[string]int{}
	for _, a := range advs {
		vs := coreVersions(a, core)
		if len(vs) == 0 {
			out = append(out, a)
			continue
		}
		if i, ok := at[a.ID]; ok {
			out[i].Affected[0].Versions = append(out[i].Affected[0].Versions, vs...)
			continue
		}
		af := a.Affected[0]
		af.Versions = slices.Concat(vs, extra[a.ID])
		a.Affected = []source.Affected{af}
		at[a.ID] = len(out)
		out = append(out, a)
	}
	for _, i := range at {
		vs := out[i].Affected[0].Versions
		slices.Sort(vs)
		out[i].Affected[0].Versions = slices.Compact(vs)
	}
	return out
}

// checkReleases checks the window of prod's self component and stores it as the product's release checks; an
// unparsable version is not stored. A WordPress version is complete when it is running or a WPVulnerability core
// fetch of it succeeded (wpFetches): the core data comes per version.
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
	wordpress := prod.Kind == string(watch.KindWordPress)
	var coreFetched map[string]wpFetch
	if wordpress {
		rec, err := p.wpFetchRecord(ctx, ps)
		if err != nil {
			return err
		}
		coreFetched = rec[prod.ID]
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
	start := time.Now()
	var rows []store.ReleaseCheck
	for _, v := range window(sc, stableVersions(sc, rels), running) {
		if !vercmp.Valid(sc, v) {
			continue
		}
		c := ck.version(t, v)
		_, fetched := coreFetched[v]
		rows = append(rows, store.ReleaseCheck{ProductID: prod.ID, Component: t.Component.Name, Version: v,
			Affected: c.affected, Unknown: c.unknown, Complete: !wordpress || isRunning[v] || fetched,
			CheckedAt: ps.now})
	}
	p.o.Log.Debug("release checks", "product", prod.ID, "versions", len(rows), "took", time.Since(start))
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
