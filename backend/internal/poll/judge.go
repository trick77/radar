package poll

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/trick77/radar/internal/level"
	"github.com/trick77/radar/internal/patch"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
	"github.com/trick77/radar/internal/watch"
)

// candidate is one non-withdrawn source record of a vuln, as the advisory Match reads.
type candidate struct {
	vulnID string
	adv    source.Advisory
}

// recordIndex maps a package to the records with an Affected entry for it.
type recordIndex map[source.PackageRef][]candidate

// advisoryFromRecord turns a stored record back into the advisory it was stored from.
func advisoryFromRecord(r store.SourceRecord) source.Advisory {
	return source.Advisory{
		Source: r.Source, ID: r.SourceID, Aliases: r.Aliases, Summary: r.Summary, Details: r.Details, URL: r.URL,
		Published: r.Published, Modified: r.Modified, Severity: r.Severity, CVSSScore: r.CVSSScore,
		CVSSVector: r.CVSSVector, CWEs: r.CWEs, Withdrawn: r.Withdrawn, Affected: r.Affected, Raw: r.Raw,
	}
}

// buildIndex reads every non-withdrawn record once.
func (p *Poller) buildIndex(ctx context.Context) (recordIndex, error) {
	ids, err := p.o.Store.VulnIDs(ctx)
	if err != nil {
		return nil, err
	}
	idx := recordIndex{}
	for _, id := range ids {
		recs, err := p.o.Store.Records(ctx, id)
		if err != nil {
			return nil, err
		}
		for _, r := range recs {
			if r.Withdrawn {
				continue
			}
			adv := advisoryFromRecord(r)
			seen := map[source.PackageRef]bool{}
			for _, af := range r.Affected {
				if seen[af.Package] {
					continue
				}
				seen[af.Package] = true
				idx[af.Package] = append(idx[af.Package], candidate{vulnID: id, adv: adv})
			}
		}
	}
	return idx, nil
}

// judgeAll judges every product, then sets the baseline of each product whose first complete scan is done (ready),
// and of each component added to an already baselined product once the same holds.
func (p *Poller) judgeAll(ctx context.Context, ps *pass) error {
	idx, err := p.buildIndex(ctx)
	if err != nil {
		return err
	}
	prods, err := p.o.Store.Products(ctx)
	if err != nil {
		return err
	}
	for _, prod := range prods {
		var compBase map[string]time.Time // nil while the product itself waits for its baseline
		if prod.BaselineAt != nil {
			if compBase, err = p.o.Store.ComponentBaselines(ctx, prod.ID); err != nil {
				return err
			}
		}
		judgedNames, err := p.judgeProduct(ctx, ps, idx, prod, compBase)
		if err != nil {
			return err
		}
		if prod.BaselineAt == nil {
			if !p.ready(prod.ID, prod) {
				continue
			}
			// A component not judged yet stays out: once it is, its findings take the component-summary path.
			if err := p.o.Store.SetBaselineFor(ctx, prod.ID, ps.now, judgedNames); err != nil {
				return err
			}
			ps.changed = true
			continue
		}
		for _, name := range judgedNames {
			if _, ok := compBase[name]; ok {
				continue
			}
			key := prod.ID + "\x00" + name
			if p.ingestAt[key] == 0 { // judged with complete advisories for the first time now
				p.note(key, prod)
				continue
			}
			if !p.ready(key, prod) {
				continue
			}
			if err := p.o.Store.SetComponentBaseline(ctx, prod.ID, name, ps.now); err != nil {
				return err
			}
			ps.changed = true
		}
	}
	return nil
}

// complete reports whether a product's latest advisory fetches all succeeded: the fast sources and, for a product
// NVD serves, NVD; for an own image also its content scan and the bundled advisories (imageOK).
func (p *Poller) complete(prod store.Product) bool {
	if prod.Kind == store.KindImage && !p.imageOK[prod.ID] {
		return false
	}
	return p.fastOK[prod.ID] && (!needsNVD(prod) || p.slowOK[prod.ID])
}

// noteIngest records the step at which a product's advisories were first complete.
func (p *Poller) noteIngest(prod store.Product) { p.note(prod.ID, prod) }

// note records under key (a product id, or product id NUL component name) the step at which prod's advisories were
// first complete; a recorded step is kept.
func (p *Poller) note(key string, prod store.Product) {
	if p.ingestAt[key] != 0 || !p.complete(prod) {
		return
	}
	p.seq++
	p.ingestAt[key] = p.seq
}

// ready reports whether the first complete scan of key (a product, or a component added to a baselined product)
// is done since this process started: prod's advisories are complete, and a slow pass (KEV, nuclei) and a daily
// pass (EPSS, Red Hat) completed their signal feeds after key's advisories were first complete. Signal states of
// earlier runs do not count: a product added to a running install would be baselined on its first fast pass and its
// old findings would then arrive one by one as the signals are applied.
func (p *Poller) ready(key string, prod store.Product) bool {
	at := p.ingestAt[key]
	return at != 0 && p.complete(prod) && p.slowAt > at && p.dailyAt > at
}

// verdict is a vuln's judgement against one component version. last is the highest LastAffected bound of the
// affected ranges that hold the version, for a fix target when no record names a fixed version.
type verdict struct {
	v     source.Verdict
	fixed string
	last  string
}

// findingKey identifies a finding within a product.
type findingKey struct{ vuln, component, running string }

// judged is one verdict of a judge run, saved once every verdict of the product is known.
type judged struct {
	key      findingKey
	t        Target
	ver      string
	vd       verdict
	quiet    bool // the product or the component waits for its baseline
	old      store.Finding
	had      bool
	inherits *store.Finding // the finding of the running version this one replaces
	fixKnown *int           // affected advisories hitting the fix; nil when not checked
	cleanIn  string         // the lowest checked version at or above the fix with none known
	deploy   string         // the own image's newest release, when that no longer has the vuln
}

// judgeProduct judges every running version and component of prod: findings are saved, the open findings no longer
// produced are resolved. It returns the components judged at one running version at least: a managed library the
// BOM gave no version for, or a plugin without a stored release, is not judged yet. compBase holds the baselined
// components of a baselined product (nil while the product waits for its own baseline); the findings of a component
// missing from it are saved as baseline findings without activity, so the alerter summarises them once.
// A component bundled in an own image is judged at its version per running version (none stored: skipped), under
// its ecosystem's bundled scheme, with the fixed version the advisories name and nothing searched in releases; it
// is never returned (no component baseline) and is quiet only while the product has no baseline. Where the image's
// contents are not stored yet (bundledHold) its findings are neither produced nor resolved.
// A new finding of a vuln and component whose finding at another running version is resolved in the same run (the
// running version changed) inherits that finding's baseline, first_seen, alerts and mute, without activity.
func (p *Poller) judgeProduct(ctx context.Context, ps *pass, idx recordIndex, prod store.Product,
	compBase map[string]time.Time) (judgedNames []string, err error) {
	st := p.o.Store
	targets, err := p.targets(ctx, prod)
	if err != nil {
		return nil, err
	}
	cvs, err := st.ComponentVersions(ctx, prod.ID)
	if err != nil {
		return nil, err
	}
	compVer, upstream := map[[2]string]string{}, map[[2]string]bool{}
	for _, cv := range cvs {
		compVer[[2]string{cv.Running, cv.Component}] = cv.Version
		upstream[[2]string{cv.Running, cv.Component}] = cv.Upstream != ""
	}
	newest, _, err := st.ImageRelease(ctx, prod.ID)
	if err != nil {
		return nil, err
	}
	openList, err := st.Findings(ctx, store.FindingQuery{ProductID: prod.ID})
	if err != nil {
		return nil, err
	}
	open := map[findingKey]store.Finding{}
	for _, f := range openList {
		open[findingKey{f.VulnID, f.Component, f.Running}] = f
	}
	produced := map[findingKey]bool{}
	hold, err := p.bundledHold(ctx, prod)
	if err != nil {
		return nil, err
	}
	for key := range open {
		if hold != nil && hold(key.running, key.component) {
			produced[key] = true // contents not stored yet: the finding stays as it is
		}
	}
	ck := newChecker(idx)
	// A clean upgrade target is searched in the self component's releases only where those are what gets
	// installed: not for a Boot product (its managed libraries move with it), not for WordPress (its core advisories
	// cover the running versions only).
	searchClean := prod.Kind != string(watch.KindWordPress) &&
		!slices.ContainsFunc(targets, func(t Target) bool { return t.Component.Role == store.RoleManaged })
	var todo []judged
	for _, t := range targets {
		// the component's releases, read when a fix target is needed
		rels := &targetReleases{st: st, productID: prod.ID, component: t.Component.Name}
		pluginVer := ""
		if t.Component.Role == store.RolePlugin {
			if pluginVer, err = p.latestRelease(ctx, prod.ID, t); err != nil {
				return nil, err
			}
			if pluginVer == "" {
				continue // not judged yet: it stays out of the baseline until it is
			}
		}
		bundled := isBundled(t)
		_, baselined := compBase[t.Component.Name]
		quiet := !baselined // the product or this component waits for its baseline
		if bundled {
			// A bundled component has no baseline of its own: one appearing after the product's is news.
			quiet = prod.BaselineAt == nil
		}
		judgedAny := false
		for _, run := range t.Running {
			if bundled && hold != nil && hold(run, t.Component.Name) {
				continue
			}
			ver, ok := compVer[[2]string{run, t.Component.Name}]
			switch {
			case t.Component.Role == store.RolePlugin:
				ver = pluginVer
			case ok:
			case t.Component.Role == store.RoleManaged, bundled:
				continue // the BOM (the image's content) has not told this component's version
			default:
				ver = run
			}
			judgedAny = true
			verdicts := judgeScheme(idx, t.Packages, ver, bundled)
			var left map[string]bool // the vulns newest still has in t
			deployable := false
			if bundled && len(verdicts) > 0 && len(t.Packages) > 0 && lower(patch.Scheme(prod.Kind), run, newest.Version) {
				up, others := upstream[[2]string{run, t.Component.Name}], map[string]bool{}
				for _, o := range targets {
					k := [2]string{run, o.Component.Name}
					if v, ok := compVer[k]; ok && upstream[k] != up && slices.Equal(o.Packages, t.Packages) {
						for vulnID := range judgeScheme(idx, o.Packages, v, true) {
							others[vulnID] = true
						}
					}
				}
				left, deployable = leftInRelease(idx, newest, t.Packages[0], up, others)
			}
			for _, vulnID := range slices.Sorted(maps.Keys(verdicts)) {
				key := findingKey{vulnID, t.Component.Name, run}
				produced[key] = true
				old, had := open[key]
				vd := verdicts[vulnID]
				j := judged{key: key, t: t, ver: ver, vd: vd, quiet: quiet, old: old, had: had}
				if bundled {
					// No release list: the fix is the fixed version the advisories name above ver, nothing else; the
					// newest release only tells whether it is out.
					if deployable && !left[vulnID] {
						j.deploy = newest.Version
					}
					todo = append(todo, j)
					continue
				}
				if vd.v == source.AffectedYes && vd.fixed == "" && vd.last != "" && len(t.Packages) > 0 {
					// The source only says "last affected": the fix is the next release of the line.
					all, err := rels.all(ctx)
					if err != nil {
						return nil, err
					}
					if sc, ok := pkgScheme(t.Packages[0].Ecosystem, bundled); ok {
						vd.fixed = fixTarget(sc, all, vd.last, ver)
					}
					j.vd = vd
				}
				if sc, ok := schemeOf(t); ok && vd.fixed != "" && vercmp.Valid(sc, vd.fixed) {
					hits := func(v string) int { return otherHits(ck.version(t, v), vulnID) }
					n := hits(vd.fixed)
					j.fixKnown = &n
					if searchClean && t.Component.Role == store.RoleSelf {
						stable, err := rels.stableSorted(ctx, sc)
						if err != nil {
							return nil, err
						}
						j.cleanIn = cleanTarget(sc, stable, vd.fixed, hits)
					}
				}
				todo = append(todo, j)
			}
		}
		if judgedAny && !bundled { // a bundled component takes no component baseline
			judgedNames = append(judgedNames, t.Component.Name)
		}
	}
	predecessors(todo, open, produced)
	for _, j := range todo {
		if err := p.saveFinding(ctx, ps, prod, j); err != nil {
			return nil, err
		}
	}
	for _, key := range slices.SortedFunc(maps.Keys(open), compareKeys) {
		if produced[key] {
			continue
		}
		f := open[key]
		if err := st.ResolveFinding(ctx, f.ID, ps.now); err != nil {
			return nil, err
		}
		text := fmt.Sprintf("%s no longer affects %s %s", f.VulnID, f.Component, f.Version)
		if err := ps.activity(ctx, "finding-resolved", prod.ID, f.VulnID, text); err != nil {
			return nil, err
		}
	}
	if err := p.checkReleases(ctx, ps, prod, targets, compVer, ck); err != nil {
		return nil, err
	}
	return judgedNames, nil
}

// otherHits is how many vulns other than own affect a checked version: a finding's own vuln does not count against
// its fix (another record of it may bound the range higher, say "last affected" above the fixed version).
func otherHits(c check, own string) int {
	n := len(c.affected)
	if _, ok := slices.BinarySearch(c.affected, own); ok {
		n--
	}
	return n
}

// targetReleases reads one target's releases at most once per judge run and derives its stable list once.
type targetReleases struct {
	st                   *store.Store
	productID, component string
	rels                 []store.Release
	loaded               bool
	stable               []string
	stableDone           bool
}

// all is the target's releases.
func (r *targetReleases) all(ctx context.Context) ([]store.Release, error) {
	if !r.loaded {
		rels, err := r.st.Releases(ctx, r.productID, r.component)
		if err != nil {
			return nil, err
		}
		r.rels, r.loaded = rels, true
	}
	return r.rels, nil
}

// stableSorted is patch.Stable of the target's releases under sc, the target's scheme.
func (r *targetReleases) stableSorted(ctx context.Context, sc vercmp.Scheme) ([]string, error) {
	if !r.stableDone {
		rels, err := r.all(ctx)
		if err != nil {
			return nil, err
		}
		r.stable, r.stableDone = patch.Stable(sc, rels), true
	}
	return r.stable, nil
}

// predecessors pairs each verdict without an open finding with an open finding of the same vuln and component at
// another running version that this run does not produce any more; the oldest such finding (first_seen, then id)
// goes first, each is handed over once.
func predecessors(todo []judged, open map[findingKey]store.Finding, produced map[findingKey]bool) {
	var gone []store.Finding
	for key, f := range open {
		if !produced[key] {
			gone = append(gone, f)
		}
	}
	if len(gone) == 0 {
		return
	}
	slices.SortFunc(gone, func(a, b store.Finding) int {
		return cmp.Or(a.FirstSeen.Compare(b.FirstSeen), cmp.Compare(a.ID, b.ID))
	})
	used := map[int64]bool{}
	for i := range todo {
		j := &todo[i]
		if j.had {
			continue
		}
		for k := range gone {
			g := &gone[k]
			if used[g.ID] || g.VulnID != j.key.vuln || g.Component != j.key.component {
				continue
			}
			used[g.ID] = true
			j.inherits = g
			break
		}
	}
}

func compareKeys(a, b findingKey) int {
	return cmp.Or(strings.Compare(a.vuln, b.vuln), strings.Compare(a.component, b.component),
		strings.Compare(a.running, b.running))
}

// latestRelease is a component's highest stored non-prerelease, non-yanked release; "" when none is stored.
func (p *Poller) latestRelease(ctx context.Context, productID string, t Target) (string, error) {
	if len(t.Packages) == 0 {
		return "", nil
	}
	sc, ok := vercmp.ForEcosystem(t.Packages[0].Ecosystem)
	if !ok {
		return "", nil
	}
	rows, err := p.o.Store.Releases(ctx, productID, t.Component.Name)
	if err != nil {
		return "", err
	}
	stable := patch.Stable(sc, rows)
	if len(stable) == 0 {
		return "", nil
	}
	return stable[len(stable)-1], nil
}

// judgeComponent matches every candidate record of the component's packages against ver. A vuln is affected when
// any record says so, else unknown when any record says so; fixed is the lowest fixed version over the records that
// said affected. Vulns not affected are left out.
func judgeComponent(idx recordIndex, pkgs []source.PackageRef, ver string) map[string]verdict {
	return judgeScheme(idx, pkgs, ver, false)
}

// judgeScheme is judgeComponent under pkgScheme: bundled picks the scheme of a package bundled in an own image
// (vercmp.ForBundled), else the ecosystem's (vercmp.ForEcosystem).
func judgeScheme(idx recordIndex, pkgs []source.PackageRef, ver string, bundled bool) map[string]verdict {
	out := map[string]verdict{}
	for _, pkg := range pkgs {
		sc, known := pkgScheme(pkg.Ecosystem, bundled)
		for _, c := range idx[pkg] {
			v, fixed := source.MatchScheme(c.adv, pkg, ver, sc)
			cur, seen := out[c.vulnID]
			switch v {
			case source.AffectedYes:
				if cur.v != source.AffectedYes {
					cur = verdict{v: source.AffectedYes}
				}
				if fixed != "" && (cur.fixed == "" || known && lower(sc, fixed, cur.fixed)) {
					cur.fixed = fixed
				}
				if la := lastAffected(c.adv, pkg, sc, ver); la != "" && (cur.last == "" || lower(sc, cur.last, la)) {
					cur.last = la
				}
			case source.AffectedUnknown:
				if !seen {
					cur = verdict{v: source.AffectedUnknown}
				}
			default:
				continue
			}
			out[c.vulnID] = cur
		}
	}
	return out
}

// pkgScheme is the version scheme of a package of ecosystem eco: vercmp.ForBundled for one bundled in an own image,
// else vercmp.ForEcosystem.
func pkgScheme(eco string, bundled bool) (vercmp.Scheme, bool) {
	if bundled {
		return vercmp.ForBundled(eco)
	}
	return vercmp.ForEcosystem(eco)
}

// isBundled reports whether t is a package bundled in an own image.
func isBundled(t Target) bool { return t.Component.Role == store.RoleBundled }

// lastAffected is the highest LastAffected bound of a's ranges for pkg that hold ver; "" when none does.
func lastAffected(a source.Advisory, pkg source.PackageRef, sc vercmp.Scheme, ver string) string {
	best := ""
	for _, e := range a.Affected {
		if e.Package != pkg {
			continue
		}
		for _, r := range e.Ranges {
			if r.LastAffected == "" || r.Fixed != "" {
				continue
			}
			if in, err := r.Contains(sc, ver); err != nil || !in {
				continue
			}
			if best == "" || lower(sc, best, r.LastAffected) {
				best = r.LastAffected
			}
		}
	}
	return best
}

// fixTarget is the lowest stored non-prerelease, non-yanked release with an image (watchlist registry) above last in
// ver's release line; "" when none is stored.
func fixTarget(sc vercmp.Scheme, rels []store.Release, last, ver string) string {
	line, err := vercmp.Line(sc, ver)
	if err != nil {
		return ""
	}
	best := ""
	for _, r := range rels {
		if r.Prerelease || r.Yanked || r.NoImage || vercmp.Prerelease(sc, r.Version) || !lower(sc, last, r.Version) {
			continue
		}
		if l, err := vercmp.Line(sc, r.Version); err != nil || l != line {
			continue
		}
		if best == "" || lower(sc, r.Version, best) {
			best = r.Version
		}
	}
	return best
}

// lower reports whether a sorts below b under sc.
func lower(sc vercmp.Scheme, a, b string) bool {
	c, err := vercmp.Compare(sc, a, b)
	return err == nil && c < 0
}

// signal and vuln read through the pass's cache.
func (ps *pass) signal(ctx context.Context, st *store.Store, id string) (store.Signal, error) {
	if sg, ok := ps.signals[id]; ok {
		return sg, nil
	}
	sg, err := st.Signal(ctx, id)
	if err == nil {
		ps.signals[id] = sg
	}
	return sg, err
}

func (ps *pass) vuln(ctx context.Context, st *store.Store, id string) (store.Vuln, error) {
	if v, ok := ps.vulns[id]; ok {
		return v, nil
	}
	v, _, err := st.Vuln(ctx, id)
	if err == nil {
		ps.vulns[id] = v
	}
	return v, err
}

// saveFinding levels and stores one finding and writes its activity, both only after the product's and the
// component's baseline and not for a finding that inherits from its predecessor: finding-new for a new finding,
// level-up when the level rose.
func (p *Poller) saveFinding(ctx context.Context, ps *pass, prod store.Product, j judged) error {
	st := p.o.Store
	t, run, ver, vulnID, vd, old, had := j.t, j.key.running, j.ver, j.key.vuln, j.vd, j.old, j.had
	sg, err := ps.signal(ctx, st, vulnID)
	if err != nil {
		return err
	}
	v, err := ps.vuln(ctx, st, vulnID)
	if err != nil {
		return err
	}
	lvl, triggers := level.Decide(level.Input{
		Severity:      max(v.Severity, sg.RedHatSeverity),
		KEV:           sg.KEVAdded != nil,
		EPSS:          sg.EPSS,
		ExploitPublic: sg.ExploitRef != "",
	})
	verdictText := store.VerdictAffected
	if vd.v == source.AffectedUnknown {
		verdictText = store.VerdictUnknown
	}
	f := &store.Finding{VulnID: vulnID, ProductID: prod.ID, Component: t.Component.Name, Running: run, Version: ver,
		Verdict: verdictText, FixedIn: vd.fixed, CleanIn: j.cleanIn, FixKnown: j.fixKnown, Deploy: j.deploy, Level: lvl,
		Triggers: triggers, Baseline: j.quiet, LastSeen: ps.now}
	isNew, prev, err := st.SaveFinding(ctx, f)
	if err != nil {
		return err
	}
	if isNew || !had || old.Version != f.Version || old.Verdict != f.Verdict || old.FixedIn != f.FixedIn ||
		old.CleanIn != f.CleanIn || !sameCount(old.FixKnown, f.FixKnown) || old.Deploy != f.Deploy ||
		old.Level != f.Level || !slices.Equal(old.Triggers, f.Triggers) {
		ps.changed = true
	}
	if isNew && j.inherits != nil {
		return st.InheritFinding(ctx, j.inherits.ID, f.ID)
	}
	switch {
	case j.quiet:
	case isNew:
		text := fmt.Sprintf("%s affects %s %s (%s)", vulnID, t.Component.Name, ver, lvl)
		return ps.activity(ctx, "finding-new", prod.ID, vulnID, text)
	case store.LevelRank(lvl) > store.LevelRank(prev):
		text := fmt.Sprintf("%s on %s %s rose from %s to %s", vulnID, t.Component.Name, ver, prev, lvl)
		return ps.activity(ctx, "level-up", prod.ID, vulnID, text)
	}
	return nil
}
