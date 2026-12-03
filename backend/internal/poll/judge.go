package poll

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/trick77/radar/internal/level"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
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

// judgeAll judges every product, then sets the baseline of each product whose first complete scan is done: its
// advisory fetches succeeded and every signal feed has completed once (signalsReady).
func (p *Poller) judgeAll(ctx context.Context, ps *pass) error {
	idx, err := p.buildIndex(ctx)
	if err != nil {
		return err
	}
	prods, err := p.o.Store.Products(ctx)
	if err != nil {
		return err
	}
	var ready, asked bool // signalsReady, asked once and only when a product waits for its baseline
	for _, prod := range prods {
		if err := p.judgeProduct(ctx, ps, idx, prod); err != nil {
			return err
		}
		if prod.BaselineAt != nil || !p.fastOK[prod.ID] || needsNVD(prod.Kind) && !p.slowOK[prod.ID] {
			continue
		}
		if !asked {
			if ready, err = p.signalsReady(ctx, ps); err != nil {
				return err
			}
			asked = true
		}
		if !ready {
			continue
		}
		if err := p.o.Store.SetBaseline(ctx, prod.ID, ps.now); err != nil {
			return err
		}
		ps.changed = true
	}
	return nil
}

// signalsReady reports whether every signal feed has completed once, counting this pass's successes that finish
// has not stored yet: KEV, nuclei and EPSS have a success, and a Red Hat pass ran (whatever its lookups gave). Until
// then a baseline would let the first signals arrive as news about every finding.
func (p *Poller) signalsReady(ctx context.Context, ps *pass) (bool, error) {
	for _, src := range []string{SrcKEV, SrcNuclei, SrcEPSS, SrcRedHat} {
		if ps.ok[src] && (src == SrcRedHat || ps.failed[src] == nil) {
			continue
		}
		st, err := p.o.Store.SourceState(ctx, src)
		if err != nil {
			return false, err
		}
		if st.LastOK == nil && (src != SrcRedHat || st.LastErr == nil) {
			return false, nil
		}
	}
	return true, nil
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

// judgeProduct judges every running version and component of prod: findings are saved, the open findings no longer
// produced are resolved.
func (p *Poller) judgeProduct(ctx context.Context, ps *pass, idx recordIndex, prod store.Product) error {
	st := p.o.Store
	targets, err := p.targets(ctx, prod)
	if err != nil {
		return err
	}
	cvs, err := st.ComponentVersions(ctx, prod.ID)
	if err != nil {
		return err
	}
	compVer := map[[2]string]string{}
	for _, cv := range cvs {
		compVer[[2]string{cv.Running, cv.Component}] = cv.Version
	}
	openList, err := st.Findings(ctx, store.FindingQuery{ProductID: prod.ID})
	if err != nil {
		return err
	}
	open := map[findingKey]store.Finding{}
	for _, f := range openList {
		open[findingKey{f.VulnID, f.Component, f.Running}] = f
	}
	produced := map[findingKey]bool{}
	for _, t := range targets {
		var rels []store.Release // the component's releases, read when a fix target is needed
		pluginVer := ""
		if t.Component.Role == store.RolePlugin {
			if pluginVer, err = p.latestRelease(ctx, prod.ID, t); err != nil {
				return err
			}
			if pluginVer == "" {
				continue
			}
		}
		for _, run := range t.Running {
			ver, ok := compVer[[2]string{run, t.Component.Name}]
			switch {
			case t.Component.Role == store.RolePlugin:
				ver = pluginVer
			case ok:
			case t.Component.Role == store.RoleManaged:
				continue // the BOM has not told this component's version
			default:
				ver = run
			}
			verdicts := judgeComponent(idx, t.Packages, ver)
			for _, vulnID := range slices.Sorted(maps.Keys(verdicts)) {
				key := findingKey{vulnID, t.Component.Name, run}
				produced[key] = true
				old, had := open[key]
				vd := verdicts[vulnID]
				if vd.v == source.AffectedYes && vd.fixed == "" && vd.last != "" && len(t.Packages) > 0 {
					// The source only says "last affected": the fix is the next release of the line.
					if rels == nil {
						if rels, err = st.Releases(ctx, prod.ID, t.Component.Name); err != nil {
							return err
						}
					}
					if sc, ok := vercmp.ForEcosystem(t.Packages[0].Ecosystem); ok {
						vd.fixed = fixTarget(sc, rels, vd.last, ver)
					}
				}
				if err := p.saveFinding(ctx, ps, prod, t, run, ver, vulnID, vd, old, had); err != nil {
					return err
				}
			}
		}
	}
	for _, key := range slices.SortedFunc(maps.Keys(open), compareKeys) {
		if produced[key] {
			continue
		}
		f := open[key]
		if err := st.ResolveFinding(ctx, f.ID, ps.now); err != nil {
			return err
		}
		text := fmt.Sprintf("%s no longer affects %s %s", f.VulnID, f.Component, f.Version)
		if err := ps.activity(ctx, "finding-resolved", prod.ID, f.VulnID, text); err != nil {
			return err
		}
	}
	return nil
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
	best := ""
	for _, r := range rows {
		if r.Prerelease || r.Yanked || vercmp.Prerelease(sc, r.Version) || !vercmp.Valid(sc, r.Version) {
			continue
		}
		if c, err := vercmp.Compare(sc, r.Version, best); best == "" || err == nil && c > 0 {
			best = r.Version
		}
	}
	return best, nil
}

// judgeComponent matches every candidate record of the component's packages against ver. A vuln is affected when
// any record says so, else unknown when any record says so; fixed is the lowest fixed version over the records that
// said affected. Vulns not affected are left out.
func judgeComponent(idx recordIndex, pkgs []source.PackageRef, ver string) map[string]verdict {
	out := map[string]verdict{}
	for _, pkg := range pkgs {
		sc, known := vercmp.ForEcosystem(pkg.Ecosystem)
		for _, c := range idx[pkg] {
			v, fixed := source.Match(c.adv, pkg, ver)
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

// fixTarget is the lowest stored non-prerelease, non-yanked release above last in ver's release line; "" when none is
// stored.
func fixTarget(sc vercmp.Scheme, rels []store.Release, last, ver string) string {
	line, err := vercmp.Line(sc, ver)
	if err != nil {
		return ""
	}
	best := ""
	for _, r := range rels {
		if r.Prerelease || r.Yanked || vercmp.Prerelease(sc, r.Version) || !lower(sc, last, r.Version) {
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

// saveFinding levels and stores one finding and writes its activity, both only after the product's baseline:
// finding-new for a new finding, level-up when the level rose.
func (p *Poller) saveFinding(ctx context.Context, ps *pass, prod store.Product, t Target, run, ver, vulnID string,
	vd verdict, old store.Finding, had bool) error {
	st := p.o.Store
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
		Verdict: verdictText, FixedIn: vd.fixed, Level: lvl, Triggers: triggers, Baseline: prod.BaselineAt == nil,
		LastSeen: ps.now}
	isNew, prev, err := st.SaveFinding(ctx, f)
	if err != nil {
		return err
	}
	if isNew || !had || old.Version != f.Version || old.Verdict != f.Verdict || old.FixedIn != f.FixedIn ||
		old.Level != f.Level || !slices.Equal(old.Triggers, f.Triggers) {
		ps.changed = true
	}
	switch {
	case isNew && prod.BaselineAt != nil:
		text := fmt.Sprintf("%s affects %s %s (%s)", vulnID, t.Component.Name, ver, lvl)
		return ps.activity(ctx, "finding-new", prod.ID, vulnID, text)
	case !isNew && prod.BaselineAt != nil && store.LevelRank(lvl) > store.LevelRank(prev):
		text := fmt.Sprintf("%s on %s %s rose from %s to %s", vulnID, t.Component.Name, ver, prev, lvl)
		return ps.activity(ctx, "level-up", prod.ID, vulnID, text)
	}
	return nil
}
