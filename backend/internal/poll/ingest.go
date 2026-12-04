package poll

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/watch"
)

// maxRedHat caps the Red Hat lookups of one daily pass.
const maxRedHat = 200

// targets reads a product's components with their packages and the product's running versions.
func (p *Poller) targets(ctx context.Context, prod store.Product) ([]Target, error) {
	st := p.o.Store
	comps, err := st.Components(ctx, prod.ID)
	if err != nil {
		return nil, err
	}
	running, err := p.runningVersions(ctx, prod.ID)
	if err != nil {
		return nil, err
	}
	out := make([]Target, 0, len(comps))
	for _, c := range comps {
		pkgs, err := st.Packages(ctx, c.ID)
		if err != nil {
			return nil, err
		}
		t := Target{Component: c, Running: running}
		for _, pk := range pkgs {
			t.Packages = append(t.Packages, source.PackageRef{Ecosystem: pk.Ecosystem, Name: pk.Name})
		}
		out = append(out, t)
	}
	return out, nil
}

// runningVersions lists a product's distinct running versions, sorted as text.
func (p *Poller) runningVersions(ctx context.Context, productID string) ([]string, error) {
	rs, err := p.o.Store.Running(ctx, productID)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range rs {
		out = append(out, r.Version)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// ingestAdvisories fetches and stores a product's advisories; ok is false when a source failed.
func (p *Poller) ingestAdvisories(ctx context.Context, ps *pass, prod store.Product, targets []Target, since time.Time) (ok bool, err error) {
	var plan *wpPlan
	if since.IsZero() && prod.Kind == string(watch.KindWordPress) {
		if targets, plan, err = p.planWordPress(ctx, ps, prod, targets); err != nil {
			return false, err
		}
	}
	advs, ferr := p.o.Sources.Advisories(ctx, prod, targets, since)
	var se *SourceErrors
	switch {
	case ferr == nil:
	case errors.As(ferr, &se):
		for src, e := range se.Errs {
			ps.fail(src, e)
		}
	default:
		ps.fail(SrcAdvisory, ferr)
	}
	if plan != nil {
		if advs, err = p.recordWordPress(ctx, ps, prod, plan, advs, se); err != nil {
			return false, err
		}
	}
	for _, src := range slices.Sorted(maps.Keys(advs)) {
		if se == nil || se.Errs[src] == nil {
			ps.succeed(src)
		}
		for _, a := range advs[src] {
			_, changed, err := p.o.Store.UpsertAdvisory(ctx, a, ps.now)
			if err != nil {
				if ctx.Err() != nil {
					return false, ctx.Err()
				}
				p.o.Log.Warn("advisory not stored", "source", src, "id", a.ID, logging.Err(err))
				continue
			}
			ps.changed = ps.changed || changed
		}
	}
	return ferr == nil || se != nil && len(se.Errs) == 0, nil
}

// ingestReleases fetches and stores the releases of every component; a new non-prerelease version after the
// product's baseline goes to the activity feed.
func (p *Poller) ingestReleases(ctx context.Context, ps *pass, prod store.Product, targets []Target) error {
	src := releaseSource(prod.Kind)
	for _, t := range targets {
		rs, err := p.o.Sources.Releases(ctx, prod, t)
		if err != nil {
			ps.fail(src, err)
			continue
		}
		if rs == nil {
			continue
		}
		ps.succeed(src)
		known, err := p.o.Store.Releases(ctx, prod.ID, t.Component.Name)
		if err != nil {
			return err
		}
		added, err := p.o.Store.PutReleases(ctx, prod.ID, t.Component.Name, rs, ps.now)
		if err != nil {
			return err
		}
		if len(added) == 0 {
			continue
		}
		ps.changed = true
		// Before the baseline, and on a component's first fetch, every version is "new": nothing to announce.
		if prod.BaselineAt == nil || len(known) == 0 {
			continue
		}
		skip := map[string]bool{}
		for _, r := range rs {
			skip[r.Version] = r.Prerelease || r.Yanked
		}
		for _, v := range added {
			if skip[v] {
				continue
			}
			name := prod.Name
			if t.Component.Role != store.RoleSelf {
				name = t.Component.Name
			}
			if err := ps.activity(ctx, "release", prod.ID, "", fmt.Sprintf("%s %s released", name, v)); err != nil {
				return err
			}
		}
	}
	return nil
}

// ingestBoot stores the component versions each running Spring Boot version carries.
func (p *Poller) ingestBoot(ctx context.Context, ps *pass, prod store.Product, targets []Target) error {
	if len(targets) == 0 {
		return nil
	}
	stored, err := p.o.Store.ComponentVersions(ctx, prod.ID)
	if err != nil {
		return err
	}
	have := map[string]map[string]string{}
	for _, cv := range stored {
		if have[cv.Running] == nil {
			have[cv.Running] = map[string]string{}
		}
		have[cv.Running][cv.Component] = cv.Version
	}
	for _, run := range targets[0].Running {
		m, err := p.o.Sources.BootVersions(ctx, run, targets)
		if err != nil {
			ps.fail(SrcBOM, err)
			continue
		}
		ps.succeed(SrcBOM)
		if maps.Equal(m, have[run]) {
			continue
		}
		if err := p.o.Store.PutComponentVersions(ctx, prod.ID, run, m); err != nil {
			return err
		}
		ps.changed = true
	}
	return nil
}

// cvesByVuln groups the CVE aliases by vuln, each list sorted.
func cvesByVuln(aliases map[string]string) map[string][]string {
	out := map[string][]string{}
	for cve, vuln := range aliases {
		out[vuln] = append(out[vuln], cve)
	}
	for _, cs := range out {
		slices.Sort(cs)
	}
	return out
}

// openVulns is the set of vulns with an open finding; baselinedOnly counts only the findings of baselined products.
func (p *Poller) openVulns(ctx context.Context, baselinedOnly bool) (map[string]bool, error) {
	fs, err := p.o.Store.Findings(ctx, store.FindingQuery{})
	if err != nil {
		return nil, err
	}
	baselined := map[string]bool{}
	if baselinedOnly {
		prods, err := p.o.Store.Products(ctx)
		if err != nil {
			return nil, err
		}
		for _, prod := range prods {
			baselined[prod.ID] = prod.BaselineAt != nil
		}
	}
	out := map[string]bool{}
	for _, f := range fs {
		if !baselinedOnly || baselined[f.ProductID] {
			out[f.VulnID] = true
		}
	}
	return out, nil
}

// ingestExploitSignals sets the KEV and public-exploit flags of every vuln with a CVE alias; a flag appearing on a
// vuln with an open finding on a baselined product goes to the activity feed (before the baseline it is no news).
func (p *Poller) ingestExploitSignals(ctx context.Context, ps *pass) error {
	kev, err := p.o.Sources.KEV(ctx)
	if err != nil {
		ps.fail(SrcKEV, err)
		kev = nil
	} else {
		ps.succeed(SrcKEV)
	}
	nuclei, err := p.o.Sources.Nuclei(ctx)
	if err != nil {
		ps.fail(SrcNuclei, err)
		nuclei = nil
	} else {
		ps.succeed(SrcNuclei)
	}
	if kev == nil && nuclei == nil {
		return nil
	}
	aliases, err := p.o.Store.CVEAliases(ctx)
	if err != nil {
		return err
	}
	open, err := p.openVulns(ctx, true)
	if err != nil {
		return err
	}
	byVuln := cvesByVuln(aliases)
	for _, vuln := range slices.Sorted(maps.Keys(byVuln)) {
		sg, err := p.o.Store.Signal(ctx, vuln)
		if err != nil {
			return err
		}
		var news []string
		for _, cve := range byVuln[vuln] {
			if e, ok := kev[cve]; ok && sg.KEVAdded == nil {
				added := e.Added
				if added.IsZero() {
					added = ps.now
				}
				sg.KEVAdded, sg.KEVDue, sg.KEVRansomware = &added, e.Due, e.Ransomware
				news = append(news, "kev")
			}
			if ref := nuclei[cve]; ref != "" && sg.ExploitRef == "" {
				sg.ExploitRef = ref
				news = append(news, "exploit")
			}
		}
		if len(news) == 0 {
			continue
		}
		if err := p.o.Store.PutSignal(ctx, sg, ps.now); err != nil {
			return err
		}
		ps.changed = true
		if !open[vuln] {
			continue
		}
		for _, kind := range news {
			text := vuln + " is listed in CISA KEV"
			if kind == "exploit" {
				text = vuln + " has a public exploit"
			}
			if err := ps.activity(ctx, kind, "", vuln, text); err != nil {
				return err
			}
		}
	}
	return nil
}

// ingestNVD fetches NVD for the products it serves, from the stored cursor (120 days back at first, and for a
// product without a baseline); a github product whose CPE set was not yet fetched in full gets every CVE of it
// instead (nvdFull), whether baselined or not. The cursor moves to the pass's start once every NVD fetch succeeded.
func (p *Poller) ingestNVD(ctx context.Context, ps *pass) error {
	prods, err := p.o.Store.Products(ctx)
	if err != nil {
		return err
	}
	state, err := p.o.Store.SourceState(ctx, SrcNVD)
	if err != nil {
		return err
	}
	cursor, cerr := time.Parse(time.RFC3339, state.Cursor)
	for _, prod := range prods {
		if !needsNVD(prod) {
			// A github product whose cpes went forgets its full fetch: one added back later is fetched in full
			// again, as the incremental passes skipped it meanwhile.
			if prod.Kind == string(watch.KindGitHub) && prod.NVDCPEs != nil {
				if err := p.o.Store.SetNVDCPEs(ctx, prod.ID, nil); err != nil {
					return err
				}
			}
			continue
		}
		full := nvdFull(prod)
		since := cursor
		if cerr != nil || prod.BaselineAt == nil {
			since = ps.now.Add(-nvdFirstBack)
		}
		targets, err := p.targets(ctx, prod)
		if err != nil {
			return err
		}
		ok, err := p.ingestAdvisories(ctx, ps, prod, targets, since)
		if err != nil {
			return err
		}
		p.slowOK[prod.ID] = ok
		p.noteIngest(prod)
		// Only a fetch that fully succeeded marks the set as fetched; a failed one is retried in full next pass.
		if full && ok {
			if err := p.o.Store.SetNVDCPEs(ctx, prod.ID, prod.CPEs); err != nil {
				return err
			}
		}
	}
	if ps.ok[SrcNVD] {
		ps.cursor[SrcNVD] = ps.now.UTC().Format(time.RFC3339)
	}
	return nil
}

// ingestEPSS stores the EPSS score of every vuln with a CVE alias (the highest over its CVEs). With no CVE to ask
// about the feed counts as done.
func (p *Poller) ingestEPSS(ctx context.Context, ps *pass) error {
	aliases, err := p.o.Store.CVEAliases(ctx)
	if err != nil {
		return err
	}
	if len(aliases) == 0 {
		ps.succeed(SrcEPSS)
		return nil
	}
	scores, err := p.o.Sources.EPSS(ctx, slices.Sorted(maps.Keys(aliases)))
	if err != nil {
		ps.fail(SrcEPSS, err)
		return nil
	}
	ps.succeed(SrcEPSS)
	byVuln := cvesByVuln(aliases)
	for _, vuln := range slices.Sorted(maps.Keys(byVuln)) {
		found := false
		var best struct {
			score, pct float64
			date       time.Time
		}
		for _, cve := range byVuln[vuln] {
			s, ok := scores[cve]
			if !ok || found && s.Score <= best.score {
				continue
			}
			found = true
			best.score, best.pct, best.date = s.Score, s.Percentile, s.Date
		}
		if !found {
			continue
		}
		if best.date.IsZero() {
			best.date = ps.now.UTC().Truncate(24 * time.Hour)
		}
		sg, err := p.o.Store.Signal(ctx, vuln)
		if err != nil {
			return err
		}
		if sg.EPSS == best.score && sg.EPSSPercentile == best.pct && sg.EPSSDate.Equal(best.date) {
			continue
		}
		sg.EPSS, sg.EPSSPercentile, sg.EPSSDate = best.score, best.pct, best.date
		if err := p.o.Store.PutSignal(ctx, sg, ps.now); err != nil {
			return err
		}
		ps.changed = true
	}
	return nil
}

// ingestRedHat asks Red Hat about the CVEs of vulns with open findings, the vulns checked longest ago first, at most
// maxRedHat lookups per pass. A vuln's rating is the highest over its CVEs. The pass counts as run for the baseline
// whatever its lookups give: a failed lookup still leaves a Red Hat state behind. One CVE's odd answer is logged and
// skipped (its vuln keeps the old rating but counts as checked, so it does not head every queue); the source fails
// only on a rate limit or when every lookup of the pass failed.
func (p *Poller) ingestRedHat(ctx context.Context, ps *pass) error {
	ps.succeed(SrcRedHat)
	open, err := p.openVulns(ctx, false)
	if err != nil || len(open) == 0 {
		return err
	}
	aliases, err := p.o.Store.CVEAliases(ctx)
	if err != nil {
		return err
	}
	byVuln := cvesByVuln(aliases)
	type due struct {
		sg   store.Signal
		cves []string
	}
	var queue []due
	for vuln := range open {
		if len(byVuln[vuln]) == 0 {
			continue
		}
		sg, err := p.o.Store.Signal(ctx, vuln)
		if err != nil {
			return err
		}
		queue = append(queue, due{sg: sg, cves: byVuln[vuln]})
	}
	slices.SortFunc(queue, func(a, b due) int {
		if c := a.sg.RedHatChecked.Compare(b.sg.RedHatChecked); c != 0 {
			return c
		}
		return strings.Compare(a.sg.VulnID, b.sg.VulnID)
	})
	budget := maxRedHat
	succeeded := 0
	var lastErr error
	for _, d := range queue {
		if budget < len(d.cves) {
			break
		}
		budget -= len(d.cves)
		sev, score, failed := source.SeverityNone, 0.0, false
		for _, cve := range d.cves {
			r, ok, err := p.o.Sources.RedHat(ctx, cve)
			if err != nil && source.RateLimited(err) {
				ps.fail(SrcRedHat, err)
				return nil
			}
			if err != nil {
				p.o.Log.Warn("redhat lookup failed", "cve", cve, logging.Err(err))
				failed, lastErr = true, err
				continue
			}
			succeeded++
			if ok && (r.Severity > sev || r.Severity == sev && r.Score > score) {
				sev, score = r.Severity, r.Score
			}
		}
		sg := d.sg
		if !failed {
			if sg.RedHatSeverity != sev || sg.RedHatScore != score {
				ps.changed = true
			}
			sg.RedHatSeverity, sg.RedHatScore = sev, score
		}
		sg.RedHatChecked = ps.now
		if err := p.o.Store.PutSignal(ctx, sg, ps.now); err != nil {
			return err
		}
	}
	if lastErr != nil && succeeded == 0 {
		ps.fail(SrcRedHat, lastErr)
	}
	return nil
}

// ingestCycles stores every product's release cycles.
func (p *Poller) ingestCycles(ctx context.Context, ps *pass) error {
	prods, err := p.o.Store.Products(ctx)
	if err != nil {
		return err
	}
	for _, prod := range prods {
		cs, err := p.o.Sources.Cycles(ctx, prod)
		if err != nil {
			ps.fail(SrcEOL, err)
			continue
		}
		if cs == nil { // no cycle source: leave the stored lines alone; an empty slice clears them below
			continue
		}
		ps.succeed(SrcEOL)
		if err := p.o.Store.PutCycles(ctx, prod.ID, cs); err != nil {
			return err
		}
	}
	return nil
}

// needsNVD reports whether NVD serves a product (jdk, php, a github product with CPEs): it takes part in the NVD
// pass and its baseline waits for an NVD fetch.
func needsNVD(prod store.Product) bool { return len(nvdCPEs(prod)) > 0 }
