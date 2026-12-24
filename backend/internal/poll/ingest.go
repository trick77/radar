package poll

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/radar/internal/patch"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/source/bom"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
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
	ok, _, err = p.ingestAdvisoriesStored(ctx, ps, prod, targets, since)
	return ok, err
}

// ingestAdvisoriesStored is ingestAdvisories that also reports whether every advisory was stored: one the store
// refuses is logged and skipped, so the others still count, and stored is false.
func (p *Poller) ingestAdvisoriesStored(ctx context.Context, ps *pass, prod store.Product, targets []Target,
	since time.Time) (ok, stored bool, err error) {
	var plan *wpPlan
	if since.IsZero() && prod.Kind == string(watch.KindWordPress) {
		if targets, plan, err = p.planWordPress(ctx, ps, prod, targets); err != nil {
			return false, false, err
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
			return false, false, err
		}
	}
	stored = true
	for _, src := range slices.Sorted(maps.Keys(advs)) {
		if se == nil || se.Errs[src] == nil {
			ps.succeed(src)
		}
		for _, a := range advs[src] {
			_, changed, err := p.o.Store.UpsertAdvisory(ctx, a, ps.now)
			if err != nil {
				if ctx.Err() != nil {
					return false, false, ctx.Err()
				}
				p.o.Log.Warn("advisory not stored", "source", src, "advisory", a.ID, logging.Err(err))
				stored = false
				continue
			}
			ps.changed = ps.changed || changed
		}
	}
	return ferr == nil || se != nil && len(se.Errs) == 0, stored, nil
}

// ingestReleases fetches and stores the releases of every component; a new or newly stable non-prerelease version
// after the product's baseline goes to the activity feed, unless it is a backfilled old GitHub release.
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
		if t.Component.Role == store.RoleSelf {
			if rs, err = p.markNoImage(ctx, ps, prod, t, rs, known); err != nil {
				return err
			}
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
			skip[r.Version] = r.Prerelease || r.Yanked || r.NoImage || backfilled(prod, t, known, r)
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

// markNoImage returns rs with NoImage set on every stable release the product's image repository (watchlist
// registry) has no tag for; known is the component's stored releases. A successful lookup also sets the flag of the
// stored releases rs does not list (past a source's page cap). A failed lookup (recorded as a registry source
// failure) keeps the stored flags, so stability does not flap with the registry, and marks a stable release not
// stored yet: the red source shows why it is held back. Without a registry the stored flags are cleared.
func (p *Poller) markNoImage(ctx context.Context, ps *pass, prod store.Product, t Target, rs []source.Release,
	known []store.Release) ([]source.Release, error) {
	sc, ok := schemeOf(t)
	var (
		images     []string
		configured bool
		err        error
	)
	if ok {
		images, configured, err = p.o.Sources.ImageVersions(ctx, prod, sc)
	}
	if !configured {
		if !slices.ContainsFunc(known, func(k store.Release) bool { return k.NoImage }) {
			return rs, nil
		}
		// Before PutReleases, so the cleared releases are not taken for newly stable ones and announced.
		n, err := p.o.Store.ClearNoImage(ctx, prod.ID, t.Component.Name)
		ps.changed = ps.changed || n > 0
		return rs, err
	}
	stable := func(version string, pre bool) bool { return !pre && !vercmp.Prerelease(sc, version) }
	out := slices.Clone(rs)
	if err != nil {
		ps.fail(SrcRegistry, err)
		stored := make(map[string]bool, len(known))
		for _, k := range known {
			stored[k.Version] = k.NoImage
		}
		for i, r := range out {
			flag, seen := stored[r.Version]
			out[i].NoImage = flag || !seen && stable(r.Version, r.Prerelease)
		}
		return out, nil
	}
	ps.succeed(SrcRegistry)
	has := newVersionSet(sc, images)
	fetched := make(map[string]bool, len(out))
	for i, r := range out {
		fetched[r.Version] = true
		out[i].NoImage = stable(r.Version, r.Prerelease) && !has.contains(r.Version)
	}
	rest := map[string]bool{}
	for _, k := range known {
		if !fetched[k.Version] {
			rest[k.Version] = stable(k.Version, k.Prerelease) && !has.contains(k.Version)
		}
	}
	if len(rest) > 0 {
		n, err := p.o.Store.SetNoImage(ctx, prod.ID, t.Component.Name, rest)
		if err != nil {
			return nil, err
		}
		ps.changed = ps.changed || n > 0
	}
	return out, nil
}

// versionSet answers whether a version is among a list under one scheme: by a normalised key, else by a binary
// search with vercmp for the spellings the key does not unify.
type versionSet struct {
	sc     vercmp.Scheme
	keys   map[string]bool
	sorted []string
}

func newVersionSet(sc vercmp.Scheme, vs []string) versionSet {
	s := versionSet{sc: sc, keys: make(map[string]bool, len(vs))}
	for _, v := range vs {
		s.keys[versionKey(v)] = true
	}
	s.sorted, _ = vercmp.Sort(sc, vs)
	return s
}

func (s versionSet) contains(v string) bool {
	if s.keys[versionKey(v)] {
		return true
	}
	if !vercmp.Valid(s.sc, v) {
		return false
	}
	_, found := slices.BinarySearchFunc(s.sorted, v, func(e, target string) int {
		c, _ := vercmp.Compare(s.sc, e, target) // both parse: sorted holds valid versions only
		return c
	})
	return found
}

// versionKey is v lowercased without a leading "v", its leading numeric fields without leading zeros and without
// trailing zero fields: "v1.110.0" and "1.110" share a key.
func versionKey(v string) string {
	v = strings.TrimPrefix(strings.ToLower(v), "v")
	end := strings.IndexFunc(v, func(r rune) bool { return r != '.' && (r < '0' || r > '9') })
	if end < 0 {
		end = len(v)
	}
	fields := strings.Split(v[:end], ".")
	for i, f := range fields {
		fields[i] = cmp.Or(strings.TrimLeft(f, "0"), "0")
	}
	for len(fields) > 1 && fields[len(fields)-1] == "0" {
		fields = fields[:len(fields)-1]
	}
	return strings.Join(fields, ".") + v[end:]
}

// backfillAge is how much older than the newest known release a GitHub release must be to count as backfilled.
const backfillAge = 30 * 24 * time.Hour

// backfilled reports whether r, new to the store, is an old GitHub release that paging further back surfaced rather
// than a new one: not newer than the highest stable version known before, and published more than backfillAge before
// the newest known release. The age keeps a patch on an older line (4.38.20 while 4.39.x exists) announced; a
// release without a date is announced too.
func backfilled(prod store.Product, t Target, known []store.Release, r source.Release) bool {
	if prod.Kind != string(watch.KindGitHub) || r.Published.IsZero() {
		return false
	}
	sc, ok := schemeOf(t)
	if !ok {
		return false
	}
	var newest time.Time
	for _, k := range known {
		if k.Published.After(newest) {
			newest = k.Published
		}
	}
	stable := patch.Stable(sc, known)
	if newest.IsZero() || len(stable) == 0 || !r.Published.Before(newest.Add(-backfillAge)) {
		return false
	}
	c, err := vercmp.Compare(sc, r.Version, stable[len(stable)-1])
	return err == nil && c <= 0
}

// ingestBoot stores the component versions each running Spring Boot version carries. failed lists the running versions
// whose BOM could not be fetched, so their managed components cannot be judged; a version without a BOM upstream is
// not among them: no later pass would find one either.
func (p *Poller) ingestBoot(ctx context.Context, ps *pass, prod store.Product, targets []Target) (failed []string, err error) {
	if len(targets) == 0 {
		return nil, nil
	}
	stored, err := p.o.Store.ComponentVersions(ctx, prod.ID)
	if err != nil {
		return nil, err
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
			if errors.Is(err, bom.ErrNoRelease) {
				err = fmt.Errorf("%s %s: %w", prod.ID, run, bom.ErrNoRelease)
			} else {
				failed = append(failed, run)
			}
			ps.fail(SrcBOM, err)
			continue
		}
		ps.succeed(SrcBOM)
		if maps.Equal(m, have[run]) {
			continue
		}
		if err := p.o.Store.PutComponentVersions(ctx, prod.ID, run, m); err != nil {
			return nil, err
		}
		ps.changed = true
	}
	return failed, nil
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
		stale := prod.Kind == string(watch.KindGitHub) && prod.NVDCPEs != nil
		if !needsNVD(prod) {
			// A github product whose cpes went drops what NVD said about it and forgets its full fetch: cpes added
			// back later are fetched in full again, as the incremental passes skipped it meanwhile.
			if stale {
				if err := p.resetNVD(ctx, prod); err != nil {
					return err
				}
			}
			continue
		}
		full := nvdFull(prod)
		if full {
			if err := p.startBackfill(ctx, prod, stale); err != nil {
				return err
			}
		}
		since := cursor
		if cerr != nil || prod.BaselineAt == nil {
			since = ps.now.Add(-nvdFirstBack)
		}
		targets, err := p.targets(ctx, prod)
		if err != nil {
			return err
		}
		ok, stored, err := p.ingestAdvisoriesStored(ctx, ps, prod, targets, since)
		if err != nil {
			return err
		}
		p.slowOK[prod.ID] = ok
		p.noteIngest(prod)
		// Only a fetch that fully succeeded and whose every advisory was stored marks the set as fetched; otherwise
		// the full fetch runs again next pass.
		if full && ok && stored {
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

// resetNVD drops the NVD entries of a github product's package and its full-fetch marker (store.ResetNVD).
func (p *Poller) resetNVD(ctx context.Context, prod store.Product) error {
	targets, err := p.targets(ctx, prod)
	if err != nil {
		return err
	}
	if _, pkg, ok := selfTarget(targets); ok {
		return p.o.Store.ResetNVD(ctx, pkg)
	}
	return nil
}

// startBackfill prepares a github product's full NVD fetch. A changed CPE set (stale: an earlier set was fetched)
// first loses what NVD said for the old one, so a removed CPE's CVEs stop matching. A baselined product's self
// component waits for its baseline again: the backfill's findings, years of old CVEs, are judged quietly and told
// in one component summary once the scan is complete, instead of a push each.
func (p *Poller) startBackfill(ctx context.Context, prod store.Product, stale bool) error {
	if stale {
		if err := p.resetNVD(ctx, prod); err != nil {
			return err
		}
	}
	if prod.BaselineAt == nil {
		return nil // the product's own baseline summary covers the backfill
	}
	targets, err := p.targets(ctx, prod)
	if err != nil {
		return err
	}
	self, _, ok := selfTarget(targets)
	if !ok {
		return nil
	}
	if err := p.o.Store.ClearComponentBaseline(ctx, prod.ID, self.Component.Name); err != nil {
		return err
	}
	// Its first complete scan counts from now on, as for a component added to a baselined product.
	delete(p.ingestAt, prod.ID+"\x00"+self.Component.Name)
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
