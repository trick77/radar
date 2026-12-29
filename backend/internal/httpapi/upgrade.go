package httpapi

import (
	"cmp"
	"slices"
	"time"

	"github.com/trick77/radar/internal/patch"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
)

// exposureWindow is how far back the overview shows closed findings.
const exposureWindow = 26 * 7 * 24 * time.Hour

// RunningUpgrade is what to install to clear a running version's open findings.
type RunningUpgrade struct {
	// Version is the product release to go to, "" when no finding of the product itself has a release to patch to.
	Version string `json:"version"`
	// Level is the most urgent level among the findings it is for.
	Level string `json:"level"`
	// Closes is how many of the Open findings Version closes.
	Closes int `json:"closes"`
	Open   int `json:"open"`
	// Components are the libraries with a fixed version of their own, sorted, never null. That version is the
	// library's, not a product release: which release carries it is not known.
	Components []string `json:"components"`
	// ComponentsFirst is set when a library's finding is more urgent than all of the product's own: Version is then
	// not known to help with what Level is about.
	ComponentsFirst bool `json:"componentsFirst"`
	// Check is what is known about Version's own vulnerabilities, null when it was not checked.
	Check *TargetCheck `json:"check"`
}

// ExposureRow is how long a finding has been open, or was.
type ExposureRow struct {
	VulnID string  `json:"vulnId"`
	Action string  `json:"action"`
	From   string  `json:"from"`
	To     *string `json:"to"`
	// Muted is set when the finding is muted.
	Muted bool `json:"muted"`
}

// upgrade is the RunningUpgrade of version running from the product's open findings, nil when nothing can be
// installed. The version is the highest of the releases its now and soon findings need; the watch findings, of the
// product and its libraries, choose only when there is no other. A finding counts as closed when its own release is
// at or below that version and the version's check does not list its vuln; without a complete check only when its
// release is that version or on its line, as a newer line is no evidence of the fix.
func (r *reader) upgrade(p store.Product, pf *productFacts, running string, open []store.Finding) (*RunningUpgrade, error) {
	type target struct {
		vuln string
		// version is the product release to go to, "" for a library's finding.
		version, component, level string
	}
	out := &RunningUpgrade{Components: []string{}}
	var targets []target
	urgent := false
	for _, f := range open {
		if f.ResolvedAt != nil || f.Running != running {
			continue
		}
		out.Open++
		if f.FixedIn == "" || !pf.fix.Patchable(f) {
			continue
		}
		t := target{vuln: f.VulnID, component: f.Component, level: f.Level}
		if pf.self != "" && f.Component == pf.self {
			if t.version = productTarget(pf, f); t.version == "" {
				continue
			}
		}
		targets = append(targets, t)
		urgent = urgent || f.Level != store.LevelWatch
	}
	own := 0 // the rank of the product's own most urgent target
	for _, t := range targets {
		if urgent && t.level == store.LevelWatch {
			continue
		}
		rank := patch.ActionRank(t.level)
		if rank > patch.ActionRank(out.Level) {
			out.Level = t.level
		}
		if t.version != "" {
			own = max(own, rank)
		}
		if t.version == "" {
			if !slices.Contains(out.Components, t.component) {
				out.Components = append(out.Components, t.component)
			}
			continue
		}
		if out.Version == "" || versionAbove(pf.scheme, t.version, out.Version) {
			out.Version = t.version
		}
	}
	slices.Sort(out.Components)
	out.ComponentsFirst = own < patch.ActionRank(out.Level)
	if out.Version == "" {
		if len(out.Components) == 0 {
			return nil, nil
		}
		return out, nil
	}
	checks, err := r.releaseChecks(p, pf)
	if err != nil {
		return nil, err
	}
	check, checked := checks[out.Version]
	if checked {
		out.Check = &TargetCheck{Affected: len(check.Affected), Unknown: len(check.Unknown), Complete: check.Complete}
	}
	line := lineOf(pf.scheme, out.Version)
	for _, t := range targets {
		if t.version == "" || versionAbove(pf.scheme, t.version, out.Version) ||
			slices.Contains(check.Affected, t.vuln) || slices.Contains(check.Unknown, t.vuln) {
			continue
		}
		if check.Complete || t.version == out.Version || line != "" && lineOf(pf.scheme, t.version) == line {
			out.Closes++
		}
	}
	return out, nil
}

// productTarget is the product release that closes f, a finding of the product itself; "" when none is known.
func productTarget(pf *productFacts, f store.Finding) string {
	v := pf.fix.Release(f)
	if v == "" {
		// Without a stored release list only the advisory names a version, and it may be a pre-release or on an
		// older line.
		if vercmp.Prerelease(pf.scheme, f.FixedIn) || pf.fix.FixedBelow(f) {
			return ""
		}
		v = f.FixedIn
	}
	if f.FixKnown != nil && *f.FixKnown > 0 && f.CleanIn != "" {
		v = f.CleanIn
	}
	if !vercmp.Valid(pf.scheme, v) {
		return ""
	}
	return v
}

// versionAbove reports whether a orders above b.
func versionAbove(sc vercmp.Scheme, a, b string) bool {
	c, err := vercmp.Compare(sc, a, b)
	return err == nil && c > 0
}

// handedOver reports whether the resolved finding f went on as its successor. After a rollback the reopened finding
// keeps the successor it once had, and the two name each other: the one resolved last is where it ended.
func handedOver(f store.Finding, byID map[int64]store.Finding) bool {
	s, ok := byID[f.SuccessorID]
	if !ok {
		return false
	}
	if s.ResolvedAt == nil {
		return true
	}
	return cmp.Or(s.ResolvedAt.Compare(*f.ResolvedAt), cmp.Compare(s.ID, f.ID)) > 0
}

// exposure is each product's findings over time: the open ones, most urgent first, then the oldest, and the ones
// closed within exposureWindow. A finding handed over to a successor (the running version changed, the vuln stayed)
// is not closed: the successor starts where the first of its predecessors did.
func (r *reader) exposure(all []store.Finding) (map[string][]ExposureRow, error) {
	began := map[int64]time.Time{}
	prev := map[int64][]store.Finding{}
	byID := make(map[int64]store.Finding, len(all))
	for _, f := range all {
		byID[f.ID] = f
		if f.SuccessorID != 0 {
			prev[f.SuccessorID] = append(prev[f.SuccessorID], f)
		}
	}
	var start func(f store.Finding) time.Time
	start = func(f store.Finding) time.Time {
		if t, ok := began[f.ID]; ok {
			return t
		}
		t := f.FirstSeen
		began[f.ID] = t // ends a loop of successors
		for _, pr := range prev[f.ID] {
			if s := start(pr); s.Before(t) {
				t = s
			}
		}
		began[f.ID] = t
		return t
	}
	type item struct {
		row  ExposureRow
		rank int
		from time.Time
	}
	items := map[string][]item{}
	for _, f := range all {
		if f.ResolvedAt != nil && (handedOver(f, byID) || r.now.Sub(*f.ResolvedAt) > exposureWindow) {
			continue
		}
		if _, ok := r.byID[f.ProductID]; !ok {
			continue
		}
		action, err := r.action(f)
		if err != nil {
			return nil, err
		}
		from := start(f)
		_, muted := r.mutes[f.ID]
		it := item{row: ExposureRow{VulnID: f.VulnID, Action: action, From: ts(from), To: tsPtr(f.ResolvedAt),
			Muted: muted}, from: from}
		if f.ResolvedAt == nil {
			it.rank = patch.ActionRank(action)
		}
		items[f.ProductID] = append(items[f.ProductID], it)
	}
	out := make(map[string][]ExposureRow, len(items))
	for id, its := range items {
		slices.SortStableFunc(its, func(a, b item) int {
			return cmp.Or(cmp.Compare(b.rank, a.rank), a.from.Compare(b.from), cmp.Compare(a.row.VulnID, b.row.VulnID))
		})
		for _, it := range its {
			out[id] = append(out[id], it.row)
		}
	}
	return out, nil
}
