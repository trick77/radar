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
	// Closes is how many of the Open findings Version closes.
	Closes int `json:"closes"`
	Open   int `json:"open"`
	// Components are the libraries with a fixed version of their own, sorted, never null. That version is the
	// library's, not a product release: which release carries it is not known.
	Components []string `json:"components"`
}

// ExposureRow is how long a finding has been open, or was.
type ExposureRow struct {
	VulnID string  `json:"vulnId"`
	Action string  `json:"action"`
	From   string  `json:"from"`
	To     *string `json:"to"`
}

// upgrade is the RunningUpgrade of version running from the product's open findings, nil when nothing can be
// installed. The version is the highest of the releases its now and soon findings need; the watch findings choose
// only when there is no other. A finding counts as closed when its own release is at or below that version and the
// version's check does not list its vuln.
func (r *reader) upgrade(p store.Product, pf *productFacts, running string, open []store.Finding) (*RunningUpgrade, error) {
	type target struct {
		vuln, version string
		urgent        bool
	}
	out := &RunningUpgrade{Components: []string{}}
	var targets []target
	for _, f := range open {
		if f.ResolvedAt != nil || f.Running != running {
			continue
		}
		out.Open++
		if f.FixedIn == "" || !pf.fix.Patchable(f) {
			continue
		}
		if pf.self == "" || f.Component != pf.self {
			if !slices.Contains(out.Components, f.Component) {
				out.Components = append(out.Components, f.Component)
			}
			continue
		}
		// Without a stored release list only the advisory names a version.
		v := cmp.Or(pf.fix.Release(f), f.FixedIn)
		if f.FixKnown != nil && *f.FixKnown > 0 && f.CleanIn != "" {
			v = f.CleanIn
		}
		if vercmp.Valid(pf.scheme, v) {
			targets = append(targets, target{f.VulnID, v, f.Level != store.LevelWatch})
		}
	}
	slices.Sort(out.Components)
	urgent := slices.ContainsFunc(targets, func(t target) bool { return t.urgent })
	for _, t := range targets {
		if urgent && !t.urgent {
			continue
		}
		if out.Version == "" || versionAbove(pf.scheme, t.version, out.Version) {
			out.Version = t.version
		}
	}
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
	check := checks[out.Version]
	for _, t := range targets {
		if !versionAbove(pf.scheme, t.version, out.Version) && !slices.Contains(check.Affected, t.vuln) &&
			!slices.Contains(check.Unknown, t.vuln) {
			out.Closes++
		}
	}
	return out, nil
}

// versionAbove reports whether a orders above b.
func versionAbove(sc vercmp.Scheme, a, b string) bool {
	c, err := vercmp.Compare(sc, a, b)
	return err == nil && c > 0
}

// exposure is each product's findings over time: the open ones, most urgent first, then the oldest, and the ones
// closed within exposureWindow. A finding handed over to a successor (the running version changed, the vuln stayed)
// is not closed: the successor starts where the first of its predecessors did.
func (r *reader) exposure(all []store.Finding) (map[string][]ExposureRow, error) {
	began := map[int64]time.Time{}
	prev := map[int64][]store.Finding{}
	for _, f := range all {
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
		if f.SuccessorID != 0 || f.ResolvedAt != nil && r.now.Sub(*f.ResolvedAt) > exposureWindow {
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
		it := item{row: ExposureRow{VulnID: f.VulnID, Action: action, From: ts(from), To: tsPtr(f.ResolvedAt)},
			from: from}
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
