package httpapi

import (
	"cmp"
	"net/http"
	"slices"
	"strings"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/radar/internal/patch"
	"github.com/trick77/radar/internal/store"
)

// Values of the findings route's type parameter.
const (
	typeVulnerability = "vulnerability"
	typeListing       = "listing"
)

// findings answers GET /api/v1/findings?product=&level=&type=&q=&resolved=1: the open findings (resolved ones too with
// resolved=1), by action rank (now, soon, nofix, watch), then newest first, and the listings, newest first. level
// filters by action; a listing is always now and belongs to no product. type narrows to one of the two.
func (a *api) findings(w http.ResponseWriter, r *http.Request) {
	qs := r.URL.Query()
	lvl, typ := qs.Get("level"), qs.Get("type")
	if lvl != "" && patch.ActionRank(lvl) == 0 {
		httpx.WriteError(w, http.StatusBadRequest, "level must be now, soon, nofix or watch")
		return
	}
	if typ != "" && typ != typeVulnerability && typ != typeListing {
		httpx.WriteError(w, http.StatusBadRequest, "type must be vulnerability or listing")
		return
	}
	product, resolved := qs.Get("product"), qs.Get("resolved") == "1"
	q := strings.ToLower(strings.TrimSpace(qs.Get("q")))
	out := FindingList{Findings: []FindingRow{}, Listings: []ListingRow{}}
	if typ != typeListing {
		rows, err := a.findingList(r, product, lvl, q, resolved)
		if err != nil {
			failed(w, r, err)
			return
		}
		out.Findings = rows
	}
	if typ != typeVulnerability && product == "" && (lvl == "" || lvl == store.LevelNow) {
		n, err := a.netReader(r.Context())
		if err != nil {
			failed(w, r, err)
			return
		}
		ls, err := a.d.Store.NetListings(r.Context(), store.NetListingQuery{IncludeResolved: resolved})
		if err != nil {
			failed(w, r, err)
			return
		}
		out.Listings = n.listings(ls, q)
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// findingList is the vulnerability part of the findings route: product, lvl (an action) and q (lower-case) narrow it
// when set.
func (a *api) findingList(r *http.Request, product, lvl, q string, resolved bool) ([]FindingRow, error) {
	rd, err := newReader(r.Context(), a.d.Store, a.now())
	if err != nil {
		return nil, err
	}
	fs, err := a.d.Store.Findings(r.Context(), store.FindingQuery{ProductID: product, IncludeResolved: resolved})
	if err != nil {
		return nil, err
	}
	type kept struct {
		f      store.Finding
		action string
	}
	var keep []kept
	for _, f := range fs {
		action, err := rd.action(f)
		if err != nil {
			return nil, err
		}
		if lvl != "" && action != lvl {
			continue
		}
		if q != "" {
			hit, err := rd.matches(f, q)
			if err != nil {
				return nil, err
			}
			if !hit {
				continue
			}
		}
		keep = append(keep, kept{f, action})
	}
	slices.SortStableFunc(keep, func(x, y kept) int {
		return cmp.Or(cmp.Compare(patch.ActionRank(y.action), patch.ActionRank(x.action)),
			y.f.FirstSeen.Compare(x.f.FirstSeen), cmp.Compare(y.f.ID, x.f.ID))
	})
	ordered := make([]store.Finding, 0, len(keep))
	for _, k := range keep {
		ordered = append(ordered, k.f)
	}
	return rd.findingRows(ordered)
}
