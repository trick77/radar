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

// findings answers GET /api/v1/findings?product=&level=&q=&resolved=1: the open findings (resolved ones too with
// resolved=1), by action rank (now, soon, nofix, watch), then newest first. level filters by action.
func (a *api) findings(w http.ResponseWriter, r *http.Request) {
	qs := r.URL.Query()
	lvl := qs.Get("level")
	if lvl != "" && patch.ActionRank(lvl) == 0 {
		httpx.WriteError(w, http.StatusBadRequest, "level must be now, soon, nofix or watch")
		return
	}
	rd, ok := a.reader(w, r)
	if !ok {
		return
	}
	fs, err := a.d.Store.Findings(r.Context(), store.FindingQuery{ProductID: qs.Get("product"),
		IncludeResolved: qs.Get("resolved") == "1"})
	if err != nil {
		failed(w, r, err)
		return
	}
	q := strings.ToLower(strings.TrimSpace(qs.Get("q")))
	type kept struct {
		f      store.Finding
		action string
	}
	var keep []kept
	for _, f := range fs {
		action, err := rd.action(f)
		if err != nil {
			failed(w, r, err)
			return
		}
		if lvl != "" && action != lvl {
			continue
		}
		if q != "" {
			hit, err := rd.matches(f, q)
			if err != nil {
				failed(w, r, err)
				return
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
	rows, err := rd.findingRows(ordered)
	if err != nil {
		failed(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, FindingList{Findings: rows})
}
