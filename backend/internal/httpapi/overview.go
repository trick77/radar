package httpapi

import (
	"net/http"

	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/version"

	"github.com/trick77/radar/internal/store"
)

// overview answers GET /api/v1/overview.
func (a *api) overview(w http.ResponseWriter, r *http.Request) {
	ov, err := a.buildOverview(r)
	if err != nil {
		failed(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, ov)
}

func (a *api) buildOverview(r *http.Request) (Overview, error) {
	ctx := r.Context()
	rd, err := newReader(ctx, a.d.Store, a.now())
	if err != nil {
		return Overview{}, err
	}
	all, err := a.d.Store.Findings(ctx, store.FindingQuery{IncludeResolved: true})
	if err != nil {
		return Overview{}, err
	}
	byProduct := map[string][]store.Finding{}
	ov := Overview{GeneratedAt: ts(rd.now), Version: version.String(), Products: []ProductRow{}}
	for _, f := range all {
		if f.ResolvedAt != nil {
			continue
		}
		byProduct[f.ProductID] = append(byProduct[f.ProductID], f)
		action, err := rd.action(f)
		if err != nil {
			return Overview{}, err
		}
		ov.Counts.add(action)
	}
	for _, p := range rd.products {
		row, err := rd.productRow(p, byProduct[p.ID])
		if err != nil {
			return Overview{}, err
		}
		ov.Products = append(ov.Products, row)
	}
	if ov.Exposure, err = rd.exposure(all); err != nil {
		return Overview{}, err
	}
	open := ov.Counts.Now + ov.Counts.Soon + ov.Counts.NoFix + ov.Counts.Watch
	if ov.Figures, err = a.figures(ctx, rd.now, open, ov.Exposure); err != nil {
		return Overview{}, err
	}
	// A sent alert repeats the change it is about, and a pass that sends many would push the changes out of the limit.
	acts, err := a.d.Store.RecentActivity(ctx, activityLimit, "alert-sent")
	if err != nil {
		return Overview{}, err
	}
	ov.Activity = activityRows(acts)
	states, err := a.d.Store.SourceStates(ctx)
	if err != nil {
		return Overview{}, err
	}
	ov.Sources = sourceRows(states)
	ov.Network, err = a.networkCounts(ctx)
	return ov, err
}
