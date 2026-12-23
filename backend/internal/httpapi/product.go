package httpapi

import (
	"net/http"
	"slices"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/radar/internal/store"
)

// product answers GET /api/v1/products/{id}.
func (a *api) product(w http.ResponseWriter, r *http.Request) {
	rd, ok := a.reader(w, r)
	if !ok {
		return
	}
	p, ok := rd.byID[r.PathValue("id")]
	if !ok {
		notFound(w)
		return
	}
	d, err := a.buildProduct(r, rd, p)
	if err != nil {
		failed(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, d)
}

func (a *api) buildProduct(r *http.Request, rd *reader, p store.Product) (ProductDetail, error) {
	all, err := a.d.Store.Findings(r.Context(), store.FindingQuery{ProductID: p.ID, IncludeResolved: true})
	if err != nil {
		return ProductDetail{}, err
	}
	var open, resolved []store.Finding
	for _, f := range all {
		if f.ResolvedAt == nil {
			open = append(open, f)
		} else {
			resolved = append(resolved, f)
		}
	}
	slices.SortStableFunc(resolved, func(x, y store.Finding) int { return y.ResolvedAt.Compare(*x.ResolvedAt) })
	resolved = resolved[:min(len(resolved), resolvedLimit)]
	var d ProductDetail
	if d.Product, err = rd.productRow(p, open); err != nil {
		return ProductDetail{}, err
	}
	if d.Components, err = rd.componentRows(p, open); err != nil {
		return ProductDetail{}, err
	}
	if d.Lines, err = rd.lineRows(p); err != nil {
		return ProductDetail{}, err
	}
	if d.Versions, d.VersionVulns, err = rd.versionRows(p); err != nil {
		return ProductDetail{}, err
	}
	if d.Findings, err = rd.findingRows(open); err != nil {
		return ProductDetail{}, err
	}
	if d.Resolved, err = rd.findingRows(resolved); err != nil {
		return ProductDetail{}, err
	}
	if d.Trend, err = rd.trend(p.ID); err != nil {
		return ProductDetail{}, err
	}
	ex, err := rd.exposure(all)
	if err != nil {
		return ProductDetail{}, err
	}
	d.Exposure = list(ex[p.ID])
	if d.Hosts, err = a.productHosts(r, p.ID); err != nil {
		return ProductDetail{}, err
	}
	return d, nil
}
