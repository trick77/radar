package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/watch"
)

const (
	// maxVersion is the longest running version set by hand, in characters.
	maxVersion = 64
	// runningBodyLimit bounds a running-version request body.
	runningBodyLimit = 4 << 10
)

// runningRequest is the body of POST /api/v1/products/{id}/running: From "" adds To, To "" removes From, both replace
// From by To.
type runningRequest struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// normalize checks both versions and brings them into the form the store holds for a product of kind; the error is
// for the caller. Whether a version was ever released is not checked, as in the watchlist.
func (q *runningRequest) normalize(kind watch.Kind) error {
	for _, f := range []struct {
		name string
		v    *string
	}{{"from", &q.From}, {"to", &q.To}} {
		if *f.v == "" {
			continue
		}
		if err := checkVersion(f.name, *f.v); err != nil {
			return err
		}
		if kind != watch.KindGo && kind != watch.KindGitHub {
			continue
		}
		// Checked again: a bare "v" must not turn into "", which would remove or add instead of replace.
		*f.v = watch.TrimGoVersionPrefix(*f.v)
		if *f.v == "" {
			return fmt.Errorf("%s is not a version", f.name)
		}
		if err := checkVersion(f.name, *f.v); err != nil {
			return err
		}
	}
	switch {
	case q.From == "" && q.To == "":
		return errors.New("from and to are both empty")
	case q.From == q.To:
		return errors.New("from and to are the same version")
	}
	return nil
}

// checkVersion refuses a version no release could have; name is its field.
func checkVersion(name, v string) error {
	switch {
	case strings.TrimSpace(v) != v:
		return fmt.Errorf("%s has surrounding whitespace", name)
	case utf8.RuneCountInString(v) > maxVersion:
		return fmt.Errorf("%s is longer than %d characters", name, maxVersion)
	case strings.ContainsFunc(v, unicode.IsControl):
		return fmt.Errorf("%s contains a control character", name)
	}
	return nil
}

// postRunning answers POST /api/v1/products/{id}/running: adds, replaces or removes a running version set by hand and
// answers like GET /api/v1/products/{id}.
func (a *api) postRunning(w http.ResponseWriter, r *http.Request) {
	rd, ok := a.reader(w, r)
	if !ok {
		return
	}
	p, ok := rd.byID[r.PathValue("id")]
	if !ok {
		notFound(w)
		return
	}
	var req runningRequest
	if !httpx.DecodeJSON(w, r, &req, runningBodyLimit) {
		return
	}
	if err := req.normalize(watch.Kind(p.Kind)); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	first, err := a.d.Store.SetManualRunning(r.Context(), p.ID, req.From, req.To, a.now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		notFound(w)
		return
	case errors.Is(err, store.ErrNotManual):
		httpx.WriteError(w, http.StatusBadRequest, "versions of an own image come from its hosts")
		return
	case errors.Is(err, store.ErrConflict):
		httpx.WriteError(w, http.StatusConflict, req.From+" is not a version set by hand")
		return
	case err != nil:
		failed(w, r, err)
		return
	}
	a.d.Events.Publish()
	if a.d.Kick != nil {
		a.d.Kick(first)
	}
	a.product(w, r)
}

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
