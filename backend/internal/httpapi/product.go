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
	// maxVersion is the longest running version the API takes to set, in characters.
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

// errSameVersion refuses a replacement that would change nothing.
var errSameVersion = errors.New("from and to are the same version")

// normalize checks To and brings it into the form the store holds for a product of kind; the error is for the caller.
// Whether a version was ever released is not checked, as in the watchlist. From is not checked: it only has to name a
// stored version, and the store holds some (from a watchlist) that To would be refused for.
func (q *runningRequest) normalize(kind watch.Kind) error {
	if q.To != "" {
		if err := checkTo(q.To); err != nil {
			return err
		}
		if trimsPrefix(kind) {
			// Checked again: a bare "v" must not turn into "", which would remove instead of replace.
			q.To = watch.TrimGoVersionPrefix(q.To)
			if q.To == "" {
				return errors.New("to is not a version")
			}
			if err := checkTo(q.To); err != nil {
				return err
			}
		}
	}
	switch {
	case q.From == "" && q.To == "":
		return errors.New("from and to are both empty")
	case q.From == q.To:
		return errSameVersion
	}
	return nil
}

// trimsPrefix reports whether the versions of a product of kind are stored without their leading "v".
func trimsPrefix(kind watch.Kind) bool { return kind == watch.KindGo || kind == watch.KindGitHub }

// checkTo refuses a version no release could have.
func checkTo(v string) error {
	switch {
	case strings.TrimSpace(v) != v:
		return errors.New("to has surrounding whitespace")
	case utf8.RuneCountInString(v) > maxVersion:
		return fmt.Errorf("to is longer than %d characters", maxVersion)
	case strings.ContainsFunc(v, unicode.IsControl):
		return errors.New("to contains a control character")
	}
	return nil
}

// applyRunning makes the change of a normalized request. From is taken as sent first, since a row stored with its "v"
// must stay reachable, then without the prefix.
func (a *api) applyRunning(r *http.Request, p store.Product, q runningRequest) (first bool, err error) {
	first, err = a.d.Store.SetManualRunning(r.Context(), p.ID, q.From, q.To, a.now())
	if !errors.Is(err, store.ErrConflict) || !trimsPrefix(watch.Kind(p.Kind)) {
		return first, err
	}
	trimmed := watch.TrimGoVersionPrefix(q.From)
	switch trimmed {
	case "", q.From: // "" would add instead of replace
		return first, err
	case q.To:
		return false, errSameVersion
	}
	return a.d.Store.SetManualRunning(r.Context(), p.ID, trimmed, q.To, a.now())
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
	first, err := a.applyRunning(r, p, req)
	switch {
	case errors.Is(err, errSameVersion):
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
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
	if err := rd.sortByUrgency(open); err != nil {
		return ProductDetail{}, err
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
