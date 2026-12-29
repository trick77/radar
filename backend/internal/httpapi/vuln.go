package httpapi

import (
	"net/http"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/radar/internal/store"
)

// vuln answers GET /api/v1/vulns/{id}; id may be any of the vuln's aliases, the answer carries the canonical one.
func (a *api) vuln(w http.ResponseWriter, r *http.Request) {
	v, ok, err := a.d.Store.Vuln(r.Context(), r.PathValue("id"))
	if err != nil {
		failed(w, r, err)
		return
	}
	if !ok {
		notFound(w)
		return
	}
	rd, ok := a.reader(w, r)
	if !ok {
		return
	}
	d, err := a.buildVuln(r, rd, v)
	if err != nil {
		failed(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, d)
}

func (a *api) buildVuln(r *http.Request, rd *reader, v store.Vuln) (VulnDetail, error) {
	ctx, st := r.Context(), a.d.Store
	vi, err := rd.vuln(v.ID)
	if err != nil {
		return VulnDetail{}, err
	}
	sg, err := st.Signal(ctx, v.ID)
	if err != nil {
		return VulnDetail{}, err
	}
	recs, err := st.Records(ctx, v.ID)
	if err != nil {
		return VulnDetail{}, err
	}
	fs, err := st.Findings(ctx, store.FindingQuery{VulnID: v.ID, IncludeResolved: true})
	if err != nil {
		return VulnDetail{}, err
	}
	plain, plainOK, err := st.LLMOutput(ctx, v.ID, "plain")
	if err != nil {
		return VulnDetail{}, err
	}
	needs, needsOK, err := st.LLMOutput(ctx, v.ID, "needs")
	if err != nil {
		return VulnDetail{}, err
	}
	fes := make([]findingEvents, 0, len(fs))
	for _, f := range fs {
		alerts, err := st.AlertsFor(ctx, f.ID)
		if err != nil {
			return VulnDetail{}, err
		}
		fe := findingEvents{finding: f, product: rd.byID[f.ProductID].Name, alerts: alerts}
		if m, ok := rd.mutes[f.ID]; ok {
			fe.mute = &m
		}
		fes = append(fes, fe)
	}
	d := VulnDetail{ID: v.ID, Aliases: list(vi.aliases), Title: vi.title, Summary: v.Summary, Details: v.Details,
		Published: tsOrNull(v.Published), Modified: tsOrNull(v.Modified), CWEs: list(v.CWEs), Vector: v.CVSSVector,
		Signals: vi.signals, Plain: textRow(plain, plainOK), Needs: textRow(needs, needsOK),
		Records: make([]RecordRow, 0, len(recs)), Timeline: timeline(v, recs, sg, fes)}
	if d.Level, d.Triggers, err = rd.vulnLevel(fs); err != nil {
		return VulnDetail{}, err
	}
	watched, err := rd.watchedPackages()
	if err != nil {
		return VulnDetail{}, err
	}
	for _, rec := range recs {
		d.Records = append(d.Records, recordRow(rec, watched))
	}
	if d.Findings, err = rd.findingRows(fs); err != nil {
		return VulnDetail{}, err
	}
	return d, nil
}
