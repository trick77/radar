package httpapi

import (
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/radar/internal/alert"
	"github.com/trick77/radar/internal/store"
)

const (
	// maxNote is the longest mute note, in characters.
	maxNote = 500
	// muteBodyLimit bounds a mute request body.
	muteBodyLimit = 4 << 10
)

// Mute actions.
const (
	actionMute   = "mute"
	actionUnmute = "unmute"
)

// muteRequest is the body of POST /api/v1/mute/{token}.
type muteRequest struct {
	Action string `json:"action"`
	Note   string `json:"note"`
}

// muteFinding reads the finding a request's token signs, or the newest successor of it; false after a 404 (a bad
// token and an unknown finding look the same) or a 500.
func (a *api) muteFinding(w http.ResponseWriter, r *http.Request) (store.Finding, bool) {
	if len(a.d.Secret) == 0 {
		notFound(w)
		return store.Finding{}, false
	}
	id, ok := alert.Verify(a.d.Secret, r.PathValue("token"))
	if !ok {
		notFound(w)
		return store.Finding{}, false
	}
	// A running-version change hands alerts and mute to a successor finding: the link follows it.
	f, ok, err := a.d.Store.LatestFinding(r.Context(), id)
	if err != nil {
		failed(w, r, err)
		return store.Finding{}, false
	}
	if !ok {
		notFound(w)
		return store.Finding{}, false
	}
	return f, true
}

// writeMuteState answers with the finding's mute state, read afresh.
func (a *api) writeMuteState(w http.ResponseWriter, r *http.Request, f store.Finding) {
	rd, ok := a.reader(w, r)
	if !ok {
		return
	}
	row, err := rd.findingRow(f)
	if err != nil {
		failed(w, r, err)
		return
	}
	st := MuteState{Finding: row}
	if m, ok := rd.mutes[f.ID]; ok {
		st.Muted, st.MutedAt, st.Note = true, tsOrNull(m.MutedAt), m.Note
	}
	httpx.WriteJSON(w, http.StatusOK, st)
}

// getMute answers GET /api/v1/mute/{token}. It never changes anything: chat apps fetch links for their previews.
func (a *api) getMute(w http.ResponseWriter, r *http.Request) {
	f, ok := a.muteFinding(w, r)
	if !ok {
		return
	}
	a.writeMuteState(w, r, f)
}

// postMute answers POST /api/v1/mute/{token}: mutes the finding at its current level, or unmutes it. Only a finding
// that was alerted can be muted.
func (a *api) postMute(w http.ResponseWriter, r *http.Request) {
	f, ok := a.muteFinding(w, r)
	if !ok {
		return
	}
	var req muteRequest
	if !httpx.DecodeJSON(w, r, &req, muteBodyLimit) {
		return
	}
	req.Note = strings.TrimSpace(req.Note)
	switch {
	case req.Action != actionMute && req.Action != actionUnmute:
		httpx.WriteError(w, http.StatusBadRequest, "action must be mute or unmute")
		return
	case utf8.RuneCountInString(req.Note) > maxNote:
		httpx.WriteError(w, http.StatusBadRequest, fmt.Sprintf("note is longer than %d characters", maxNote))
		return
	}
	ctx, st := r.Context(), a.d.Store
	alerts, err := st.AlertsFor(ctx, f.ID)
	if err != nil {
		failed(w, r, err)
		return
	}
	if len(alerts) == 0 {
		httpx.WriteError(w, http.StatusConflict, "finding was never alerted")
		return
	}
	if err := a.applyMute(r, f, req); err != nil {
		failed(w, r, err)
		return
	}
	a.d.Events.Publish()
	a.writeMuteState(w, r, f)
}

// applyMute stores the mute or its removal and its activity entry. Unmuting a finding that is not muted changes
// nothing.
func (a *api) applyMute(r *http.Request, f store.Finding, req muteRequest) error {
	ctx, st, now := r.Context(), a.d.Store, a.now()
	products, err := st.Products(ctx)
	if err != nil {
		return err
	}
	where := f.ProductID
	for _, p := range products {
		if p.ID == f.ProductID {
			where = p.Name
		}
	}
	where += " " + f.Running
	act := store.Activity{At: now, ProductID: f.ProductID, VulnID: f.VulnID}
	if req.Action == actionMute {
		if err := st.SetMute(ctx, store.Mute{FindingID: f.ID, MutedAt: now, Level: f.Level, Note: req.Note}); err != nil {
			return err
		}
		act.Kind, act.Text = "muted", fmt.Sprintf("%s muted in %s", f.VulnID, where)
		if req.Note != "" {
			act.Text += ": " + req.Note
		}
		return st.AddActivity(ctx, act)
	}
	if _, muted, err := st.Mute(ctx, f.ID); err != nil || !muted {
		return err
	}
	if err := st.ClearMute(ctx, f.ID); err != nil {
		return err
	}
	act.Kind, act.Text = "unmuted", fmt.Sprintf("%s unmuted in %s", f.VulnID, where)
	return st.AddActivity(ctx, act)
}
