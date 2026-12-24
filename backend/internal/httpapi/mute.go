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

// muteFinding reads the finding a request's token addresses (muteTarget); false after a 404 (a bad token and an
// unknown finding look the same) or a 500. signed is the finding the token was signed for, after its successors.
func (a *api) muteFinding(w http.ResponseWriter, r *http.Request) (f, signed store.Finding, ok bool) {
	if len(a.d.Secret) == 0 {
		notFound(w)
		return store.Finding{}, store.Finding{}, false
	}
	id, ok := alert.Verify(a.d.Secret, r.PathValue("token"))
	if !ok {
		notFound(w)
		return store.Finding{}, store.Finding{}, false
	}
	f, signed, ok, err := muteTarget(r, a.d.Store, id)
	if err != nil {
		failed(w, r, err)
		return store.Finding{}, store.Finding{}, false
	}
	if !ok {
		notFound(w)
		return store.Finding{}, store.Finding{}, false
	}
	return f, signed, true
}

// muteTarget is the finding a mute link for id acts on. A running-version change hands alerts and mute to a
// successor finding: the link follows it. A version that appeared while the signed one was still running is a
// sibling, not a successor: once the signed finding is resolved the link acts on the oldest open sibling (same
// product, vuln and component), and on the resolved finding only when none is open.
func muteTarget(r *http.Request, st *store.Store, id int64) (f, signed store.Finding, ok bool, err error) {
	signed, ok, err = st.LatestFinding(r.Context(), id)
	if err != nil || !ok {
		return store.Finding{}, store.Finding{}, ok, err
	}
	if signed.ResolvedAt == nil {
		return signed, signed, true, nil
	}
	sibs, err := st.OpenSiblings(r.Context(), signed)
	if err != nil {
		return store.Finding{}, store.Finding{}, false, err
	}
	if len(sibs) > 0 {
		return sibs[0], signed, true, nil
	}
	return signed, signed, true, nil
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
	st := MuteState{Kind: muteKindFinding, Finding: &row}
	if m, ok := rd.mutes[f.ID]; ok {
		st.Muted, st.MutedAt, st.Note = true, tsOrNull(m.MutedAt), m.Note
	}
	httpx.WriteJSON(w, http.StatusOK, st)
}

// getMute answers GET /api/v1/mute/{token}. It never changes anything: chat apps fetch links for their previews.
func (a *api) getMute(w http.ResponseWriter, r *http.Request) {
	if id, ok := a.listingToken(r); ok {
		if l, ok := a.muteListing(w, r, id); ok {
			a.writeListingMuteState(w, r, l)
		}
		return
	}
	f, _, ok := a.muteFinding(w, r)
	if !ok {
		return
	}
	a.writeMuteState(w, r, f)
}

// postMute answers POST /api/v1/mute/{token}: mutes the finding at its current level, or unmutes it, together with
// its open siblings (the same vuln at other running versions). Only a finding that was alerted can be muted: the
// addressed one or, when the link moved to a sibling, the one it was signed for.
//
// For a listing's token it mutes or unmutes the listing's subject instead, alerted or not: the address page offers it
// for every listing.
func (a *api) postMute(w http.ResponseWriter, r *http.Request) {
	if id, ok := a.listingToken(r); ok {
		a.postListingMute(w, r, id)
		return
	}
	f, signed, ok := a.muteFinding(w, r)
	if !ok {
		return
	}
	req, ok := decodeMute(w, r)
	if !ok {
		return
	}
	ctx, st := r.Context(), a.d.Store
	alerts, err := st.AlertsFor(ctx, f.ID)
	if err == nil && len(alerts) == 0 && signed.ID != f.ID {
		alerts, err = st.AlertsFor(ctx, signed.ID)
	}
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

// decodeMute reads and checks a mute request's body; false after a 4xx.
func decodeMute(w http.ResponseWriter, r *http.Request) (req muteRequest, ok bool) {
	if !httpx.DecodeJSON(w, r, &req, muteBodyLimit) {
		return req, false
	}
	req.Note = strings.TrimSpace(req.Note)
	switch {
	case req.Action != actionMute && req.Action != actionUnmute:
		httpx.WriteError(w, http.StatusBadRequest, "action must be mute or unmute")
		return req, false
	case utf8.RuneCountInString(req.Note) > maxNote:
		httpx.WriteError(w, http.StatusBadRequest, fmt.Sprintf("note is longer than %d characters", maxNote))
		return req, false
	}
	return req, true
}

// listingToken is the listing a request's token signs; ok is false for any other token, a finding's included.
func (a *api) listingToken(r *http.Request) (id int64, ok bool) {
	if len(a.d.Secret) == 0 {
		return 0, false
	}
	return alert.VerifyListing(a.d.Secret, r.PathValue("token"))
}

// muteListing reads the listing a mute link for id acts on: the subject's open one once the signed one is resolved.
// False after a 404 or a 500.
func (a *api) muteListing(w http.ResponseWriter, r *http.Request, id int64) (store.NetListing, bool) {
	l, ok, err := a.d.Store.NetListing(r.Context(), id)
	if err == nil && ok && l.ResolvedAt != nil {
		var (
			open  store.NetListing
			found bool
		)
		if open, found, err = a.d.Store.OpenNetListing(r.Context(), l.Subject); found {
			l = open
		}
	}
	if err != nil {
		failed(w, r, err)
		return store.NetListing{}, false
	}
	if !ok {
		notFound(w)
	}
	return l, ok
}

// writeListingMuteState answers with the mute state of the listing's subject, read afresh.
func (a *api) writeListingMuteState(w http.ResponseWriter, r *http.Request, l store.NetListing) {
	n, err := a.netReader(r.Context())
	if err != nil {
		failed(w, r, err)
		return
	}
	st := MuteState{Kind: muteKindListing, Subject: l.Subject, Feeds: listingFeeds(l.Feeds)}
	st.Names, _ = n.leading(l.Subject)
	if m, ok := n.mute(l); ok {
		st.Muted, st.MutedAt, st.Note = true, tsOrNull(m.MutedAt), m.Note
	}
	httpx.WriteJSON(w, http.StatusOK, st)
}

// postListingMute mutes the subject of listing id for the feeds that list it now, or unmutes it.
func (a *api) postListingMute(w http.ResponseWriter, r *http.Request, id int64) {
	l, ok := a.muteListing(w, r, id)
	if !ok {
		return
	}
	req, ok := decodeMute(w, r)
	if !ok {
		return
	}
	if err := a.applyListingMute(r, l, req); err != nil {
		failed(w, r, err)
		return
	}
	a.d.Events.Publish()
	a.writeListingMuteState(w, r, l)
}

// applyListingMute stores the mute of l's subject or its removal, and its activity entry. Unmuting a subject that is
// not muted changes nothing.
func (a *api) applyListingMute(r *http.Request, l store.NetListing, req muteRequest) error {
	ctx, st, now := r.Context(), a.d.Store, a.now()
	act := store.Activity{At: now, Kind: "muted", Text: l.Subject + " muted"}
	if req.Action == actionMute {
		feeds := currentFeeds(l)
		if len(feeds) == 0 {
			// Delisted already: muted for the feeds it was on, or the next one to list it would end the mute.
			for _, f := range l.Feeds {
				feeds = append(feeds, f.Feed)
			}
		}
		if err := st.SetNetMute(ctx, store.NetMute{Subject: l.Subject, MutedAt: now, Feeds: feeds,
			Note: req.Note}); err != nil {
			return err
		}
		if req.Note != "" {
			act.Text += ": " + req.Note
		}
		return st.AddActivity(ctx, act)
	}
	_, muted, err := st.NetMute(ctx, l.Subject)
	if err != nil || !muted {
		return err
	}
	if err := st.ClearNetMute(ctx, l.Subject); err != nil {
		return err
	}
	act.Kind, act.Text = "unmuted", l.Subject+" unmuted"
	return st.AddActivity(ctx, act)
}

// applyMute stores the mute or its removal, for the finding and its open siblings alike, and its activity entry.
// Unmuting a group that is not muted changes nothing.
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
		if err := st.SetMuteGroup(ctx, store.Mute{FindingID: f.ID, MutedAt: now, Level: f.Level,
			Note: req.Note}); err != nil {
			return err
		}
		act.Kind, act.Text = "muted", fmt.Sprintf("%s muted in %s", f.VulnID, where)
		if req.Note != "" {
			act.Text += ": " + req.Note
		}
		return st.AddActivity(ctx, act)
	}
	n, err := st.ClearMuteGroup(ctx, f.ID)
	if err != nil || n == 0 {
		return err
	}
	act.Kind, act.Text = "unmuted", fmt.Sprintf("%s unmuted in %s", f.VulnID, where)
	return st.AddActivity(ctx, act)
}
