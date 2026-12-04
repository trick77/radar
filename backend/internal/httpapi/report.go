package httpapi

import (
	"crypto/subtle"
	"errors"
	"net/http"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/radar/internal/agentwire"
	"github.com/trick77/radar/internal/enroll"
	"github.com/trick77/radar/internal/inventory"
)

// unauthorized answers 401 the same way for a missing, a malformed and an unknown token.
func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	httpx.WriteError(w, http.StatusUnauthorized, "unauthorized")
}

// postReport takes an agent's report. The host is the one its token belongs to; the body is read only after that.
// Neither the token nor its hash is ever logged.
func (a *api) postReport(w http.ResponseWriter, r *http.Request) {
	token, ok := httpx.Bearer(r)
	if !ok {
		unauthorized(w)
		return
	}
	hash := enroll.Hash(token)
	h, found, err := a.d.Store.HostByToken(r.Context(), hash)
	if err != nil {
		failed(w, r, err)
		return
	}
	if !found || subtle.ConstantTimeCompare(h.TokenHash, hash) != 1 {
		unauthorized(w)
		return
	}
	if enc := r.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		httpx.WriteError(w, http.StatusUnsupportedMediaType, "unsupported content encoding")
		return
	}
	var rep agentwire.Report
	if !httpx.DecodeJSON(w, r, &rep, agentwire.MaxBody) {
		return
	}
	if err := a.d.Inventory.Ingest(r.Context(), h, rep); err != nil {
		if inv := (*inventory.InvalidError)(nil); errors.As(err, &inv) {
			httpx.WriteError(w, http.StatusBadRequest, inv.Msg)
			return
		}
		failed(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
