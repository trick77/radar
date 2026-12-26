package httpapi

import (
	"net/http"

	"github.com/trick77/ship/kit/httpx"
	kitsecret "github.com/trick77/ship/kit/secret"
)

// adminTokenName is how a caller holding the admin token is shown: it is a credential, not a person.
const adminTokenName = "admin token"

// meResponse is who the request is signed in as.
type meResponse struct {
	Name string `json:"name"`
}

// me answers who the caller is: the person's full name for an OIDC session (the user name when the provider sends
// none), "admin token" for a session minted from the token or a Bearer request. It sits behind RequireAdmin; the 401
// below only answers a mount without it.
func (a *api) me(w http.ResponseWriter, r *http.Request) {
	if presented, ok := httpx.Bearer(r); ok && a.d.AdminToken != "" && kitsecret.Match(presented, a.d.AdminToken) {
		httpx.WriteJSON(w, http.StatusOK, meResponse{Name: adminTokenName})
		return
	}
	claims, ok := a.sessions.Read(r)
	if !ok || a.d.AdminToken == "" {
		httpx.WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	name := claims.Name
	if name == "" {
		name = claims.Username()
	}
	if claims.Subject == adminTokenSubject {
		name = adminTokenName
	}
	httpx.WriteJSON(w, http.StatusOK, meResponse{Name: name})
}
