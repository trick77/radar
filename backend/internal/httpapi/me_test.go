package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	kitauth "github.com/trick77/ship/kit/auth"
)

func TestMe(t *testing.T) {
	fx := newFixture(t)
	var got meResponse
	fx.getJSON(t, "/api/v1/me", &got)
	if got.Name != "admin token" {
		t.Errorf("Bearer: name = %q, want admin token", got.Name)
	}
	for want, c := range map[string]kitauth.Claims{
		"Jan Mueller": {Subject: "sub-jan", PreferredUsername: "jan", Name: "Jan Mueller"},
		"jan":         {Subject: "sub-jan", PreferredUsername: "jan"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
		req.AddCookie(ClaimsCookieForTest(adminToken, c))
		rec := httptest.NewRecorder()
		fx.h.ServeHTTP(rec, req)
		var me meResponse
		decode(t, rec, &me)
		if rec.Code != http.StatusOK || me.Name != want {
			t.Errorf("session: %d name = %q, want %q", rec.Code, me.Name, want)
		}
	}
}
