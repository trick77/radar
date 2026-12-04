package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMe(t *testing.T) {
	fx := newFixture(t)
	var got meResponse
	fx.getJSON(t, "/api/v1/me", &got)
	if got.Name != "admin token" {
		t.Errorf("Bearer: name = %q, want admin token", got.Name)
	}
	for _, tc := range []struct{ user, want string }{{"", "admin token"}, {"jan", "jan"}} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
		req.AddCookie(NewSessionCookieForTest(adminToken, tc.user))
		rec := httptest.NewRecorder()
		fx.h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("session %q: status = %d %s", tc.user, rec.Code, rec.Body.String())
		}
		var me meResponse
		decode(t, rec, &me)
		if me.Name != tc.want {
			t.Errorf("session %q: name = %q, want %q", tc.user, me.Name, tc.want)
		}
	}
	wantError(t, fx.anon(http.MethodGet, "/api/v1/me", nil), http.StatusUnauthorized, "unauthorized")
}
