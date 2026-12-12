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
	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	req.AddCookie(NewSessionCookieForTest(adminToken, "jan"))
	rec := httptest.NewRecorder()
	fx.h.ServeHTTP(rec, req)
	var me meResponse
	decode(t, rec, &me)
	if rec.Code != http.StatusOK || me.Name != "jan" {
		t.Errorf("session: %d name = %q, want jan", rec.Code, me.Name)
	}
}
