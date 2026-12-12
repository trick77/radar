package httpapi

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/trick77/ship/kit/version"
)

var built = fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>Radar</title>")}}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// get asks h for path with the admin token, as a direct caller on this host would (kit's probes answer only loopback
// peers).
func get(h http.Handler, path string) *httptest.ResponseRecorder {
	req := asAdmin(httptest.NewRequest(http.MethodGet, path, nil))
	req.RemoteAddr = "127.0.0.1:40000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestNew(t *testing.T) {
	h := New(Deps{Log: quiet(), AdminToken: adminToken, Dist: built})
	if rec := get(h, "/api/v1/version"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), version.String()) {
		t.Errorf("/api/v1/version = %d %q", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/healthz"); rec.Code != http.StatusOK {
		t.Errorf("/healthz = %d, want 200", rec.Code)
	}
	rec := get(h, "/")
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Error("Content-Security-Policy missing")
	}
	if rec.Header().Get("X-Request-Id") == "" {
		t.Error("X-Request-Id missing: access log not wired")
	}
}
