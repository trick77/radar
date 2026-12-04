package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/trick77/ship/kit/version"
)

var (
	built   = fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>Radar</title>")}}
	unbuilt = fstest.MapFS{".gitkeep": {}}
)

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

func TestNew_version(t *testing.T) {
	rec := get(New(Deps{Log: quiet(), AdminToken: adminToken, Dist: unbuilt}), "/api/v1/version")
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1/version = %d, want 200", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	if body["version"] != version.String() {
		t.Errorf("version = %q, want %q", body["version"], version.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
}

func TestNew_healthz(t *testing.T) {
	rec := get(New(Deps{Log: quiet(), AdminToken: adminToken, Dist: unbuilt}), "/healthz")
	if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Errorf("/healthz = %d %q, want 200 ok", rec.Code, rec.Body.String())
	}
}

func TestNew_builtServesTheShell(t *testing.T) {
	rec := get(New(Deps{Log: quiet(), AdminToken: adminToken, Dist: built}), "/products/1")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<title>Radar</title>") {
		t.Errorf("/products/1 = %d %q, want 200 and the shell", rec.Code, rec.Body.String())
	}
}

func TestNew_unbuiltServesPlaceholder(t *testing.T) {
	rec := get(New(Deps{Log: quiet(), AdminToken: adminToken, Dist: unbuilt}), "/")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "built without its UI") {
		t.Errorf("unbuilt / = %d %q, want 503 and the placeholder", rec.Code, rec.Body.String())
	}
}

func TestNew_unknownAPIRouteIs404(t *testing.T) {
	if rec := get(New(Deps{Log: quiet(), AdminToken: adminToken, Dist: built}), "/api/v1/nope"); rec.Code != http.StatusNotFound {
		t.Errorf("/api/v1/nope = %d, want 404", rec.Code)
	}
}

func TestNew_securityHeaders(t *testing.T) {
	rec := get(New(Deps{Log: quiet(), AdminToken: adminToken, Dist: built}), "/")
	if csp := rec.Header().Get("Content-Security-Policy"); csp == "" {
		t.Error("Content-Security-Policy missing")
	}
	if rec.Header().Get("X-Request-Id") == "" {
		t.Error("X-Request-Id missing: access log not wired")
	}
}
