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

	"github.com/trick77/radar/web"
)

// built is a UI build: the shell, the public icons and one file that stays behind the sign-in.
var built = func() fstest.MapFS {
	d := fstest.MapFS{
		"index.html": {Data: []byte("<!doctype html><title>Radar</title>")},
		"other.svg":  {Data: []byte("gated file")},
	}
	for _, p := range web.PublicAssetPaths {
		d[p] = &fstest.MapFile{Data: []byte("public " + p)}
	}
	return d
}()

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

// Signed out, a browser gets the icons and the manifest, and nothing else of the build.
func TestNew_publicAssets(t *testing.T) {
	h := New(Deps{Log: quiet(), AdminToken: adminToken, Dist: built})
	for _, p := range web.PublicAssetPaths {
		rec := visit(h, "/"+p, "Sec-Fetch-Mode", "no-cors")
		if rec.Code != http.StatusOK || rec.Body.String() != "public "+p {
			t.Errorf("/%s signed out = %d %q, want 200 and the file", p, rec.Code, rec.Body.String())
		}
		if c := cookie(rec, "radar_next"); c != nil {
			t.Errorf("/%s set radar_next = %q", p, c.Value)
		}
	}
	// Chrome ignores a manifest served as text/plain.
	if ct := visit(h, "/site.webmanifest").Header().Get("Content-Type"); ct != "application/manifest+json" {
		t.Errorf("manifest Content-Type = %q", ct)
	}
	if rec := visit(h, "/other.svg"); rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), "gated file") {
		t.Errorf("/other.svg signed out = %d %q, want it gated", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/other.svg"); rec.Code != http.StatusOK {
		t.Errorf("/other.svg signed in = %d, want 200", rec.Code)
	}
	if page := visit(h, "/login").Body.String(); !strings.Contains(page, `href="/icon.svg"`) {
		t.Error("the sign-in page links no icon")
	}
}
