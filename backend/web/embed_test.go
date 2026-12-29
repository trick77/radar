package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func serve(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestHandler_unbuiltServesPlaceholder(t *testing.T) {
	rec := serve(Handler(fstest.MapFS{".gitkeep": {}}), "/")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "built without its UI") {
		t.Errorf("unbuilt / = %d %q, want 503 and the placeholder", rec.Code, rec.Body.String())
	}
}

func TestPublicAssets_onlyTheList(t *testing.T) {
	d := fstest.MapFS{"index.html": {Data: []byte("shell")}, "other.svg": {Data: []byte("other")}}
	for _, p := range PublicAssetPaths {
		d[p] = &fstest.MapFile{Data: []byte(p)}
	}
	h := PublicAssets(d)
	for _, p := range PublicAssetPaths {
		if rec := serve(h, "/"+p); rec.Code != http.StatusOK || rec.Body.String() != p {
			t.Errorf("/%s = %d %q, want 200 and the file", p, rec.Code, rec.Body.String())
		}
	}
	for _, p := range []string{"/", "/index.html", "/other.svg", "/favicon.ico"} {
		if rec := serve(h, p); rec.Code != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", p, rec.Code)
		}
	}
}

// The list, the files and everything that links them live apart, and a name that drifts breaks the icon without an
// error anywhere. Read from the source tree: dist is empty in a Go-only run.
func TestPublicAssetPaths_matchTheUI(t *testing.T) {
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.FromSlash(path))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, p := range PublicAssetPaths {
		read("../../ui/public/" + p)
	}
	listed := func(from, href string) {
		t.Helper()
		if !slices.Contains(PublicAssetPaths, strings.TrimPrefix(href, "/")) {
			t.Errorf("%s links %q, which is not in PublicAssetPaths", from, href)
		}
	}

	link := regexp.MustCompile(`<link rel="(?:icon|apple-touch-icon|manifest)" href="([^"]+)"`)
	for path, want := range map[string]int{
		"../../ui/index.html":                         4,
		"../internal/httpapi/templates/layout.gohtml": 3,
	} {
		links := link.FindAllSubmatch(read(path), -1)
		if len(links) != want {
			t.Errorf("%s has %d icon and manifest links, want %d", path, len(links), want)
		}
		for _, m := range links {
			listed(path, string(m[1]))
		}
	}

	var manifest struct {
		Icons []struct{ Src, Purpose string }
	}
	if err := json.Unmarshal(read("../../ui/public/site.webmanifest"), &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Icons) != 4 {
		t.Errorf("the manifest has %d icons, want 4", len(manifest.Icons))
	}
	for _, i := range manifest.Icons {
		listed("site.webmanifest", i.Src)
		if maskable := i.Src == "/icon-maskable-512.png"; maskable != (i.Purpose == "maskable") {
			t.Errorf("manifest icon %s has purpose %q", i.Src, i.Purpose)
		}
	}
}
