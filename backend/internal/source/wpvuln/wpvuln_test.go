package wpvuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func server(t *testing.T, routes map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func verdicts(t *testing.T, a source.Advisory, pkg source.PackageRef, want map[string]source.Verdict) {
	t.Helper()
	for ver, w := range want {
		if v, _ := source.Match(a, pkg, ver); v != w {
			t.Errorf("%s %s = %v, want %v", a.ID, ver, v, w)
		}
	}
}

func TestCore(t *testing.T) {
	srv := server(t, map[string]string{"/core/7.1.4/": string(fixture(t, "wpvuln-core-7.1.4.json"))})
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL + "/"}
	advs, err := c.Core(context.Background(), "7.1.4")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, a := range advs {
		ids[a.ID] = true
	}
	if len(advs) != 24 || len(ids) != 24 {
		t.Fatalf("advisories = %d, distinct ids = %d", len(advs), len(ids))
	}
	a := advs[0]
	if a.Source != "wpvuln" || a.ID != "e4a2927eea8d68cc99a5fa288dabb2972ce6adba" || !strings.HasPrefix(a.Summary, "WordPress Core 6.9.0 - 7.1.4") {
		t.Errorf("advisory = %+v", a)
	}
	verdicts(t, a, source.PackageRef{Ecosystem: "WordPress", Name: "core"},
		map[string]source.Verdict{"7.1.4": source.AffectedYes, "7.1.5": source.NotAffected})
}

func TestPlugin(t *testing.T) {
	srv := server(t, map[string]string{"/plugin/elementor/": string(fixture(t, "wpvuln-plugin-elementor.json"))})
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}
	advs, err := c.Plugin(context.Background(), "elementor")
	if err != nil {
		t.Fatal(err)
	}
	if len(advs) != 4 {
		t.Fatalf("advisories = %d", len(advs))
	}
	a := advs[0]
	if strings.Join(a.Aliases, ",") != "CVE-2026-120850" || a.CVSSScore != 6.5 || a.Severity != source.SeverityMedium {
		t.Errorf("advisory = %+v", a)
	}
	if r := a.Affected[0].Ranges; len(r) != 1 || r[0] != (vercmp.Range{Fixed: "4.3.6"}) {
		t.Errorf("Ranges = %v", r)
	}
	verdicts(t, a, source.PackageRef{Ecosystem: "WordPress-plugin", Name: "elementor"},
		map[string]source.Verdict{"4.3.5": source.AffectedYes, "4.3.6": source.NotAffected})
}

func TestPluginOperators(t *testing.T) {
	body := `{"error":0,"data":{"vulnerability":[
	 {"uuid":"u1","name":"A &amp; B","operator":{"min_version":"1.0","min_operator":"ge","max_version":"2.0","max_operator":"le","unfixed":"0"},"source":[]},
	 {"uuid":"u2","name":"n2","operator":{"min_version":null,"max_version":"3.0","max_operator":"le","unfixed":"1"},"source":[]},
	 {"uuid":"u3","name":"n3","operator":{"max_version":"3.0","max_operator":"eq","unfixed":0},"source":[]},
	 {"uuid":"u4","name":"n4","operator":{"min_version":"2.0","min_operator":"gt","max_version":"2.5","max_operator":"lt"},"source":[]}
	]}}`
	srv := server(t, map[string]string{"/plugin/x/": body})
	advs, err := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}.Plugin(context.Background(), "x")
	if err != nil {
		t.Fatal(err)
	}
	pkg := source.PackageRef{Ecosystem: "WordPress-plugin", Name: "x"}
	if advs[0].Summary != "A & B" {
		t.Errorf("summary = %q", advs[0].Summary)
	}
	verdicts(t, advs[0], pkg, map[string]source.Verdict{"2.0": source.AffectedYes, "2.1": source.NotAffected})
	// Unfixed: every version is affected, whatever the max version says.
	verdicts(t, advs[1], pkg, map[string]source.Verdict{"9.0": source.AffectedYes})
	// An operator it cannot read gives no range: unknown, not "not affected".
	verdicts(t, advs[2], pkg, map[string]source.Verdict{"1.0": source.AffectedUnknown})
	verdicts(t, advs[3], pkg, map[string]source.Verdict{"2.0": source.NotAffected, "2.1": source.AffectedYes, "2.5": source.NotAffected})
}

func TestEmptyAndErrors(t *testing.T) {
	srv := server(t, map[string]string{
		"/core/1.0/": `{"error":0,"data":{"vulnerability":null}}`,
		"/core/9.9/": `{"error":1,"message":"not found"}`,
	})
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}
	ctx := context.Background()
	if advs, err := c.Core(ctx, "1.0"); err != nil || len(advs) != 0 {
		t.Errorf("core 1.0: %v %v", advs, err)
	}
	for _, v := range []string{"9.9", "404"} {
		if _, err := c.Core(ctx, v); err == nil {
			t.Errorf("core %q: no error", v)
		}
	}
}
