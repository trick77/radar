package wpvuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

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

func TestCore(t *testing.T) {
	srv := server(t, map[string]string{"/core/7.1.4/": string(fixture(t, "wpvuln-core-7.1.4.json"))})
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL + "/"}
	advs, err := c.Core(context.Background(), "7.1.4")
	if err != nil {
		t.Fatal(err)
	}
	if len(advs) != 24 {
		t.Fatalf("advisories = %d", len(advs))
	}
	ids := map[string]bool{}
	for _, a := range advs {
		ids[a.ID] = true
	}
	if len(ids) != 24 {
		t.Errorf("distinct ids = %d, want 24", len(ids))
	}
	a := advs[0]
	if a.Source != "wpvuln" || a.ID != "e4a2927eea8d68cc99a5fa288dabb2972ce6adba" ||
		!strings.HasPrefix(a.Summary, "WordPress Core 6.9.0 - 7.1.4 - Authenticated") ||
		!strings.HasPrefix(a.URL, "https://www.wordfence.com/") || a.Details == "" ||
		!a.Published.Equal(time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)) || a.CVSSScore != 0 || len(a.Raw) == 0 {
		t.Errorf("advisory = %+v", a)
	}
	core := source.PackageRef{Ecosystem: "WordPress", Name: "core"}
	if v, _ := source.Match(a, core, "7.1.4"); v != source.AffectedYes {
		t.Errorf("7.1.4 = %v", v)
	}
	if v, _ := source.Match(a, core, "7.1.5"); v != source.NotAffected {
		t.Errorf("7.1.5 = %v", v)
	}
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
	if a.ID != "3378be0dd5a4b94d8e6beafb53689ce1513b7a2279f8781aadfe2a8163c5cc95" ||
		strings.Join(a.Aliases, ",") != "CVE-2026-120850" ||
		!strings.HasPrefix(a.Summary, "Elementor Website Builder – more than just a page builder <= 4.3.5") ||
		a.URL != "https://www.cve.org/CVERecord?id=CVE-2026-120850" ||
		a.CVSSScore != 6.5 || a.Severity != source.SeverityMedium ||
		a.CVSSVector != "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:L" {
		t.Errorf("advisory = %+v", a)
	}
	if advs[1].CWEs == nil || advs[1].CWEs[0] != "CWE-79" {
		t.Errorf("CWEs = %v", advs[1].CWEs)
	}
	pkg := source.PackageRef{Ecosystem: "WordPress-plugin", Name: "elementor"}
	if r := a.Affected[0].Ranges; len(r) != 1 || r[0] != (vercmp.Range{Fixed: "4.3.6"}) {
		t.Errorf("Ranges = %v", r)
	}
	for ver, want := range map[string]source.Verdict{"4.3.5": source.AffectedYes, "4.3.6": source.NotAffected} {
		if v, _ := source.Match(a, pkg, ver); v != want {
			t.Errorf("%s = %v, want %v", ver, v, want)
		}
	}
}

func TestPluginShapes(t *testing.T) {
	body := `{"error":0,"data":{"vulnerability":[
	 {"uuid":"u1","name":"A &amp; B","operator":{"min_version":"1.0","min_operator":"ge","max_version":"2.0","max_operator":"le","unfixed":"0"},
	  "source":[{"id":"ghsa-abcd-efgh-ijkl","name":"GHSA-ABCD-EFGH-IJKL","link":"l1","date":"2026-02-01"},
	            {"id":"CVE-2026-1","name":"CVE-2026-1","date":"2026-01-01 10:00:00"}],
	  "impact":{"cvss":{"score":"9.1","severity":"c"},"cwe":[{"cwe":"CWE-1"},{"cwe":"CWE-1"}]}},
	 {"uuid":"u2","name":"n2","operator":{"min_version":null,"max_version":"3.0","max_operator":"le","unfixed":"1"},"source":[],"impact":[]},
	 {"uuid":"","name":"n3","operator":{"max_version":"3.0","max_operator":"eq","unfixed":0},"source":[{"id":"s3","name":"Real &lt;title&gt;","date":"bad"}],"impact":{"cvss3":{"score":"5.0"}}},
	 {"uuid":"u4","name":"n4","source":[]}
	]}}`
	srv := server(t, map[string]string{"/plugin/x/": body})
	advs, err := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}.Plugin(context.Background(), "x")
	if err != nil {
		t.Fatal(err)
	}
	a := advs[0]
	if a.Summary != "A & B" || strings.Join(a.Aliases, ",") != "GHSA-ABCD-EFGH-IJKL,CVE-2026-1" || a.URL != "l1" ||
		a.Severity != source.SeverityCritical || a.CVSSScore != 9.1 || len(a.CWEs) != 1 ||
		!a.Published.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) || !a.Modified.Equal(time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("a = %+v", a)
	}
	if r := a.Affected[0].Ranges; len(r) != 1 || r[0] != (vercmp.Range{Introduced: "1.0", LastAffected: "2.0"}) {
		t.Errorf("a ranges = %v", r)
	}
	if r := advs[1].Affected[0].Ranges; len(r) != 1 || r[0] != (vercmp.Range{}) {
		t.Errorf("unfixed ranges = %v", r)
	}
	pkg := source.PackageRef{Ecosystem: "WordPress-plugin", Name: "x"}
	if v, _ := source.Match(advs[1], pkg, "9.0"); v != source.AffectedYes {
		t.Errorf("unfixed 9.0 = %v", v)
	}
	b := advs[2]
	if b.ID != "s3" || b.Summary != "Real <title>" || b.Severity != source.SeverityMedium || !b.Published.IsZero() {
		t.Errorf("b = %+v", b)
	}
	if v, _ := source.Match(b, pkg, "1.0"); v != source.AffectedUnknown || len(b.Affected[0].Ranges) != 0 {
		t.Errorf("eq operator verdict = %v", v)
	}
	if advs[3].Summary != "n4" || len(advs[3].Affected[0].Ranges) != 0 {
		t.Errorf("no operator = %+v", advs[3])
	}
}

func TestEmptyAndErrors(t *testing.T) {
	srv := server(t, map[string]string{
		"/core/1.0/":    `{"error":0,"data":{"vulnerability":null}}`,
		"/core/1.1/":    `{"error":0,"data":null}`,
		"/core/1.2/":    `{"error":0,"data":{}}`,
		"/core/9.9/":    `{"error":1,"message":"not found"}`,
		"/core/bad/":    `{`,
		"/core/noid/":   `{"error":0,"data":{"vulnerability":[{"name":"x","source":[]}]}}`,
		"/plugin/bad/":  `{"error":0,"data":{"vulnerability":[{"uuid":"u","source":"x"}]}}`,
		"/plugin/noid/": `{"error":0,"data":{"vulnerability":[{"name":"x"}]}}`,
		"/plugin/oops/": `{"error":"boom"}`,
	})
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}
	ctx := context.Background()
	for _, v := range []string{"1.0", "1.1", "1.2"} {
		advs, err := c.Core(ctx, v)
		if err != nil || len(advs) != 0 {
			t.Errorf("core %s: %v %v", v, advs, err)
		}
	}
	for _, v := range []string{"9.9", "bad", "noid", "404", ""} {
		if _, err := c.Core(ctx, v); err == nil {
			t.Errorf("core %q: no error", v)
		}
	}
	for _, s := range []string{"bad", "noid", "oops", "404"} {
		if _, err := c.Plugin(ctx, s); err == nil {
			t.Errorf("plugin %q: no error", s)
		}
	}
}

func TestFlexBadString(t *testing.T) {
	var f flex
	if err := f.UnmarshalJSON([]byte(`"unterminated`)); err == nil {
		t.Error("no error")
	}
}

func TestPluginRangeGreaterThanIsExclusive(t *testing.T) {
	op := &operator{MinVersion: "2.0", MinOperator: "gt", MaxVersion: "2.5", MaxOperator: "lt"}
	r, ok := pluginRange(op)
	if !ok || r != (vercmp.Range{Introduced: "2.0", IntroducedExclusive: true, Fixed: "2.5"}) {
		t.Fatalf("gt range = %+v, %v", r, ok)
	}
	if in, _ := r.Contains(vercmp.Dotted, "2.0"); in {
		t.Error("2.0 inside a gt 2.0 range")
	}
	op.MinOperator = "ge"
	if r, _ := pluginRange(op); r.IntroducedExclusive {
		t.Error("ge read as exclusive")
	}
}
