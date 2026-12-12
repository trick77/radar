package openjdk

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

func server(t *testing.T) *httptest.Server {
	t.Helper()
	index := fixture(t, "openjdk-advisories-index.html")
	page := fixture(t, "openjdk-advisory-2026-11-17.html")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/groups/vulnerability/advisories/":
			_, _ = w.Write(index)
		case "/groups/vulnerability/advisories/2026-11-17":
			_, _ = w.Write(page)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func byID(advs []source.Advisory, id string) (source.Advisory, bool) {
	for _, a := range advs {
		if a.ID == id {
			return a, true
		}
	}
	return source.Advisory{}, false
}

func verdicts(t *testing.T, a source.Advisory, pkg source.PackageRef, want map[string]source.Verdict) {
	t.Helper()
	for ver, w := range want {
		if v, _ := source.Match(a, pkg, ver); v != w {
			t.Errorf("%s %s %s = %v, want %v", a.ID, pkg.Name, ver, v, w)
		}
	}
}

func TestIndex(t *testing.T) {
	c := Client{HTTP: source.NewClient(nil), BaseURL: server(t).URL + "/"}
	dates, err := c.Index(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(dates) != 35 || dates[0] != "2026-11-17" || dates[len(dates)-1] != "2019-04-16" {
		t.Errorf("dates = %d %v", len(dates), dates)
	}
}

func TestAdvisory(t *testing.T) {
	c := Client{HTTP: source.NewClient(nil), BaseURL: server(t).URL}
	advs, err := c.Advisory(context.Background(), "2026-11-17")
	if err != nil {
		t.Fatal(err)
	}
	if len(advs) != 10 {
		t.Fatalf("advisories = %d, want 10", len(advs))
	}
	if _, ok := byID(advs, "CVE-2026-86144"); ok {
		t.Error("OpenJFX CVE-2026-86144 present")
	}

	a, ok := byID(advs, "CVE-2026-114938")
	if !ok {
		t.Fatal("CVE-2026-114938 missing")
	}
	if a.Source != "openjdk" || a.Summary != "OpenJDK hotspot/compiler" || a.CVSSScore != 8.1 ||
		a.Severity != source.SeverityHigh || a.CVSSVector != "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H" || len(a.Affected) != 4 {
		t.Errorf("advisory = %+v", a)
	}
	t25 := source.PackageRef{Ecosystem: "JDK", Name: "temurin-25"}
	t11 := source.PackageRef{Ecosystem: "JDK", Name: "temurin-11"}
	verdicts(t, a, t25, map[string]source.Verdict{"25.0.5": source.AffectedYes, "25.0.5.1": source.NotAffected})
	verdicts(t, a, t11, map[string]source.Verdict{"11.0.20": source.NotAffected})

	b, _ := byID(advs, "CVE-2026-114939")
	verdicts(t, b, t11, map[string]source.Verdict{"11.0.33": source.AffectedYes, "11.0.34": source.NotAffected})
	for _, aff := range b.Affected {
		if aff.Package.Name == "temurin-8" && aff.Ranges[0] != (vercmp.Range{Introduced: "8", LastAffected: "8u512"}) {
			t.Errorf("temurin-8 range = %+v", aff.Ranges)
		}
	}
}

func TestAdvisoryErrors(t *testing.T) {
	c := Client{HTTP: source.NewClient(nil), BaseURL: server(t).URL}
	for _, date := range []string{"../x", "2020-01-01"} {
		if _, err := c.Advisory(context.Background(), date); err == nil {
			t.Errorf("%s: no error", date)
		}
	}
	intro := `<p>The affected versions are 25.0.5.0.3, 21.0.13.0.3, and earlier.</p>`
	head := `<h2>OpenJDK Risk matrix</h2><table><tr><th>CVE ID</th><th>Component</th><th>V</th><th>21</th><th>25</th></tr>`
	for name, tc := range map[string]struct{ page, want string }{
		"no intro":  {head + `</table>`, "affected-versions"},
		"no matrix": {intro, "risk matrix not found"},
		"bad score": {intro + head + `<tr><td>CVE-2026-1</td><td>x</td><td>high<br />NNNNNNNN</td><td></td><td></td></tr></table>`, "bad CVSS"},
	} {
		if _, err := Parse([]byte(tc.page), "2026-11-17", "u"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestParseLineWithoutVersion(t *testing.T) {
	page := `<p>The affected versions are 25.0.5.0.3, and earlier.</p><h2>OpenJDK Risk matrix</h2><table>` +
		`<tr><th>CVE ID</th><th>Component</th><th>V</th><th>21</th><th>25</th></tr>` +
		`<tr></tr><tr><td>CVE-2026-7</td><td>core</td><td>3.1</td><td>&#8226;</td><td>&#8226;</td></tr></table>`
	advs, err := Parse([]byte(page), "2026-11-17", "u")
	if err != nil {
		t.Fatal(err)
	}
	if a := advs[0]; len(a.Affected) != 2 {
		t.Fatalf("advisory = %+v", a)
	}
	// 21 is not in the intro list: no range, the verdict stays unknown.
	verdicts(t, advs[0], source.PackageRef{Ecosystem: "JDK", Name: "temurin-21"}, map[string]source.Verdict{"21.0.1": source.AffectedUnknown})
}
