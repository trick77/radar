package openjdk

import (
	"context"
	"encoding/json"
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
		case "/groups/vulnerability/advisories/2026-01-20":
			_, _ = w.Write([]byte("<html>moved</html>"))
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

func TestIndex(t *testing.T) {
	c := Client{HTTP: source.NewClient(nil), BaseURL: server(t).URL + "/"}
	dates, err := c.Index(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(dates) != 35 || dates[0] != "2026-11-17" || dates[1] != "2026-10-24" || dates[len(dates)-1] != "2019-04-16" {
		t.Errorf("dates = %d %v", len(dates), dates)
	}
}

func TestAdvisory(t *testing.T) {
	srv := server(t)
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}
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
	day := time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)
	if a.Source != "openjdk" || a.Summary != "OpenJDK hotspot/compiler" || a.CVSSScore != 8.1 ||
		a.Severity != source.SeverityHigh || a.CVSSVector != "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H" ||
		!a.Published.Equal(day) || !a.Modified.Equal(day) || a.URL != srv.URL+"/groups/vulnerability/advisories/2026-11-17" {
		t.Errorf("advisory = %+v", a)
	}
	if len(a.Affected) != 4 {
		t.Fatalf("Affected = %+v", a.Affected)
	}
	t25 := source.PackageRef{Ecosystem: "JDK", Name: "temurin-25"}
	for ver, want := range map[string]source.Verdict{"25.0.5": source.AffectedYes, "25.0.4": source.AffectedYes, "25.0.5.1": source.NotAffected} {
		if v, _ := source.Match(a, t25, ver); v != want {
			t.Errorf("temurin-25 %s = %v, want %v", ver, v, want)
		}
	}
	t11 := source.PackageRef{Ecosystem: "JDK", Name: "temurin-11"}
	if v, _ := source.Match(a, t11, "11.0.20"); v != source.NotAffected {
		t.Errorf("temurin-11 by 114938 = %v", v)
	}
	var raw rawRow
	if err := json.Unmarshal(a.Raw, &raw); err != nil {
		t.Fatal(err)
	}
	if raw.Vector != "NHNNUHHH" || strings.Join(raw.Majors, ",") != "17,21,25,27" || raw.LastAffected["25"] != "25.0.5.0.3" {
		t.Errorf("raw = %+v", raw)
	}

	b, _ := byID(advs, "CVE-2026-114939")
	if v, _ := source.Match(b, t11, "11.0.33"); v != source.AffectedYes {
		t.Errorf("temurin-11 11.0.33 by 114939 = %v", v)
	}
	if v, _ := source.Match(b, t11, "11.0.34"); v != source.NotAffected {
		t.Errorf("temurin-11 11.0.34 by 114939 = %v", v)
	}
	for _, aff := range b.Affected {
		if aff.Package.Name == "temurin-8" && aff.Ranges[0] != (vercmp.Range{Introduced: "8", LastAffected: "8u512"}) {
			t.Errorf("temurin-8 range = %+v", aff.Ranges)
		}
	}
	if d, _ := byID(advs, "CVE-2026-114944"); d.Summary != "OpenJDK core-svc/java.lang.management" {
		t.Errorf("summary = %q", d.Summary)
	}
}

func TestAdvisoryErrors(t *testing.T) {
	c := Client{HTTP: source.NewClient(nil), BaseURL: server(t).URL}
	ctx := context.Background()
	if _, err := c.Advisory(ctx, "../x"); err == nil {
		t.Error("bad date: no error")
	}
	if _, err := c.Advisory(ctx, "2020-01-01"); err == nil {
		t.Error("404: no error")
	}
	if _, err := c.Advisory(ctx, "2026-01-20"); err == nil || !strings.Contains(err.Error(), "affected-versions") {
		t.Errorf("no intro: %v", err)
	}
	bad := Client{HTTP: source.NewClient(nil), BaseURL: "http://127.0.0.1:1"}
	if _, err := bad.Index(ctx); err == nil {
		t.Error("unreachable index: no error")
	}
}

func TestParseErrors(t *testing.T) {
	intro := `<p>The affected versions are 25.0.5.0.3, 21.0.13.0.3, and earlier.</p>`
	head := `<h2>OpenJDK Risk matrix</h2><table><tr><th>CVE ID</th><th>Component</th><th>V</th><th>21</th><th>25</th></tr>`
	cases := map[string]struct{ page, want string }{
		"no intro":     {head + `</table>`, "affected-versions"},
		"empty intro":  {`The affected versions are , and earlier` + head + `</table>`, "no versions"},
		"no matrix":    {intro, "risk matrix not found"},
		"no header":    {intro + `<h2>OpenJDK Risk matrix</h2><table><tr><td>CVE-1-1</td></tr></table>`, "no version header"},
		"no rows":      {intro + head + `</table>`, "no CVE rows"},
		"cell count":   {intro + head + `<tr><td>CVE-2026-1</td><td>x</td></tr></table>`, "cells"},
		"no id":        {intro + head + `<tr><td>none</td><td>x</td><td>1.0<br />NNNNNNNN</td><td></td><td></td></tr></table>`, "without CVE"},
		"bad score":    {intro + head + `<tr><td>CVE-2026-1</td><td>x</td><td>high<br />NNNNNNNN</td><td></td><td></td></tr></table>`, "bad CVSS"},
		"bad date arg": {intro, "YYYY-MM-DD"},
	}
	for name, tc := range cases {
		date := "2026-11-17"
		if name == "bad date arg" {
			date = "17.11.2026"
		}
		_, err := Parse([]byte(tc.page), date, "u")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestParseOddRow(t *testing.T) {
	page := `<p>The affected versions are 25.0.5.0.3, and earlier.</p><h2>OpenJDK Risk matrix</h2><table>` +
		`<tr><th>CVE ID</th><th>Component</th><th>V</th><th>21</th><th>25</th></tr>` +
		`<tr></tr><tr><td>CVE-2026-7</td><td>core</td><td>3.1</td><td>&#8226;</td><td>&#8226;</td></tr></table>`
	advs, err := Parse([]byte(page), "2026-11-17", "u")
	if err != nil {
		t.Fatal(err)
	}
	a := advs[0]
	if a.CVSSVector != "" || len(a.Affected) != 2 {
		t.Fatalf("advisory = %+v", a)
	}
	// 21 is not in the intro list: no range, the verdict stays unknown.
	if v, _ := source.Match(a, source.PackageRef{Ecosystem: "JDK", Name: "temurin-21"}, "21.0.1"); v != source.AffectedUnknown {
		t.Errorf("temurin-21 = %v", v)
	}
}

func TestExpandVector(t *testing.T) {
	for in, want := range map[string]string{
		"NLNNUNLN": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
		"NLNNUNL":  "",
		"nlnnunln": "",
	} {
		if got := expandVector(in); got != want {
			t.Errorf("expandVector(%q) = %q", in, got)
		}
	}
}
