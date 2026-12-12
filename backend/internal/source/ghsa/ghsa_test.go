package ghsa

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

var (
	phpPkg   = source.PackageRef{Ecosystem: "PHP", Name: "php"}
	wpPkg    = source.PackageRef{Ecosystem: "WordPress", Name: "wordpress"}
	litePkg  = source.PackageRef{Ecosystem: "PyPI", Name: "litellm"}
	ctx      = context.Background()
	apiToken = "ghp_secret-token-value"
)

func items(t *testing.T, name string) []json.RawMessage {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var out []json.RawMessage
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func conv(t *testing.T, raw string, pkg source.PackageRef) source.Advisory {
	t.Helper()
	a, err := convert(json.RawMessage(raw), pkg)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func match(t *testing.T, a source.Advisory, pkg source.PackageRef, ver string, wantV source.Verdict, wantFixed string) {
	t.Helper()
	if v, fixed := source.Match(a, pkg, ver); v != wantV || fixed != wantFixed {
		t.Errorf("%s %s = %v %q, want %v %q", a.ID, ver, v, fixed, wantV, wantFixed)
	}
}

func TestPHPSrc(t *testing.T) {
	a, err := convert(items(t, "ghsa-php-src.json")[0], phpPkg)
	if err != nil {
		t.Fatal(err)
	}
	if a.Source != "ghsa" || a.ID != "GHSA-jm4m-qfqx-967m" || !slices.Equal(a.Aliases, []string{"CVE-2026-129291"}) {
		t.Errorf("source/id/aliases = %q/%q/%v", a.Source, a.ID, a.Aliases)
	}
	if a.Severity != source.SeverityHigh || !slices.Equal(a.CWEs, []string{"CWE-416"}) || a.Withdrawn {
		t.Errorf("severity/cwes/withdrawn = %v %v %v", a.Severity, a.CWEs, a.Withdrawn)
	}
	want := []vercmp.Range{
		{Introduced: "8.1.20", LastAffected: "8.1.34"},
		{Introduced: "8.2.7", Fixed: "8.2.36"},
		{Introduced: "8.3.0", Fixed: "8.3.37"},
		{Introduced: "8.4.0", Fixed: "8.4.28"},
		{Introduced: "8.5.0", Fixed: "8.5.13"},
	}
	if len(a.Affected) != 1 || a.Affected[0].Package != phpPkg || !slices.Equal(a.Affected[0].Ranges, want) {
		t.Fatalf("affected = %+v", a.Affected)
	}
	match(t, a, phpPkg, "8.3.30", source.AffectedYes, "8.3.37")
	match(t, a, phpPkg, "8.3.37", source.NotAffected, "")
	// The 8.1 line has no fix of its own; source.Match falls back to the lowest fix above, from the 8.2 line.
	match(t, a, phpPkg, "8.1.34", source.AffectedYes, "8.2.36")
}

func TestAllFixturesConvert(t *testing.T) {
	for file, pkg := range map[string]source.PackageRef{
		"ghsa-php-src.json": phpPkg, "ghsa-wordpress.json": wpPkg, "ghsa-litellm.json": litePkg,
	} {
		for i, raw := range items(t, file) {
			a, err := convert(raw, pkg)
			if err != nil {
				t.Fatalf("%s[%d]: %v", file, i, err)
			}
			if string(a.Raw) != string(raw) {
				t.Errorf("%s[%d]: raw not verbatim", file, i)
			}
		}
	}
	a, _ := convert(items(t, "ghsa-litellm.json")[0], litePkg)
	if a.CVSSScore != 7.7 || a.CVSSVector != "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N" {
		t.Errorf("cvss = %v %q", a.CVSSScore, a.CVSSVector)
	}
	match(t, a, litePkg, "1.98.4", source.AffectedYes, "1.106.9")
}

func TestConvertRanges(t *testing.T) {
	a := conv(t, `{"ghsa_id":"GHSA-aaaa","withdrawn_at":"2026-01-02T03:04:05Z","vulnerabilities":[
	  {"vulnerable_version_range":"garbage!","patched_versions":"1.0"},
	  {"vulnerable_version_range":">= 1.0","patched_versions":"1.4"},
	  {"vulnerable_version_range":"> 2.0","patched_versions":"None"},
	  {"vulnerable_version_range":"<= 4.0","patched_versions":"4.0"}
	]}`, litePkg)
	want := []vercmp.Range{
		{Fixed: "1.0"}, // "garbage!" does not parse: its patched version stands in
		{Introduced: "1.0", Fixed: "1.4"},
		{Introduced: "2.0", IntroducedExclusive: true},
		{LastAffected: "4.0"},
	}
	if !a.Withdrawn || !slices.Equal(a.Affected[0].Ranges, want) {
		t.Errorf("withdrawn %v ranges = %v", a.Withdrawn, a.Affected[0].Ranges)
	}

	// LiteLLM tags its versions "-stable", in ranges and patched_versions alike.
	s := conv(t, `{"ghsa_id":"GHSA-s","vulnerabilities":[
	  {"vulnerable_version_range":">= 1.81.16-stable, <= 1.83.6-stable","patched_versions":"1.83.7-STABLE"}]}`, litePkg)
	match(t, s, litePkg, "1.82.0", source.AffectedYes, "1.83.7")

	// Traefik opens ranges at an early-access tag; a release past the upper bound is not affected.
	tr := source.PackageRef{Ecosystem: "Go", Name: "github.com/traefik/traefik"}
	e := conv(t, `{"ghsa_id":"GHSA-p8wx-ph99-xgcr","vulnerabilities":[
	  {"vulnerable_version_range":">= v3.7.0-ea.1, <= v3.7.14","patched_versions":"v3.7.15"}]}`, tr)
	match(t, e, tr, "v3.8.0", source.NotAffected, "")
	match(t, e, tr, "3.7.10", source.AffectedYes, "3.7.15")

	// WordPress GHSA-x3wp-h3qx-9w94 writes its range as free text; the patched version decides.
	wp := conv(t, `{"ghsa_id":"GHSA-x3wp-h3qx-9w94","vulnerabilities":[
	  {"vulnerable_version_range":"5.0.7, 5.1.3, 5.2.4, and 5.3.0","patched_versions":"5.3.1"}]}`, wpPkg)
	match(t, wp, wpPkg, "7.1.5", source.NotAffected, "")
	match(t, wp, wpPkg, "5.2.3", source.AffectedYes, "5.3.1")

	// Several patched versions, one open range each; the release line's own one wins.
	bp := conv(t, `{"ghsa_id":"GHSA-bp","vulnerabilities":[
	  {"vulnerable_version_range":"all before the fix","patched_versions":">= 5.2.4, v5.3.1-stable and 6.0"}]}`, wpPkg)
	match(t, bp, wpPkg, "5.2.5", source.NotAffected, "")
	match(t, bp, wpPkg, "5.3.0", source.AffectedYes, "5.3.1")

	// No range parses: the entry stays, with zero ranges, and Match says unknown.
	b := conv(t, `{"ghsa_id":"GHSA-b","vulnerabilities":[{"vulnerable_version_range":"latest"}]}`, litePkg)
	match(t, b, litePkg, "1.0", source.AffectedUnknown, "")

	// Unknown ecosystem: patched versions cannot be ordered, so they never become Fixed.
	c := conv(t, `{"ghsa_id":"GHSA-c","vulnerabilities":[{"vulnerable_version_range":">= 1.0","patched_versions":"2.0"}]}`,
		source.PackageRef{Ecosystem: "other", Name: "x"})
	if c.Affected[0].Ranges[0].Fixed != "" {
		t.Errorf("unknown ecosystem: %+v", c.Affected)
	}

	for _, raw := range []string{`{"ghsa_id":`, `{"summary":"x"}`} {
		if _, err := convert(json.RawMessage(raw), litePkg); err == nil {
			t.Errorf("%s: no error", raw)
		}
	}
}

func TestRepoFollowsLinkCursor(t *testing.T) {
	pageOf := func(prefix string, n int) []byte {
		var list []string
		for i := range n {
			list = append(list, fmt.Sprintf(`{"ghsa_id":"GHSA-%s-%03d"}`, prefix, i))
		}
		return []byte("[" + strings.Join(list, ",") + "]")
	}
	// Like GitHub, the server pages by the after= cursor only: a client counting pages would get page one again.
	bodies := map[string][]byte{"": pageOf("one", perPage), "c2": pageOf("two", 10)}
	var cursors []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		after := r.URL.Query().Get("after")
		cursors = append(cursors, after)
		if after == "" {
			w.Header().Add("Link", fmt.Sprintf(`<%s%s?after=c2>; rel="next"`, srv.URL, r.URL.Path))
		}
		_, _ = w.Write(bodies[after])
	}))
	defer srv.Close()
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL + "/"}
	got, err := c.Repo(ctx, "BerriAI/litellm", litePkg)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != perPage+10 || !slices.Equal(cursors, []string{"", "c2"}) {
		t.Fatalf("got %d advisories, cursors %v", len(got), cursors)
	}
}

func TestNextLink(t *testing.T) {
	const ep = "https://api.github.com/repos/a/b/security-advisories?per_page=100"
	tests := []struct {
		links   []string
		want    string
		wantErr bool
	}{
		{[]string{`garbage`, `<https://api.github.com/x?after=2>; rel="next"`}, "https://api.github.com/x?after=2", false},
		{[]string{`<https://evil.example/x?after=4>; rel="next"`}, "", true},
		{[]string{`<http://api.github.com/x>; rel="next"`}, "", true},
	}
	for _, tt := range tests {
		got, err := nextLink(tt.links, ep)
		if got != tt.want || (err != nil) != tt.wantErr {
			t.Errorf("nextLink(%q) = %q, %v; want %q, err %v", tt.links, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestRepoAuthAndErrors(t *testing.T) {
	var auth atomic.Value
	var forbidden atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		if forbidden.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte("[]"))
	}))
	defer srv.Close()
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL, Token: apiToken}
	if _, err := c.Repo(ctx, "php/php-src", phpPkg); err != nil || auth.Load() != "Bearer "+apiToken {
		t.Fatalf("err %v, Authorization %v", err, auth.Load())
	}
	forbidden.Store(true)
	_, err := c.Repo(ctx, "php/php-src", phpPkg)
	if err == nil || !source.RateLimited(err) || strings.Contains(err.Error(), apiToken) {
		t.Errorf("403: %v", err)
	}
	if _, err := c.Repo(ctx, "a/b/c", phpPkg); err == nil {
		t.Error("bad repo accepted")
	}
}

func TestParseRange(t *testing.T) {
	tests := []struct {
		in   string
		want []vercmp.Range
	}{
		{">= 8.2.7, < 8.2.36", []vercmp.Range{{Introduced: "8.2.7", Fixed: "8.2.36"}}},
		{">= 8.1.20, <= 8.1.34", []vercmp.Range{{Introduced: "8.1.20", LastAffected: "8.1.34"}}},
		{"> 1.0", []vercmp.Range{{Introduced: "1.0", IntroducedExclusive: true}}},
		{"v1.2.3", []vercmp.Range{{Introduced: "1.2.3", LastAffected: "1.2.3"}}},
		{"7.1.0 - 7.1.4", []vercmp.Range{{Introduced: "7.1.0", LastAffected: "7.1.4"}}},
		{">= 1.104.0rc1, < 1.104.0rc2", []vercmp.Range{{Introduced: "1.104.0rc1", Fixed: "1.104.0rc2"}}},
		{">= 1.81.16-STABLE, < 1.83.7-stable", []vercmp.Range{{Introduced: "1.81.16", Fixed: "1.83.7"}}},
		{"< 1.0 || >= 2.0, < 2.5", []vercmp.Range{{Fixed: "1.0"}, {Introduced: "2.0", Fixed: "2.5"}}},
	}
	for _, tt := range tests {
		got, err := ParseRange(tt.in)
		if err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("%q = %+v, %v; want %+v", tt.in, got, err, tt.want)
		}
	}
	for _, bad := range []string{"", "garbage", ">= 1.0, >= 2.0", "~> 1.0"} {
		if got, err := ParseRange(bad); err == nil {
			t.Errorf("%q accepted: %+v", bad, got)
		}
	}
}

// gotenbergAdvisory lists one range per module major, as gotenberg/gotenberg's repository advisory does.
const gotenbergAdvisory = `{"ghsa_id":"GHSA-2m5g-g83x-jqp7","vulnerabilities":[
  {"package":{"ecosystem":"go","name":"github.com/gotenberg/gotenberg/v9"},"vulnerable_version_range":">= 9.0.0, <= 9.9.1","patched_versions":"9.9.2"},
  {"package":{"ecosystem":"go","name":"github.com/gotenberg/gotenberg/v8"},"vulnerable_version_range":">= 8.0.0, <= 8.40.0","patched_versions":null},
  {"package":{"ecosystem":"go","name":"github.com/gotenberg/gotenberg/v7"},"vulnerable_version_range":">= 7.0.0","patched_versions":null}]}`

// An entry naming another major of the product's module does not count against it.
func TestModuleMajors(t *testing.T) {
	v9 := source.PackageRef{Ecosystem: "Go", Name: "github.com/gotenberg/gotenberg/v9"}
	v8 := source.PackageRef{Ecosystem: "Go", Name: "github.com/gotenberg/gotenberg/v8"}
	a := conv(t, gotenbergAdvisory, v9)
	match(t, a, v9, "9.12.0", source.NotAffected, "")
	match(t, a, v9, "9.9.0", source.AffectedYes, "9.9.2")
	a = conv(t, gotenbergAdvisory, v8)
	match(t, a, v8, "8.30.0", source.AffectedYes, "")

	// A non-Go product keeps every entry.
	gh := source.PackageRef{Ecosystem: "GitHub", Name: "gotenberg/gotenberg"}
	if a = conv(t, gotenbergAdvisory, gh); len(a.Affected) != 1 || len(a.Affected[0].Ranges) != 3 {
		t.Errorf("github product affected = %+v, want all three ranges", a.Affected)
	}

	// Gotenberg GHSA-5q7p-7jgv-ww56 names the unsuffixed module for 8.x releases; its own range keeps 9.x out.
	unsuffixed := `{"ghsa_id":"GHSA-5q7p-7jgv-ww56","vulnerabilities":[
	  {"package":{"ecosystem":"go","name":"github.com/gotenberg/gotenberg"},"vulnerable_version_range":"<= 8.30.1","patched_versions":"8.31.0"}]}`
	match(t, conv(t, unsuffixed, v8), v8, "8.30.0", source.AffectedYes, "8.31.0")
	match(t, conv(t, unsuffixed, v9), v9, "9.12.0", source.NotAffected, "")

	// An advisory whose only entry is another explicit major gives the product nothing, but stays complete for it.
	v3 := source.PackageRef{Ecosystem: "Go", Name: "github.com/traefik/traefik/v3"}
	a = conv(t, `{"ghsa_id":"GHSA-tr04","vulnerabilities":[
	  {"package":{"ecosystem":"go","name":"github.com/traefik/traefik/v2"},"vulnerable_version_range":">= 2.0.0"}]}`, v3)
	if len(a.Affected) != 0 || !slices.Equal(a.Complete, []source.PackageRef{v3}) {
		t.Errorf("v2-only advisory for v3 = %+v complete %+v", a.Affected, a.Complete)
	}
	match(t, a, v3, "3.6.5", source.NotAffected, "")
}

func TestOtherMajor(t *testing.T) {
	v3 := source.PackageRef{Ecosystem: "Go", Name: "github.com/traefik/traefik/v3"}
	yaml3 := source.PackageRef{Ecosystem: "Go", Name: "gopkg.in/yaml.v3"}
	for _, tt := range []struct {
		pkg  source.PackageRef
		name string
		skip bool
	}{
		{v3, "github.com/traefik/traefik/v2/pkg/middlewares", true},
		{v3, "github.com/traefik/traefik/v2x", false},
		{v3, "github.com/traefik/traefikx/v2", false},
		{yaml3, "gopkg.in/yaml.v2", true},
	} {
		if got := otherMajor(tt.pkg, "go", tt.name); got != tt.skip {
			t.Errorf("otherMajor(%s, %q) = %v, want %v", tt.pkg.Name, tt.name, got, tt.skip)
		}
	}
}
