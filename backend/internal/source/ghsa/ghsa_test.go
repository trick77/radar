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
	"time"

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

// serve answers every request with body and records the last request.
func serve(t *testing.T, body []byte) (*httptest.Server, *atomic.Pointer[http.Request]) {
	t.Helper()
	var last atomic.Pointer[http.Request]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last.Store(r.Clone(context.Background()))
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &last
}

func first(t *testing.T, file string, pkg source.PackageRef) source.Advisory {
	t.Helper()
	a, err := convert(items(t, file)[0], pkg)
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
	a := first(t, "ghsa-php-src.json", phpPkg)
	if a.Source != "ghsa" || a.ID != "GHSA-jm4m-qfqx-967m" {
		t.Errorf("source/id = %q/%q", a.Source, a.ID)
	}
	if !slices.Equal(a.Aliases, []string{"CVE-2026-129291"}) {
		t.Errorf("aliases = %v", a.Aliases)
	}
	if a.Severity != source.SeverityHigh || a.URL != "https://github.com/php/php-src/security/advisories/GHSA-jm4m-qfqx-967m" {
		t.Errorf("severity/url = %v %q", a.Severity, a.URL)
	}
	if a.CVSSScore != 0 || a.CVSSVector != "" {
		t.Errorf("cvss = %v %q", a.CVSSScore, a.CVSSVector)
	}
	if !slices.Equal(a.CWEs, []string{"CWE-416"}) || a.Withdrawn {
		t.Errorf("cwes/withdrawn = %v %v", a.CWEs, a.Withdrawn)
	}
	if !a.Published.Equal(time.Date(2026, 11, 19, 14, 5, 55, 0, time.UTC)) ||
		!a.Modified.Equal(time.Date(2026, 11, 19, 19, 0, 11, 0, time.UTC)) {
		t.Errorf("published/modified = %v %v", a.Published, a.Modified)
	}
	if len(a.Affected) != 1 || a.Affected[0].Package != phpPkg {
		t.Fatalf("affected = %+v", a.Affected)
	}
	want := []vercmp.Range{
		{Introduced: "8.1.20", LastAffected: "8.1.34"},
		{Introduced: "8.2.7", Fixed: "8.2.36"},
		{Introduced: "8.3.0", Fixed: "8.3.37"},
		{Introduced: "8.4.0", Fixed: "8.4.28"},
		{Introduced: "8.5.0", Fixed: "8.5.13"},
	}
	if !slices.Equal(a.Affected[0].Ranges, want) {
		t.Errorf("ranges = %v", a.Affected[0].Ranges)
	}
	match(t, a, phpPkg, "8.3.30", source.AffectedYes, "8.3.37")
	match(t, a, phpPkg, "8.3.37", source.NotAffected, "")
	// The 8.1 line has no fix of its own; source.Match falls back to the lowest fix above, from the 8.2 line.
	match(t, a, phpPkg, "8.1.34", source.AffectedYes, "8.2.36")
}

func TestWordPress(t *testing.T) {
	a := first(t, "ghsa-wordpress.json", wpPkg)
	if len(a.Aliases) != 0 {
		t.Errorf("aliases = %v", a.Aliases)
	}
	if a.Severity != source.SeverityLow {
		t.Errorf("severity = %v", a.Severity)
	}
	if r := a.Affected[0].Ranges[0]; r != (vercmp.Range{Introduced: "7.1.0", Fixed: "7.1.5", LastAffected: "7.1.4"}) {
		t.Errorf("first range = %+v", r)
	}
	match(t, a, wpPkg, "7.1.4", source.AffectedYes, "7.1.5")
	match(t, a, wpPkg, "7.1.5", source.NotAffected, "")
}

func TestLiteLLM(t *testing.T) {
	a := first(t, "ghsa-litellm.json", litePkg)
	if a.CVSSScore != 7.7 || a.CVSSVector != "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N" {
		t.Errorf("cvss = %v %q", a.CVSSScore, a.CVSSVector)
	}
	if !slices.Equal(a.CWEs, []string{"CWE-184", "CWE-209"}) {
		t.Errorf("cwes = %v", a.CWEs)
	}
	if n := len(a.Affected[0].Ranges); n != 4 {
		t.Errorf("ranges = %v", a.Affected[0].Ranges)
	}
	match(t, a, litePkg, "1.98.4", source.AffectedYes, "1.106.9")
	match(t, a, litePkg, "1.106.9", source.NotAffected, "")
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
}

func TestConvertFields(t *testing.T) {
	raw := `{"ghsa_id":"GHSA-aaaa","cve_id":"cve-1","identifiers":[{"value":"GHSA-aaaa"},{"value":"CVE-1"},{"value":"PYSEC-9"}],
	"withdrawn_at":"2026-01-02T03:04:05Z","severity":"moderate",
	"cvss":{"vector_string":"OLD","score":5.0},"cvss_severities":{"cvss_v3":{"vector_string":"V3","score":6.1}},
	"vulnerabilities":[
	  {"vulnerable_version_range":"garbage!","patched_versions":"1.0"},
	  {"vulnerable_version_range":">= 1.0","patched_versions":"1.4"},
	  {"vulnerable_version_range":"> 2.0","patched_versions":"None"},
	  {"vulnerable_version_range":"= 3.0","patched_versions":"3.1"},
	  {"vulnerable_version_range":"<= 4.0","patched_versions":"4.0"},
	  {"vulnerable_version_range":">= 5.0","patched_versions":"x.y"},
	  {"vulnerable_version_range":">= 6.0","patched_versions":null}
	]}`
	a, err := convert(json.RawMessage(raw), litePkg)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a.Aliases, []string{"CVE-1", "PYSEC-9"}) {
		t.Errorf("aliases = %v", a.Aliases)
	}
	if !a.Withdrawn || a.Severity != source.SeverityMedium || a.CVSSScore != 6.1 || a.CVSSVector != "V3" {
		t.Errorf("withdrawn/severity/cvss = %v %v %v %q", a.Withdrawn, a.Severity, a.CVSSScore, a.CVSSVector)
	}
	want := []vercmp.Range{
		{Fixed: "1.0"}, // "garbage!" does not parse: its patched version stands in
		{Introduced: "1.0", Fixed: "1.4"},
		{Introduced: "2.0"},
		{Introduced: "3.0", LastAffected: "3.0"},
		{LastAffected: "4.0"},
		{Introduced: "5.0"},
		{Introduced: "6.0"},
	}
	if !slices.Equal(a.Affected[0].Ranges, want) {
		t.Errorf("ranges = %v", a.Affected[0].Ranges)
	}

	// LiteLLM tags its versions "-stable", in ranges and patched_versions alike.
	s, err := convert(json.RawMessage(`{"ghsa_id":"GHSA-s","vulnerabilities":[
	  {"vulnerable_version_range":">= 1.81.16-stable, <= 1.83.6-stable","patched_versions":"1.83.7-STABLE"}]}`), litePkg)
	if err != nil {
		t.Fatal(err)
	}
	if want := []vercmp.Range{{Introduced: "1.81.16", LastAffected: "1.83.6", Fixed: "1.83.7"}}; !slices.Equal(s.Affected[0].Ranges, want) {
		t.Errorf("stable ranges = %+v", s.Affected[0].Ranges)
	}
	match(t, s, litePkg, "1.82.0", source.AffectedYes, "1.83.7")

	// WordPress GHSA-x3wp-h3qx-9w94 writes its range as free text; the patched version decides.
	wp, err := convert(json.RawMessage(`{"ghsa_id":"GHSA-x3wp-h3qx-9w94","severity":"medium","vulnerabilities":[
	  {"vulnerable_version_range":"5.0.7, 5.1.3, 5.2.4, and 5.3.0","patched_versions":"5.3.1"}]}`), wpPkg)
	if err != nil {
		t.Fatal(err)
	}
	if want := []vercmp.Range{{Fixed: "5.3.1"}}; !slices.Equal(wp.Affected[0].Ranges, want) {
		t.Errorf("free-text ranges = %+v", wp.Affected[0].Ranges)
	}
	match(t, wp, wpPkg, "7.1.5", source.NotAffected, "")
	match(t, wp, wpPkg, "5.2.3", source.AffectedYes, "5.3.1")

	// Several patched versions, one open range each; the release line's own one wins.
	bp, err := convert(json.RawMessage(`{"ghsa_id":"GHSA-bp","vulnerabilities":[
	  {"vulnerable_version_range":"all before the fix","patched_versions":">= 5.2.4, v5.3.1-stable and 6.0"}]}`), wpPkg)
	if err != nil {
		t.Fatal(err)
	}
	if want := []vercmp.Range{{Fixed: "5.2.4"}, {Fixed: "5.3.1"}, {Fixed: "6.0"}}; !slices.Equal(bp.Affected[0].Ranges, want) {
		t.Errorf("patched list ranges = %+v", bp.Affected[0].Ranges)
	}
	match(t, bp, wpPkg, "5.2.5", source.NotAffected, "")
	match(t, bp, wpPkg, "5.3.0", source.AffectedYes, "5.3.1")

	// No range parses: the entry stays, with zero ranges, and Match says unknown.
	b, err := convert(json.RawMessage(`{"ghsa_id":"GHSA-b","vulnerabilities":[{"vulnerable_version_range":"latest"}]}`), litePkg)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Affected) != 1 || len(b.Affected[0].Ranges) != 0 {
		t.Errorf("affected = %+v", b.Affected)
	}
	match(t, b, litePkg, "1.0", source.AffectedUnknown, "")

	// Unknown ecosystem: patched versions cannot be ordered, so they never become Fixed.
	c, err := convert(json.RawMessage(`{"ghsa_id":"GHSA-c","vulnerabilities":[{"vulnerable_version_range":">= 1.0","patched_versions":"2.0"}]}`),
		source.PackageRef{Ecosystem: "other", Name: "x"})
	if err != nil || c.Affected[0].Ranges[0].Fixed != "" {
		t.Errorf("unknown ecosystem: %v %+v", err, c.Affected)
	}
	// No lower bound and no upper bound cannot come out of ParseRange; patchedAbove still accepts it.
	if !patchedAbove(vercmp.PEP440, vercmp.Range{}, "1.0") {
		t.Error("open range rejects patched version")
	}

	for name, raw := range map[string]string{
		"malformed": `{"ghsa_id":`,
		"no id":     `{"summary":"x"}`,
		"published": `{"ghsa_id":"G","published_at":"soon"}`,
		"updated":   `{"ghsa_id":"G","updated_at":"soon"}`,
	} {
		if _, err := convert(json.RawMessage(raw), litePkg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestRepoPaging(t *testing.T) {
	tmpl := items(t, "ghsa-litellm.json")[0]
	var page1 []json.RawMessage
	for i := range perPage {
		var m map[string]any
		if err := json.Unmarshal(tmpl, &m); err != nil {
			t.Fatal(err)
		}
		m["ghsa_id"] = fmt.Sprintf("GHSA-page-%03d", i)
		b, _ := json.Marshal(m)
		page1 = append(page1, b)
	}
	body1, _ := json.Marshal(page1)
	body2, _ := json.Marshal(items(t, "ghsa-litellm.json"))
	var pages []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/BerriAI/litellm/security-advisories" {
			t.Errorf("path = %s", r.URL.Path)
		}
		q := r.URL.Query()
		if q.Get("per_page") != "100" || q.Get("state") != "published" {
			t.Errorf("query = %s", r.URL.RawQuery)
		}
		pages = append(pages, q.Get("page"))
		switch q.Get("page") {
		case "1":
			_, _ = w.Write(body1)
		case "2":
			_, _ = w.Write(body2)
		default:
			_, _ = w.Write([]byte("[]"))
		}
	}))
	defer srv.Close()
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL + "/"}
	got, err := c.Repo(ctx, "BerriAI/litellm", litePkg)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != perPage+10 || !slices.Equal(pages, []string{"1", "2"}) {
		t.Fatalf("got %d advisories, pages %v", len(got), pages)
	}
	for _, a := range got {
		if a.Affected[0].Package != litePkg {
			t.Fatalf("%s attributed to %v", a.ID, a.Affected[0].Package)
		}
	}
}

func TestRepoHeaders(t *testing.T) {
	srv, last := serve(t, []byte("[]"))
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}
	if _, err := c.Repo(ctx, "php/php-src", phpPkg); err != nil {
		t.Fatal(err)
	}
	r := last.Load()
	if r.Header.Get("Accept") != "application/vnd.github+json" || r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
		t.Errorf("headers = %v", r.Header)
	}
	if _, ok := r.Header["Authorization"]; ok {
		t.Error("Authorization sent without token")
	}
	c.Token = apiToken
	if _, err := c.Repo(ctx, "php/php-src", phpPkg); err != nil {
		t.Fatal(err)
	}
	if got := last.Load().Header.Get("Authorization"); got != "Bearer "+apiToken {
		t.Errorf("Authorization = %q", got)
	}
}

func TestRepoErrors(t *testing.T) {
	for _, repo := range []string{"", "php", "/x", "x/", "a/b/c"} {
		if _, err := (Client{HTTP: source.NewClient(nil)}).Repo(ctx, repo, phpPkg); err == nil {
			t.Errorf("repo %q accepted", repo)
		}
	}
	if _, err := (Client{}).Repo(ctx, "php/php-src", phpPkg); err == nil {
		t.Error("nil HTTP accepted")
	}

	var mode atomic.Value
	full, _ := json.Marshal(slices.Repeat([]json.RawMessage{json.RawMessage(`{"ghsa_id":"GHSA-x"}`)}, perPage))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch mode.Load().(string) {
		case "forbidden":
			w.WriteHeader(http.StatusForbidden)
		case "malformed":
			_, _ = w.Write([]byte(`{"message":"not a list"}`))
		case "badadvisory":
			_, _ = w.Write([]byte(`[{"ghsa_id":""}]`))
		case "endless":
			_, _ = w.Write(full)
		}
	}))
	defer srv.Close()
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL, Token: apiToken}
	for _, m := range []string{"forbidden", "malformed", "badadvisory", "endless"} {
		mode.Store(m)
		_, err := c.Repo(ctx, "php/php-src", phpPkg)
		if err == nil {
			t.Fatalf("%s: no error", m)
		}
		if strings.Contains(err.Error(), apiToken) {
			t.Errorf("%s: token in error %q", m, err)
		}
		if m == "forbidden" && !source.RateLimited(err) {
			t.Errorf("403 not rate limited: %v", err)
		}
	}
}

func TestDefaultBaseURL(t *testing.T) {
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	_, err := (Client{HTTP: source.NewClient(nil), Token: apiToken}).Repo(cctx, "php/php-src", phpPkg)
	if err == nil || !strings.Contains(err.Error(), "api.github.com") || strings.Contains(err.Error(), apiToken) {
		t.Errorf("err = %v", err)
	}
}

func TestParseRange(t *testing.T) {
	tests := []struct {
		in   string
		want []vercmp.Range
	}{
		{">= 8.2.7, < 8.2.36", []vercmp.Range{{Introduced: "8.2.7", Fixed: "8.2.36"}}},
		{"< 1.106.9", []vercmp.Range{{Fixed: "1.106.9"}}},
		{"<1.103.1", []vercmp.Range{{Fixed: "1.103.1"}}},
		{">= 8.1.20, <= 8.1.34", []vercmp.Range{{Introduced: "8.1.20", LastAffected: "8.1.34"}}},
		{"< 2.0, >= 1.0", []vercmp.Range{{Introduced: "1.0", Fixed: "2.0"}}},
		{"> 1.0", []vercmp.Range{{Introduced: "1.0"}}},
		{"<= 3", []vercmp.Range{{LastAffected: "3"}}},
		{"= 1.2.3", []vercmp.Range{{Introduced: "1.2.3", LastAffected: "1.2.3"}}},
		{"1.2.3", []vercmp.Range{{Introduced: "1.2.3", LastAffected: "1.2.3"}}},
		{"v1.2.3", []vercmp.Range{{Introduced: "1.2.3", LastAffected: "1.2.3"}}},
		{"7.1.0 - 7.1.4", []vercmp.Range{{Introduced: "7.1.0", LastAffected: "7.1.4"}}},
		{"< 1.110.0-rc.2", []vercmp.Range{{Fixed: "1.110.0-rc.2"}}},
		{">= 1.104.0rc1, < 1.104.0rc2", []vercmp.Range{{Introduced: "1.104.0rc1", Fixed: "1.104.0rc2"}}},
		{"< 1.83.10-stable", []vercmp.Range{{Fixed: "1.83.10"}}},
		{">= 1.81.16-STABLE, < 1.83.7-stable", []vercmp.Range{{Introduced: "1.81.16", Fixed: "1.83.7"}}},
		{"<= 1.83.6-Stable", []vercmp.Range{{LastAffected: "1.83.6"}}},
		{"1.83.7-stable", []vercmp.Range{{Introduced: "1.83.7", LastAffected: "1.83.7"}}},
		{">= v1.0, < v2.0", []vercmp.Range{{Introduced: "1.0", Fixed: "2.0"}}},
		{"< 1.0 || >= 2.0, < 2.5 || 3.0", []vercmp.Range{{Fixed: "1.0"}, {Introduced: "2.0", Fixed: "2.5"}, {Introduced: "3.0", LastAffected: "3.0"}}},
	}
	for _, tt := range tests {
		got, err := ParseRange(tt.in)
		if err != nil {
			t.Errorf("%q: %v", tt.in, err)
			continue
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%q = %+v, want %+v", tt.in, got, tt.want)
		}
	}
	for _, bad := range []string{
		"", "  ", "garbage", "None", "latest", "< ", ">= 1.0, >= 2.0", "< 1, < 2", "< 1, <= 2", "<= 1, < 2",
		"= 1, < 2", "< 2, = 1", "1.0 ||", "|| 1.0", "~> 1.0", "1.0 - ", " - 2.0", "a - 2.0", "1.0 - b",
		">= 1.0 2.0", "v", "==1.0x<", "-stable", "< -stable",
	} {
		if got, err := ParseRange(bad); err == nil {
			t.Errorf("%q accepted: %+v", bad, got)
		}
	}
}
