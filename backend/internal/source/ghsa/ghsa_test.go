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

// Traefik opens ranges at an early-access tag ("v3.7.0-ea.1"); a release past the upper bound is not affected.
func TestTraefikEarlyAccessRange(t *testing.T) {
	pkg := source.PackageRef{Ecosystem: "Go", Name: "github.com/traefik/traefik"}
	a, err := convert(json.RawMessage(`{"ghsa_id":"GHSA-p8wx-ph99-xgcr","vulnerabilities":[
	  {"vulnerable_version_range":">= v3.7.0-ea.1, <= v3.7.14","patched_versions":"v3.7.15"}]}`), pkg)
	if err != nil {
		t.Fatal(err)
	}
	if want := []vercmp.Range{{Introduced: "3.7.0-ea.1", LastAffected: "3.7.14", Fixed: "3.7.15"}}; !slices.Equal(a.Affected[0].Ranges, want) {
		t.Errorf("ranges = %+v", a.Affected[0].Ranges)
	}
	match(t, a, pkg, "3.8.0", source.NotAffected, "")
	match(t, a, pkg, "v3.8.0", source.NotAffected, "")
	match(t, a, pkg, "3.7.10", source.AffectedYes, "3.7.15")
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
		{Introduced: "2.0", IntroducedExclusive: true},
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

func TestRepoFollowsLinkCursor(t *testing.T) {
	tmpl := items(t, "ghsa-litellm.json")[0]
	pageOf := func(prefix string, n int) []byte {
		var list []json.RawMessage
		for i := range n {
			var m map[string]any
			if err := json.Unmarshal(tmpl, &m); err != nil {
				t.Fatal(err)
			}
			m["ghsa_id"] = fmt.Sprintf("GHSA-%s-%03d", prefix, i)
			b, _ := json.Marshal(m)
			list = append(list, b)
		}
		b, _ := json.Marshal(list)
		return b
	}
	// Like GitHub, the server ignores page= and pages by the after= cursor only: a client counting pages would
	// get the first page over and over.
	bodies := map[string][]byte{"": pageOf("one", perPage), "c2": pageOf("two", perPage), "c3": pageOf("three", 10)}
	next := map[string]string{"": "c2", "c2": "c3"}
	var cursors []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/BerriAI/litellm/security-advisories" {
			t.Errorf("path = %s", r.URL.Path)
		}
		q := r.URL.Query()
		if q.Get("per_page") != "100" || q.Get("state") != "published" {
			t.Errorf("query = %s", r.URL.RawQuery)
		}
		after := q.Get("after")
		cursors = append(cursors, after)
		if n, ok := next[after]; ok {
			w.Header().Add("Link", fmt.Sprintf(`<%s%s?per_page=100&state=published&after=%s>; rel="next", `+
				`<%s%s?per_page=100&state=published>; rel="first"`, srv.URL, r.URL.Path, n, srv.URL, r.URL.Path))
		}
		_, _ = w.Write(bodies[after])
	}))
	defer srv.Close()
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL + "/"}
	got, err := c.Repo(ctx, "BerriAI/litellm", litePkg)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2*perPage+10 || !slices.Equal(cursors, []string{"", "c2", "c3"}) {
		t.Fatalf("got %d advisories, cursors %v", len(got), cursors)
	}
	ids := map[string]bool{}
	for _, a := range got {
		ids[a.ID] = true
		if a.Affected[0].Package != litePkg {
			t.Fatalf("%s attributed to %v", a.ID, a.Affected[0].Package)
		}
	}
	if len(ids) != len(got) {
		t.Errorf("%d distinct ids of %d", len(ids), len(got))
	}
}

func TestNextLink(t *testing.T) {
	const ep = "https://api.github.com/repos/a/b/security-advisories?per_page=100"
	tests := []struct {
		links   []string
		want    string
		wantErr bool
	}{
		{nil, "", false},
		{[]string{`<https://api.github.com/x?after=1>; rel="prev"`}, "", false},
		{[]string{`garbage`, `<https://api.github.com/x?after=2>; rel="next"`}, "https://api.github.com/x?after=2", false},
		{[]string{`<https://api.github.com/x?after=3>; title="t"; REL="prev next"`}, "https://api.github.com/x?after=3", false},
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
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load().(string) {
		case "forbidden":
			w.WriteHeader(http.StatusForbidden)
		case "malformed":
			_, _ = w.Write([]byte(`{"message":"not a list"}`))
		case "badadvisory":
			_, _ = w.Write([]byte(`[{"ghsa_id":""}]`))
		case "endless":
			w.Header().Set("Link", "<"+srv.URL+r.URL.String()+`>; rel="next"`)
			_, _ = w.Write(full)
		case "foreignlink":
			w.Header().Set("Link", `<https://elsewhere.example/next?after=x>; rel="next"`)
			_, _ = w.Write(full)
		}
	}))
	defer srv.Close()
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL, Token: apiToken}
	for _, m := range []string{"forbidden", "malformed", "badadvisory", "endless", "foreignlink"} {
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

func TestParseRangeGreaterThanIsExclusive(t *testing.T) {
	rs, err := ParseRange("> 8.3.10, < 8.3.14")
	if err != nil || len(rs) != 1 {
		t.Fatal(rs, err)
	}
	for v, want := range map[string]bool{"8.3.10": false, "8.3.11": true, "8.3.14": false} {
		if in, err := rs[0].Contains(vercmp.Dotted, v); err != nil || in != want {
			t.Errorf("%s in %+v = %v, %v; want %v", v, rs[0], in, err, want)
		}
	}
	if rs, _ := ParseRange(">= 8.3.10"); rs[0].IntroducedExclusive {
		t.Error(">= read as exclusive")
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
		{"> 1.0", []vercmp.Range{{Introduced: "1.0", IntroducedExclusive: true}}},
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

// gotenbergAdvisory lists one range per module major, as gotenberg/gotenberg's repository advisory does.
const gotenbergAdvisory = `{"ghsa_id":"GHSA-2m5g-g83x-jqp7","vulnerabilities":[
  {"package":{"ecosystem":"go","name":"github.com/gotenberg/gotenberg/v9"},"vulnerable_version_range":">= 9.0.0, <= 9.9.1","patched_versions":"9.9.2"},
  {"package":{"ecosystem":"go","name":"github.com/gotenberg/gotenberg/v8"},"vulnerable_version_range":">= 8.0.0, <= 8.40.0","patched_versions":null},
  {"package":{"ecosystem":"go","name":"github.com/gotenberg/gotenberg/v7"},"vulnerable_version_range":">= 7.0.0","patched_versions":null}]}`

// An entry naming another major of the product's module does not count against it.
func TestOtherModuleMajorSkipped(t *testing.T) {
	v9 := source.PackageRef{Ecosystem: "Go", Name: "github.com/gotenberg/gotenberg/v9"}
	v8 := source.PackageRef{Ecosystem: "Go", Name: "github.com/gotenberg/gotenberg/v8"}
	a, err := convert(json.RawMessage(gotenbergAdvisory), v9)
	if err != nil {
		t.Fatal(err)
	}
	match(t, a, v9, "9.12.0", source.NotAffected, "")
	match(t, a, v9, "9.9.0", source.AffectedYes, "9.9.2")
	if a, err = convert(json.RawMessage(gotenbergAdvisory), v8); err != nil {
		t.Fatal(err)
	}
	match(t, a, v8, "8.30.0", source.AffectedYes, "")
	match(t, a, v8, "8.41.0", source.NotAffected, "")
}

// Traefik lists "/v3" and "/v2" in one advisory and the unsuffixed (v1) module in others.
func TestTraefikModuleMajors(t *testing.T) {
	v3 := source.PackageRef{Ecosystem: "Go", Name: "github.com/traefik/traefik/v3"}
	a, err := convert(json.RawMessage(`{"ghsa_id":"GHSA-tr01","vulnerabilities":[
	  {"package":{"ecosystem":"go","name":"github.com/traefik/traefik/v3"},"vulnerable_version_range":"<= 3.6.6","patched_versions":"3.6.7"},
	  {"package":{"ecosystem":"go","name":"github.com/traefik/traefik/v2"},"vulnerable_version_range":"<= 2.11.34","patched_versions":"2.11.35"}]}`), v3)
	if err != nil {
		t.Fatal(err)
	}
	if want := []vercmp.Range{{LastAffected: "3.6.6", Fixed: "3.6.7"}}; len(a.Affected) != 1 || !slices.Equal(a.Affected[0].Ranges, want) {
		t.Errorf("affected = %+v", a.Affected)
	}
	match(t, a, v3, "3.6.5", source.AffectedYes, "3.6.7")
	match(t, a, v3, "3.6.7", source.NotAffected, "")

	// The unsuffixed name carries no explicit major: it applies, and its own range keeps 3.x out.
	v1 := `{"ghsa_id":"GHSA-tr02","vulnerabilities":[
	  {"package":{"ecosystem":"Go","name":"github.com/traefik/traefik"},"vulnerable_version_range":"<= v1.7.34","patched_versions":null}]}`
	if a, err = convert(json.RawMessage(v1), v3); err != nil {
		t.Fatal(err)
	}
	if want := []vercmp.Range{{LastAffected: "1.7.34"}}; len(a.Affected) != 1 || !slices.Equal(a.Affected[0].Ranges, want) {
		t.Errorf("v1 advisory for v3 = %+v", a.Affected)
	}
	match(t, a, v3, "3.8.0", source.NotAffected, "")

	unsuffixed := source.PackageRef{Ecosystem: "Go", Name: "github.com/traefik/traefik"}
	if a, err = convert(json.RawMessage(v1), unsuffixed); err != nil {
		t.Fatal(err)
	}
	match(t, a, unsuffixed, "1.7.30", source.AffectedYes, "")

	// An advisory whose only entry is another explicit major gives the product nothing, but stays complete for it.
	v2only := `{"ghsa_id":"GHSA-tr04","vulnerabilities":[
	  {"package":{"ecosystem":"go","name":"github.com/traefik/traefik/v2"},"vulnerable_version_range":">= 2.0.0"}]}`
	if a, err = convert(json.RawMessage(v2only), v3); err != nil {
		t.Fatal(err)
	}
	if len(a.Affected) != 0 || !slices.Equal(a.Complete, []source.PackageRef{v3}) {
		t.Errorf("v2-only advisory for v3 = %+v complete %+v, want no affected entry, complete for v3", a.Affected, a.Complete)
	}
	match(t, a, v3, "3.6.5", source.NotAffected, "")
	// For an unsuffixed product an explicit "/v2" is another major.
	if a, err = convert(json.RawMessage(v2only), unsuffixed); err != nil {
		t.Fatal(err)
	}
	if len(a.Affected) != 0 {
		t.Errorf("v2-only advisory for unsuffixed = %+v", a.Affected)
	}
}

// Gotenberg GHSA-5q7p-7jgv-ww56 names the unsuffixed module for 8.x releases.
func TestUnsuffixedNameForSuffixedProduct(t *testing.T) {
	raw := json.RawMessage(`{"ghsa_id":"GHSA-5q7p-7jgv-ww56","vulnerabilities":[
	  {"package":{"ecosystem":"go","name":"github.com/gotenberg/gotenberg"},"vulnerable_version_range":"<= 8.30.1","patched_versions":"8.31.0"}]}`)
	v8 := source.PackageRef{Ecosystem: "Go", Name: "github.com/gotenberg/gotenberg/v8"}
	v9 := source.PackageRef{Ecosystem: "Go", Name: "github.com/gotenberg/gotenberg/v9"}
	a, err := convert(raw, v8)
	if err != nil {
		t.Fatal(err)
	}
	match(t, a, v8, "8.30.0", source.AffectedYes, "8.31.0")
	if a, err = convert(raw, v9); err != nil {
		t.Fatal(err)
	}
	match(t, a, v9, "9.12.0", source.NotAffected, "")
}

func TestOtherMajor(t *testing.T) {
	v3 := source.PackageRef{Ecosystem: "Go", Name: "github.com/traefik/traefik/v3"}
	plain := source.PackageRef{Ecosystem: "Go", Name: "github.com/traefik/traefik"}
	yaml3 := source.PackageRef{Ecosystem: "Go", Name: "gopkg.in/yaml.v3"}
	tests := []struct {
		pkg  source.PackageRef
		name string
		skip bool
	}{
		{v3, "github.com/traefik/traefik/v2", true},
		{v3, "github.com/traefik/traefik/v2/pkg/middlewares", true},
		{v3, "GitHub.com/Traefik/Traefik/v2", true},
		{v3, "github.com/traefik/traefik/v3", false},
		{v3, "github.com/traefik/traefik/v3/pkg/middlewares", false},
		{v3, "github.com/traefik/traefik", false},
		{v3, "github.com/traefik/traefik/pkg/x", false},
		{v3, "github.com/traefik/traefik/vendor/x", false},
		{v3, "github.com/traefik/traefik/v2x", false},
		{v3, "github.com/traefik/traefikx/v2", false},
		{v3, "traefik", false},
		{v3, "", false},
		{plain, "github.com/traefik/traefik/v2", true},
		{plain, "github.com/traefik/traefik/v2/pkg/x", true},
		{plain, "github.com/traefik/traefik/pkg/x", false},
		{plain, "github.com/traefik/traefik/v1", false},
		{yaml3, "gopkg.in/yaml.v2", true},
		{yaml3, "gopkg.in/yaml.v2/sub", true},
		{yaml3, "gopkg.in/yaml.v3", false},
		{yaml3, "gopkg.in/yaml", false},
		{source.PackageRef{Ecosystem: "GitHub", Name: "traefik/traefik"}, "github.com/traefik/traefik/v2", false},
	}
	for _, tt := range tests {
		if got := otherMajor(tt.pkg, "go", tt.name); got != tt.skip {
			t.Errorf("otherMajor(%s, %q) = %v, want %v", tt.pkg.Name, tt.name, got, tt.skip)
		}
	}
	if otherMajor(v3, "npm", "github.com/traefik/traefik/v2") {
		t.Error("non-go entry skipped")
	}
}

// Entries without a module path of the product's family keep applying; so does every entry of a non-Go product.
func TestFreeTextPackageApplies(t *testing.T) {
	v3 := source.PackageRef{Ecosystem: "Go", Name: "github.com/traefik/traefik/v3"}
	for _, pkgJSON := range []string{
		`{"ecosystem":"go","name":"traefik"}`, `{"ecosystem":"go","name":""}`, `{"ecosystem":"other","name":"github.com/traefik/traefik/v2"}`,
		`{"ecosystem":"go","name":"github.com/other/traefik/v2"}`, `{"ecosystem":"go","name":"github.com/traefik/traefik/v3"}`, `null`,
	} {
		raw := `{"ghsa_id":"GHSA-tr03","vulnerabilities":[{"package":` + pkgJSON + `,"vulnerable_version_range":"< 3.6.7"}]}`
		a, err := convert(json.RawMessage(raw), v3)
		if err != nil {
			t.Fatal(err)
		}
		match(t, a, v3, "3.6.5", source.AffectedYes, "3.6.7")
	}
	gh := source.PackageRef{Ecosystem: "GitHub", Name: "gotenberg/gotenberg"}
	a, err := convert(json.RawMessage(gotenbergAdvisory), gh)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Affected) != 1 || len(a.Affected[0].Ranges) != 3 {
		t.Errorf("github product affected = %+v, want all three ranges", a.Affected)
	}
}

func TestModulePath(t *testing.T) {
	tests := []struct {
		in    string
		base  string
		major int
	}{
		{"github.com/a/b", "github.com/a/b", 1},
		{"github.com/a/b/v2", "github.com/a/b", 2},
		{"github.com/a/b/v12", "github.com/a/b", 12},
		{"github.com/a/b/v1", "github.com/a/b/v1", 1},
		{"github.com/a/b/vx", "github.com/a/b/vx", 1},
		{"gopkg.in/yaml.v3", "gopkg.in/yaml", 3},
		{"gopkg.in/yaml", "gopkg.in/yaml", 1},
		{"", "", 1},
	}
	for _, tt := range tests {
		if base, major := modulePath(tt.in); base != tt.base || major != tt.major {
			t.Errorf("modulePath(%q) = %q %d, want %q %d", tt.in, base, major, tt.base, tt.major)
		}
	}
}
