package httpapi

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/trick77/ship/kit/version"
	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/radar/internal/alert"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
)

func TestOverview(t *testing.T) {
	fx := newFixture(t)
	var ov Overview
	fx.getJSON(t, "/api/v1/overview", &ov)

	if ov.GeneratedAt != "2026-12-02T12:00:00Z" || ov.Version != version.String() {
		t.Errorf("generatedAt, version = %q, %q", ov.GeneratedAt, ov.Version)
	}
	if ov.Counts != (Counts{Now: 1, Soon: 1, Watch: 1}) {
		t.Errorf("counts = %+v", ov.Counts)
	}
	var ids []string
	for _, p := range ov.Products {
		ids = append(ids, p.ID)
	}
	if !reflect.DeepEqual(ids, []string{"litellm", "boot", "php", "quiet"}) {
		t.Fatalf("products = %v, want watchlist order", ids)
	}

	lite := ov.Products[0]
	if lite.Level != "now" || lite.Counts != (Counts{Now: 1, Watch: 1}) || !lite.Baselined || lite.Icon != "llm" ||
		lite.Note != "proxy" || lite.Kind != "pypi" {
		t.Errorf("litellm = %+v", lite)
	}
	if lite.Newest == nil || *lite.Newest != (NewestFinding{VulnID: "CVE-2026-1111",
		Summary: "SQL injection in the proxy", Level: "now", FirstSeen: "2026-11-30T12:00:00Z"}) {
		t.Errorf("litellm newest = %+v", lite.Newest)
	}
	if len(lite.Running) != 1 || lite.Running[0].Support != "unknown" || lite.Running[0].Line != "1.98" ||
		lite.Running[0].Since != "2026-10-01T00:00:00Z" || lite.Running[0].Hosts != 0 || lite.Running[0].Behind {
		t.Errorf("litellm running = %+v", lite.Running)
	}

	boot := ov.Products[1]
	if boot.Latest != "3.5.0" || str(boot.LatestAt) != "2026-05-20T00:00:00Z" || boot.Level != "soon" ||
		boot.Baselined {
		t.Errorf("boot = %+v", boot)
	}
	want := RunningRow{Version: "3.4.1", Line: "3.4", Hosts: 0, Since: "2026-10-01T00:00:00Z", Support: "unknown",
		LatestInLine: "3.4.2", Latest: "3.5.0", Behind: true,
		LatestInLineCheck: &TargetCheck{Affected: 1, Unknown: 1, Complete: true},
		LatestCheck:       &TargetCheck{Complete: true}}
	if len(boot.Running) != 1 || !reflect.DeepEqual(boot.Running[0], want) {
		t.Errorf("boot running = %+v, want %+v", boot.Running, want)
	}

	php := ov.Products[2]
	if php.Level != "clear" || php.Newest != nil || php.Counts != (Counts{}) || php.LatestAt != nil {
		t.Errorf("php = %+v", php)
	}
	if len(php.Running) != 2 {
		t.Fatalf("php running = %+v", php.Running)
	}
	r83, r81 := php.Running[0], php.Running[1]
	if r83.Version != "8.3.30" || r83.Support != "ending" || str(r83.EOL) != "2027-01-01T12:00:00Z" ||
		r83.LatestInLine != "8.3.31" || !r83.Behind {
		t.Errorf("php 8.3 = %+v", r83)
	}
	// Current in its line, but behind the newest release overall.
	if r81.Version != "8.1.2" || r81.Support != "eol" || r81.LatestInLine != "8.1.2" || !r81.Behind ||
		r81.Latest != "8.3.31" {
		t.Errorf("php 8.1 = %+v", r81)
	}

	quiet := ov.Products[3]
	if quiet.Running == nil || len(quiet.Running) != 0 || quiet.Latest != "" || quiet.Level != "clear" {
		t.Errorf("quiet = %+v", quiet)
	}

	wantTrend := []TrendPoint{{Week: "2026-11-23", Now: 1, Soon: 1, Watch: 1}, {Week: "2026-11-30", Now: 1, Soon: 1,
		Watch: 1}}
	if !reflect.DeepEqual(ov.Trend, wantTrend) {
		t.Errorf("trend = %+v, want %+v", ov.Trend, wantTrend)
	}
	if len(ov.Activity) != 2 || ov.Activity[0].Kind != "release" || ov.Activity[0].At != "2026-12-02T11:00:00Z" ||
		ov.Activity[1].Text != "older" {
		t.Errorf("activity = %+v", ov.Activity)
	}
	health := map[string]bool{}
	for _, s := range ov.Sources {
		health[s.Source] = s.Healthy
	}
	if !reflect.DeepEqual(health, map[string]bool{"ghsa": true, "nvd": false, "osv": true}) {
		t.Errorf("sources = %+v", ov.Sources)
	}
	if s := ov.Sources[1]; s.Source != "nvd" || s.Error != "timeout" || str(s.LastErr) != "2026-12-02T10:00:00Z" ||
		str(s.LastOK) != "2026-12-02T09:00:00Z" {
		t.Errorf("nvd = %+v", s)
	}
}

func findingIDs(rows []FindingRow) []int64 {
	out := []int64{}
	for _, r := range rows {
		out = append(out, r.ID)
	}
	return out
}

func TestFindings(t *testing.T) {
	fx := newFixture(t)
	var all FindingList
	fx.getJSON(t, "/api/v1/findings", &all)
	if got, want := findingIDs(all.Findings), []int64{fx.f1.ID, fx.f3.ID, fx.f2.ID}; !reflect.DeepEqual(got, want) {
		t.Fatalf("order = %v, want %v (level, then newest)", got, want)
	}
	f1 := all.Findings[0]
	wantSignals := Signals{Severity: "critical", KEV: true, Exploit: true, RedHat: "critical"}
	gotSignals := f1.Signals
	cvss, epss, kevAdded := gotSignals.CVSS, gotSignals.EPSS, gotSignals.KEVAdded
	gotSignals.CVSS, gotSignals.EPSS, gotSignals.KEVAdded = nil, nil, nil
	if gotSignals != wantSignals || cvss == nil || *cvss != 9.8 || epss == nil || *epss != 0.7 ||
		str(kevAdded) != "2026-11-29T12:00:00Z" {
		t.Errorf("f1 signals = %+v (cvss %v epss %v kev %v)", f1.Signals, cvss, epss, str(kevAdded))
	}
	if f1.VulnID != "CVE-2026-1111" || f1.ProductName != "LiteLLM" || f1.Needs != "Patch the proxy" ||
		f1.FixedIn != "1.99.0" || f1.Verdict != "affected" || f1.ResolvedAt != nil || f1.Muted ||
		!reflect.DeepEqual(f1.Triggers, []string{"kev", "critical"}) || f1.FirstSeen != "2026-11-30T12:00:00Z" {
		t.Errorf("f1 = %+v", f1)
	}
	f2 := all.Findings[2]
	if f2.Signals.CVSS != nil || f2.Signals.EPSS != nil || f2.Signals.KEVAdded != nil || f2.Signals.RedHat != "none" ||
		f2.Signals.Severity != "medium" || f2.Needs != "" || f2.Triggers == nil {
		t.Errorf("f2 = %+v", f2)
	}

	for _, c := range []struct {
		query string
		want  []int64
	}{
		{"level=watch", []int64{fx.f2.ID}},
		{"product=boot", []int64{fx.f3.ID}},
		{"q=SPRING-core", []int64{fx.f3.ID}},          // summary
		{"q=ghsa-aaaa", []int64{fx.f1.ID}},            // alias
		{"q=litellm", []int64{fx.f1.ID, fx.f2.ID}},    // product name and component
		{"q=pysec", []int64{fx.f2.ID}},                // vuln id
		{"q=spring-framework", []int64{fx.f3.ID}},     // component
		{"product=php", []int64{}},                    // resolved only
		{"product=php&resolved=1", []int64{fx.f4.ID}}, // resolved included
		{"resolved=1&level=watch", []int64{fx.f2.ID, fx.f4.ID}},
		{"q=nothing-matches", []int64{}},
	} {
		var got FindingList
		fx.getJSON(t, "/api/v1/findings?"+c.query, &got)
		if ids := findingIDs(got.Findings); !reflect.DeepEqual(ids, c.want) {
			t.Errorf("%s = %v, want %v", c.query, ids, c.want)
		}
	}
	wantError(t, fx.do(http.MethodGet, "/api/v1/findings?level=urgent", nil), http.StatusBadRequest, "")
}

func TestProduct(t *testing.T) {
	fx := newFixture(t)
	var boot ProductDetail
	fx.getJSON(t, "/api/v1/products/boot", &boot)
	if boot.Product.ID != "boot" || len(boot.Findings) != 1 || boot.Findings[0].ID != fx.f3.ID ||
		len(boot.Resolved) != 0 || boot.Resolved == nil {
		t.Errorf("boot = %+v", boot)
	}
	wantComps := []ComponentRow{
		{Name: "spring-boot", Role: "self", Packages: []string{"org.springframework.boot:spring-boot"},
			Versions: []ComponentVersionRow{{Running: "3.4.1", Version: "3.4.1"}}},
		{Name: "spring-framework", Role: "managed", Packages: []string{"org.springframework:spring-core"},
			Versions: []ComponentVersionRow{{Running: "3.4.1", Version: "6.2.1"}}, Counts: Counts{Soon: 1}},
	}
	if !reflect.DeepEqual(boot.Components, wantComps) {
		t.Errorf("components = %+v, want %+v", boot.Components, wantComps)
	}
	if !reflect.DeepEqual(boot.Lines, []LineRow{{Line: "3.4", Latest: "3.4.2", Support: "unknown", Running: true}}) {
		t.Errorf("boot lines = %+v", boot.Lines)
	}
	wantTrend := []TrendPoint{{Week: "2026-11-23", Soon: 1}, {Week: "2026-11-30", Soon: 1}}
	if !reflect.DeepEqual(boot.Trend, wantTrend) {
		t.Errorf("boot trend = %+v", boot.Trend)
	}
	if lc := boot.Product.LatestCheck; lc == nil || *lc != (TargetCheck{Complete: true}) ||
		boot.Product.CheckScope != "self" {
		t.Errorf("boot latest check = %+v, scope %q", lc, boot.Product.CheckScope)
	}
	if f := boot.Findings[0]; f.CleanIn != "6.2.3" || f.FixKnown == nil || *f.FixKnown != 1 {
		t.Errorf("boot finding clean in %q, fix known %v", f.CleanIn, f.FixKnown)
	}
	vulnB := VulnRef{ID: "GHSA-XXXX-YYYY-ZZZZ", Summary: "Path traversal in spring-core", Severity: "high"}
	vulnC := VulnRef{ID: "PYSEC-2026-1", Summary: "Header leak", Severity: "medium"}
	published := func(s string) *string { return &s }
	wantVersions := []VersionRow{
		{Version: "3.5.0", Line: "3.5", Published: published("2026-05-20T00:00:00Z"), Latest: true,
			LatestInLine: true, Checked: true, Complete: true, Affected: []string{}, Unknown: []string{}},
		{Version: "3.4.2", Line: "3.4", Published: published("2026-02-10T00:00:00Z"), LatestInLine: true,
			Checked: true, Complete: true, Affected: []string{vulnB.ID}, Unknown: []string{vulnC.ID}},
		{Version: "3.4.1", Line: "3.4", Published: published("2026-01-10T00:00:00Z"), Running: true,
			Checked: true, Affected: []string{vulnB.ID}, Unknown: []string{}},
	}
	if !reflect.DeepEqual(boot.Versions, wantVersions) {
		t.Errorf("boot versions = %+v, want %+v", boot.Versions, wantVersions)
	}
	if want := map[string]VulnRef{vulnB.ID: vulnB, vulnC.ID: vulnC}; !reflect.DeepEqual(boot.VersionVulns, want) {
		t.Errorf("boot version vulns = %+v, want %+v", boot.VersionVulns, want)
	}

	// The vuln all three rows list is sent once; GHSA-aaaa-bbbb-cccc was merged into CVE-2026-1111 and is in no
	// row and not in the vulns.
	_, err := fx.st.PutReleaseChecks(ctx, "boot", []store.ReleaseCheck{
		{Component: "spring-boot", Version: "3.5.0", Affected: []string{vulnB.ID},
			Unknown: []string{"GHSA-aaaa-bbbb-cccc"}, Complete: true, CheckedAt: now},
		{Component: "spring-boot", Version: "3.4.2", Affected: []string{vulnB.ID}, Complete: true, CheckedAt: now},
		{Component: "spring-boot", Version: "3.4.1", Affected: []string{vulnB.ID}, CheckedAt: now},
	})
	must(t, err)
	var shared struct {
		Versions     []VersionRow       `json:"versions"`
		VersionVulns map[string]VulnRef `json:"versionVulns"`
	}
	fx.getJSON(t, "/api/v1/products/boot", &shared)
	for _, v := range shared.Versions {
		if !reflect.DeepEqual(v.Affected, []string{vulnB.ID}) || len(v.Unknown) != 0 {
			t.Errorf("boot shared version = %+v", v)
		}
	}
	if want := map[string]VulnRef{vulnB.ID: vulnB}; len(shared.Versions) != 3 ||
		!reflect.DeepEqual(shared.VersionVulns, want) {
		t.Errorf("boot shared versions = %+v, vulns %+v", shared.Versions, shared.VersionVulns)
	}

	var php ProductDetail
	fx.getJSON(t, "/api/v1/products/php", &php)
	var lines []string
	for _, l := range php.Lines {
		lines = append(lines, l.Line+":"+l.Support+":"+l.Latest)
	}
	if want := []string{"8.4:supported:8.4.9", "8.3:ending:8.3.31", "8.2:supported:8.2.20", "8.1:eol:8.1.2"}; !reflect.DeepEqual(lines, want) {
		t.Errorf("php lines = %v, want %v", lines, want)
	}
	if !php.Lines[1].Running || !php.Lines[1].LTS || php.Lines[0].Running || php.Lines[2].EOL != nil ||
		str(php.Lines[3].EOL) != "2026-11-22T12:00:00Z" {
		t.Errorf("php line flags = %+v", php.Lines)
	}
	if len(php.Findings) != 0 || len(php.Resolved) != 1 || str(php.Resolved[0].ResolvedAt) != "2026-12-02T11:00:00Z" {
		t.Errorf("php findings = %+v resolved = %+v", php.Findings, php.Resolved)
	}

	// Nothing of PHP was checked: the checks are null, every running version is an unchecked row with empty lists.
	var raw struct {
		Product struct {
			LatestCheck *map[string]any `json:"latestCheck"`
			CheckScope  string          `json:"checkScope"`
			Running     []map[string]any
		}
		Versions []map[string]any
		Resolved []map[string]any
	}
	rec := fx.do(http.MethodGet, "/api/v1/products/php", nil)
	decode(t, rec, &raw)
	body := rec.Body.String()
	if raw.Product.LatestCheck != nil || raw.Product.CheckScope != "full" ||
		!strings.Contains(body, `"latestCheck":null`) {
		t.Errorf("php product = %+v", raw.Product)
	}
	for _, r := range raw.Product.Running {
		if v, ok := r["latestCheck"]; !ok || v != nil || r["latestInLineCheck"] != nil {
			t.Errorf("php running checks = %v", r)
		}
	}
	var versions []string
	for _, v := range raw.Versions {
		versions = append(versions, v["version"].(string))
		aff, ok1 := v["affected"].([]any)
		unk, ok2 := v["unknown"].([]any)
		if v["checked"] != false || v["running"] != true || !ok1 || !ok2 || len(aff)+len(unk) != 0 {
			t.Errorf("php version = %v", v)
		}
	}
	if !reflect.DeepEqual(versions, []string{"8.3.30", "8.1.2"}) {
		t.Errorf("php versions = %v", versions)
	}
	if !strings.Contains(body, `"versionVulns":{}`) {
		t.Errorf("php version vulns are not an empty object")
	}
	if f := raw.Resolved[0]; f["fixKnown"] != nil || !strings.Contains(body, `"fixKnown":null`) ||
		f["cleanIn"] != "" {
		t.Errorf("php resolved finding = %v", f)
	}

	wantError(t, fx.do(http.MethodGet, "/api/v1/products/nope", nil), http.StatusNotFound, "not found")
}

func TestVuln(t *testing.T) {
	fx := newFixture(t)
	var v VulnDetail
	fx.getJSON(t, "/api/v1/vulns/ghsa-aaaa-bbbb-cccc", &v)
	if v.ID != "CVE-2026-1111" || !reflect.DeepEqual(v.Aliases, []string{"GHSA-AAAA-BBBB-CCCC"}) ||
		v.Summary != "SQL injection in the proxy" || v.Details != "Long text." ||
		str(v.Published) != "2026-11-01T00:00:00Z" || !reflect.DeepEqual(v.CWEs, []string{"CWE-89"}) ||
		v.Vector != "CVSS:3.1/AV:N" || v.Level != "now" || !reflect.DeepEqual(v.Triggers, []string{"kev", "critical"}) {
		t.Errorf("vuln = %+v", v)
	}
	if v.Plain == nil || v.Plain.Text != "Attackers can read the database." || v.Needs == nil ||
		v.Needs.Text != "Patch the proxy" || v.Needs.Model != "m1" || v.Needs.At != "2026-12-02T12:00:00Z" {
		t.Errorf("plain, needs = %+v, %+v", v.Plain, v.Needs)
	}
	if len(v.Records) != 1 {
		t.Fatalf("records = %+v", v.Records)
	}
	rec := v.Records[0]
	wantAffected := []AffectedRow{{Ecosystem: "PyPI", Package: "litellm",
		Ranges: []RangeRow{{Introduced: "0", Fixed: "1.99.0"}}, Versions: []string{}}}
	if rec.Source != "osv" || rec.SourceID != "GHSA-aaaa-bbbb-cccc" || rec.Severity != "critical" ||
		rec.CVSS == nil || *rec.CVSS != 9.8 || str(rec.Modified) != "2026-11-02T00:00:00Z" ||
		!reflect.DeepEqual(rec.Affected, wantAffected) {
		t.Errorf("record = %+v", rec)
	}
	if len(v.Findings) != 1 || v.Findings[0].ID != fx.f1.ID {
		t.Errorf("findings = %+v", v.Findings)
	}
	var kinds []string
	for _, e := range v.Timeline {
		kinds = append(kinds, e.Kind+"@"+e.At)
	}
	wantTimeline := []string{"published@2026-11-01T00:00:00Z", "source@2026-11-02T00:00:00Z",
		"kev@2026-11-29T12:00:00Z", "found@2026-11-30T12:00:00Z", "alert@2026-11-30T13:00:00Z"}
	if !reflect.DeepEqual(kinds, wantTimeline) {
		t.Errorf("timeline = %v, want %v", kinds, wantTimeline)
	}

	// The level comes from the open findings; the resolved one is listed too.
	var c VulnDetail
	fx.getJSON(t, "/api/v1/vulns/PYSEC-2026-1", &c)
	if c.Level != "watch" || c.Plain != nil || c.Needs != nil || c.Published != nil || len(c.Findings) != 2 {
		t.Errorf("PYSEC = %+v", c)
	}
	var b VulnDetail
	fx.getJSON(t, "/api/v1/vulns/GHSA-xxxx-yyyy-zzzz", &b)
	if b.Level != "soon" || b.Aliases == nil || b.CWEs == nil {
		t.Errorf("GHSA-x = %+v", b)
	}

	wantError(t, fx.do(http.MethodGet, "/api/v1/vulns/CVE-1999-0001", nil), http.StatusNotFound, "not found")
}

func TestMute_roundTrip(t *testing.T) {
	fx := newFixture(t)
	changes, cancel, _ := fx.hub.h.Subscribe("")
	defer cancel()
	path := "/api/v1/mute/" + alert.Token(secret, fx.f1.ID)

	var st MuteState
	fx.getJSON(t, path, &st)
	if st.Muted || st.MutedAt != nil || st.Finding.ID != fx.f1.ID || st.Finding.VulnID != "CVE-2026-1111" {
		t.Errorf("before = %+v", st)
	}

	rec := fx.do(http.MethodPost, path, map[string]string{"action": "mute", "note": "  patched on Friday "})
	if rec.Code != http.StatusOK {
		t.Fatalf("mute = %d %s", rec.Code, rec.Body.String())
	}
	decode(t, rec, &st)
	if !st.Muted || str(st.MutedAt) != "2026-12-02T12:00:00Z" || st.Note != "patched on Friday" || !st.Finding.Muted {
		t.Errorf("muted = %+v", st)
	}
	m, ok, err := fx.st.Mute(ctx, fx.f1.ID)
	if err != nil || !ok || m.Level != store.LevelNow {
		t.Errorf("stored mute = %+v %v %v", m, ok, err)
	}
	select {
	case <-changes:
	default:
		t.Error("mute published no change")
	}
	acts, err := fx.st.RecentActivity(ctx, 1)
	if err != nil || len(acts) != 1 || acts[0].Kind != "muted" ||
		acts[0].Text != "CVE-2026-1111 muted in LiteLLM 1.98.4: patched on Friday" {
		t.Errorf("activity = %+v %v", acts, err)
	}

	// The vuln's timeline shows the mute.
	var v VulnDetail
	fx.getJSON(t, "/api/v1/vulns/CVE-2026-1111", &v)
	if last := v.Timeline[len(v.Timeline)-1]; last.Kind != "muted" || !strings.Contains(last.Text, "patched on Friday") {
		t.Errorf("timeline end = %+v", last)
	}

	rec = fx.do(http.MethodPost, path, map[string]string{"action": "unmute"})
	decode(t, rec, &st)
	if rec.Code != http.StatusOK || st.Muted || st.MutedAt != nil {
		t.Errorf("unmuted = %d %+v", rec.Code, st)
	}
	acts, _ = fx.st.RecentActivity(ctx, 1)
	if len(acts) != 1 || acts[0].Kind != "unmuted" {
		t.Errorf("activity = %+v", acts)
	}
	// Unmuting again changes nothing and writes no activity.
	rec = fx.do(http.MethodPost, path, map[string]string{"action": "unmute"})
	if rec.Code != http.StatusOK {
		t.Errorf("second unmute = %d", rec.Code)
	}
	if acts, _ := fx.st.RecentActivity(ctx, 5); len(acts) != 4 {
		t.Errorf("activity entries = %d, want 4", len(acts))
	}
}

// A mute link of a finding replaced by a running-version change acts on its successor, not on the resolved one.
func TestMute_linkOfReplacedFindingMutesSuccessor(t *testing.T) {
	fx := newFixture(t)
	nu := fx.f1
	nu.ID, nu.Running, nu.Version, nu.FirstSeen = 0, "1.98.5", "1.98.5", time.Time{}
	_, _, err := fx.st.SaveFinding(ctx, &nu)
	must(t, err)
	must(t, fx.st.InheritFinding(ctx, fx.f1.ID, nu.ID))
	must(t, fx.st.ResolveFinding(ctx, fx.f1.ID, now))
	path := "/api/v1/mute/" + alert.Token(secret, fx.f1.ID)

	var st MuteState
	fx.getJSON(t, path, &st)
	if st.Finding.ID != nu.ID || st.Muted {
		t.Errorf("GET = %+v, want the successor %d", st, nu.ID)
	}
	rec := fx.do(http.MethodPost, path, map[string]string{"action": "mute"})
	if rec.Code != http.StatusOK {
		t.Fatalf("mute = %d %s", rec.Code, rec.Body.String())
	}
	decode(t, rec, &st)
	if !st.Muted || st.Finding.ID != nu.ID {
		t.Errorf("POST = %+v", st)
	}
	if _, ok, _ := fx.st.Mute(ctx, nu.ID); !ok {
		t.Error("successor not muted")
	}
}

// sibling saves an open finding of f1's vuln at another running version.
func (fx *fixture) sibling(t *testing.T, running string) store.Finding {
	t.Helper()
	nu := fx.f1
	nu.ID, nu.Running, nu.Version, nu.FirstSeen = 0, running, running, time.Time{}
	_, _, err := fx.st.SaveFinding(ctx, &nu)
	must(t, err)
	return nu
}

// Mute and unmute act on every open running version of the vuln.
func TestMute_actsOnOpenSiblings(t *testing.T) {
	fx := newFixture(t)
	b := fx.sibling(t, "1.98.5")
	c := fx.sibling(t, "1.98.6")
	path := "/api/v1/mute/" + alert.Token(secret, fx.f1.ID)
	if rec := fx.do(http.MethodPost, path, map[string]string{"action": "mute", "note": "n"}); rec.Code != http.StatusOK {
		t.Fatalf("mute = %d %s", rec.Code, rec.Body.String())
	}
	ms, err := fx.st.Mutes(ctx)
	must(t, err)
	for _, id := range []int64{fx.f1.ID, b.ID, c.ID} {
		if m, ok := ms[id]; !ok || m.Note != "n" || m.Level != store.LevelNow {
			t.Errorf("mute of %d = %+v %v", id, m, ok)
		}
	}
	if rec := fx.do(http.MethodPost, path, map[string]string{"action": "unmute"}); rec.Code != http.StatusOK {
		t.Fatalf("unmute = %d", rec.Code)
	}
	if ms, _ := fx.st.Mutes(ctx); len(ms) != 0 {
		t.Errorf("mutes after unmute = %v", ms)
	}
	if acts, _ := fx.st.RecentActivity(ctx, 1); len(acts) != 1 || acts[0].Kind != "unmuted" {
		t.Errorf("activity = %+v", acts)
	}
}

// After a rolling upgrade the link of the resolved version acts on the open one; with none open, on the resolved one.
func TestMute_linkOfResolvedFindingActsOnOpenSibling(t *testing.T) {
	fx := newFixture(t)
	b := fx.sibling(t, "1.98.5")
	must(t, fx.st.ResolveFinding(ctx, fx.f1.ID, now))
	path := "/api/v1/mute/" + alert.Token(secret, fx.f1.ID)

	var st MuteState
	fx.getJSON(t, path, &st)
	if st.Finding.ID != b.ID || st.Muted {
		t.Errorf("GET = %+v, want the open sibling %d", st, b.ID)
	}
	rec := fx.do(http.MethodPost, path, map[string]string{"action": "mute"})
	if rec.Code != http.StatusOK {
		t.Fatalf("mute = %d %s", rec.Code, rec.Body.String())
	}
	decode(t, rec, &st)
	if !st.Muted || st.Finding.ID != b.ID {
		t.Errorf("POST = %+v", st)
	}
	if _, ok, _ := fx.st.Mute(ctx, b.ID); !ok {
		t.Error("open sibling not muted")
	}
	if _, ok, _ := fx.st.Mute(ctx, fx.f1.ID); ok {
		t.Error("resolved finding muted")
	}

	must(t, fx.st.ResolveFinding(ctx, b.ID, now))
	fx.getJSON(t, path, &st)
	if st.Finding.ID != fx.f1.ID {
		t.Errorf("GET = %+v, want the resolved finding %d", st, fx.f1.ID)
	}
	if rec := fx.do(http.MethodPost, path, map[string]string{"action": "mute"}); rec.Code != http.StatusOK {
		t.Fatalf("mute = %d %s", rec.Code, rec.Body.String())
	}
	if _, ok, _ := fx.st.Mute(ctx, fx.f1.ID); !ok {
		t.Error("resolved finding not muted")
	}
}

func TestMute_refusals(t *testing.T) {
	fx := newFixture(t)
	good := "/api/v1/mute/" + alert.Token(secret, fx.f1.ID)
	for _, token := range []string{
		"nope",
		alert.Token([]byte("other-secret"), fx.f1.ID),
		alert.Token(secret, 9999), // well signed, no such finding
	} {
		wantError(t, fx.do(http.MethodGet, "/api/v1/mute/"+token, nil), http.StatusNotFound, "not found")
		wantError(t, fx.do(http.MethodPost, "/api/v1/mute/"+token, map[string]string{"action": "mute"}),
			http.StatusNotFound, "not found")
	}
	wantError(t, fx.do(http.MethodPost, "/api/v1/mute/"+alert.Token(secret, fx.f2.ID),
		map[string]string{"action": "mute"}), http.StatusConflict, "finding was never alerted")
	wantError(t, fx.do(http.MethodPost, good, map[string]string{"action": "snooze"}), http.StatusBadRequest,
		"action must be mute or unmute")
	wantError(t, fx.do(http.MethodPost, good, map[string]string{"action": "mute", "note": strings.Repeat("ü", 501)}),
		http.StatusBadRequest, "note is longer than 500 characters")
	if rec := fx.do(http.MethodPost, good, map[string]string{"action": "mute", "note": strings.Repeat("ü", 500)}); rec.Code != http.StatusOK {
		t.Errorf("500-character note = %d", rec.Code)
	}
	wantError(t, fx.do(http.MethodPost, good, "not an object"), http.StatusBadRequest, "")

	// Without a secret no token is valid.
	h := New(Deps{Log: quiet(), Dist: built, Store: fx.st, AdminToken: adminToken})
	req := asAdmin(httptest.NewRequest(http.MethodGet, good, nil))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	wantError(t, rec, http.StatusNotFound, "not found")
}

func TestRoutes_storeFailureIs500(t *testing.T) {
	fx := newFixture(t)
	token := alert.Token(secret, fx.f1.ID)
	must(t, fx.st.Close())
	for _, path := range []string{"/api/v1/overview", "/api/v1/findings", "/api/v1/products/boot",
		"/api/v1/vulns/CVE-2026-1111", "/api/v1/mute/" + token, "/api/v1/hosts", "/api/v1/hosts/web1"} {
		wantError(t, fx.do(http.MethodGet, path, nil), http.StatusInternalServerError, "internal error")
	}
	wantError(t, fx.do(http.MethodPost, "/api/v1/mute/"+token, map[string]string{"action": "mute"}),
		http.StatusInternalServerError, "internal error")
}

func TestEvents(t *testing.T) {
	fx := newFixture(t)
	srv := httptest.NewServer(fx.h)
	defer srv.Close()
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(asAdmin(req))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("events = %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if n := fx.hub.h.Len(); n != 1 {
		t.Fatalf("subscriptions = %d, want 1", n)
	}
	fx.hub.Publish()
	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	var got []string
	ctx := waittest.Context(t)
	for len(got) < 2 {
		select {
		case l, ok := <-lines:
			if !ok {
				t.Fatalf("stream ended after %v", got)
			}
			if l != "" {
				got = append(got, l)
			}
		case <-ctx.Done():
			t.Fatalf("no change event, got %v", got)
		}
	}
	if !reflect.DeepEqual(got, []string{"event: change", "data: {}"}) {
		t.Errorf("event = %v", got)
	}
	// Closing the hub ends the stream.
	fx.hub.Close()
	for open := true; open; {
		select {
		case _, open = <-lines:
		case <-ctx.Done():
			t.Fatal("stream still open after the hub closed")
		}
	}
}

func TestEvents_closedHubIs503(t *testing.T) {
	fx := newFixture(t)
	fx.hub.Close()
	rec := fx.do(http.MethodGet, "/api/v1/events", nil)
	wantError(t, rec, http.StatusServiceUnavailable, "too many event streams")
	if rec.Header().Get("Retry-After") != "30" {
		t.Errorf("Retry-After = %q", rec.Header().Get("Retry-After"))
	}
}

// The vuln page lists only packages of the current watchlist and leaves covered alert rows out of the timeline.
func TestVuln_watchedPackagesAndNoCoveredAlerts(t *testing.T) {
	fx := newFixture(t)
	_, _, err := fx.st.UpsertAdvisory(ctx, source.Advisory{Source: "osv", ID: "GHSA-aaaa-bbbb-cccc",
		Aliases: []string{"CVE-2026-1111"}, Summary: "SQL injection in the proxy",
		Affected: []source.Affected{{Package: source.PackageRef{Ecosystem: "PyPI", Name: "not-watched"},
			Versions: []string{"1.0"}}}}, now)
	must(t, err)
	covered := &store.Alert{FindingID: fx.f1.ID, ProductID: "litellm", Dedup: "f1:critical", Level: store.LevelNow,
		Title: "covered by the alert for kev", CreatedAt: now.Add(-46 * time.Hour)}
	_, err = fx.st.CoverAlert(ctx, covered)
	must(t, err)
	var v VulnDetail
	fx.getJSON(t, "/api/v1/vulns/CVE-2026-1111", &v)
	if len(v.Records) != 1 || len(v.Records[0].Affected) != 1 || v.Records[0].Affected[0].Package != "litellm" {
		t.Errorf("records = %+v", v.Records)
	}
	alerts := 0
	for _, e := range v.Timeline {
		if e.Kind == eventAlert {
			alerts++
		}
	}
	if alerts != 1 {
		t.Errorf("alert events = %d, want only the pushed one: %+v", alerts, v.Timeline)
	}
}

func TestOverview_watchlistVersionReportedByAgent(t *testing.T) {
	fx := newFixture(t)
	other, err := fx.st.AddHost(ctx, "web2", []byte("other-hash"), now)
	must(t, err)
	must(t, fx.inv.Ingest(ctx, fx.host, reportOf("1.98.4")))
	must(t, fx.inv.Ingest(ctx, other, reportOf("1.98.4")))

	var ov Overview
	fx.getJSON(t, "/api/v1/overview", &ov)
	lite := ov.Products[0]
	if len(lite.Running) != 1 || lite.Running[0].Version != "1.98.4" || lite.Running[0].Hosts != 2 ||
		lite.Running[0].Since != "2026-10-01T00:00:00Z" || !lite.Running[0].Reported {
		t.Errorf("litellm running = %+v, want the agent's 2 hosts, the watchlist's earlier since, reported",
			lite.Running)
	}
	// A version only the watchlist lists counts no host and is not reported.
	if boot := ov.Products[1]; len(boot.Running) != 1 || boot.Running[0].Hosts != 0 || boot.Running[0].Reported {
		t.Errorf("boot running = %+v", boot.Running)
	}
}

func TestOverview_hostsCountAgentsOnly(t *testing.T) {
	fx := newFixture(t)
	other, err := fx.st.AddHost(ctx, "web2", []byte("other-hash"), now)
	must(t, err)
	must(t, fx.inv.Ingest(ctx, fx.host, reportOf("1.99.0")))
	must(t, fx.inv.Ingest(ctx, other, reportOf("1.99.0")))

	var ov Overview
	fx.getJSON(t, "/api/v1/overview", &ov)
	hosts := map[string]int{}
	for _, rv := range ov.Products[0].Running {
		hosts[rv.Version] = rv.Hosts
	}
	// 1.99.0 only the agents report, 1.98.4 only the watchlist lists.
	if want := map[string]int{"1.99.0": 2, "1.98.4": 0}; !reflect.DeepEqual(hosts, want) {
		t.Errorf("litellm hosts = %v, want %v", hosts, want)
	}
}
