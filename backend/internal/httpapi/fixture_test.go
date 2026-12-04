package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/trick77/radar/internal/enroll"
	"github.com/trick77/radar/internal/inventory"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
	"github.com/trick77/radar/internal/watch"
)

var (
	ctx = context.Background()
	// now is a Wednesday; its ISO week starts on Monday 2026-11-30.
	now    = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	secret = []byte("test-secret-0123456789")
)

// fixture is a store filled through its API, and the handler over it.
type fixture struct {
	st  *store.Store
	h   http.Handler
	hub *Hub
	// f1 (litellm, now, alerted), f2 (litellm, watch, never alerted), f3 (boot, soon), f4 (php, resolved).
	f1, f2, f3, f4 store.Finding
	// host is enrolled with hostToken; inv takes its reports.
	host store.Host
	inv  *inventory.Service
}

// hostToken is the fixture host's agent token.
const hostToken = "rda_fixture-host-token"

// adminToken guards the fixture's /api/v1/ and UI; the request helpers send it as Bearer.
const adminToken = "test-admin-token"

// asAdmin adds the admin token to req as Bearer and returns it.
func asAdmin(req *http.Request) *http.Request {
	req.Header.Set("Authorization", "Bearer "+adminToken)
	return req
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func day(s string) time.Time {
	d, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return d
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "app.db"))
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	wl := watch.Watchlist{Products: []watch.Product{
		{ID: "litellm", Name: "LiteLLM", Kind: watch.KindPyPI, Package: "litellm", Running: []string{"1.98.4"},
			Icon: "llm", Note: "proxy"},
		{ID: "boot", Name: "Spring Boot", Kind: watch.KindMavenBoot, Running: []string{"3.4.1"},
			Components: []watch.Component{
				{Name: "spring-framework", Packages: []string{"org.springframework:spring-core"}},
				{Name: "spring-boot", Packages: []string{"org.springframework.boot:spring-boot"}},
			}},
		{ID: "php", Name: "PHP", Kind: watch.KindPHP, Running: []string{"8.1.2", "8.3.30"}},
		{ID: "quiet", Name: "Quiet", Kind: watch.KindPackagist, Package: "acme/quiet"},
	}}
	must(t, st.SyncWatchlist(ctx, wl, day("2026-10-01")))
	must(t, st.SetBaseline(ctx, "litellm", day("2026-10-02")))

	rel := func(v string, pre, yanked bool, published time.Time) source.Release {
		return source.Release{Version: v, Prerelease: pre, Yanked: yanked, Published: published}
	}
	_, err = st.PutReleases(ctx, "boot", "spring-boot", []source.Release{
		rel("3.4.1", false, false, day("2026-01-10")), rel("3.4.2", false, false, day("2026-02-10")),
		rel("3.5.0", false, false, day("2026-05-20")), rel("3.5.1", false, true, day("2026-06-01")),
		rel("3.6.0-RC1", true, false, day("2026-07-01")),
	}, now)
	must(t, err)
	_, err = st.PutReleases(ctx, "php", "php", []source.Release{
		rel("8.1.2", false, false, time.Time{}), rel("8.3.30", false, false, time.Time{}),
		rel("8.3.31", false, false, time.Time{}),
	}, now)
	must(t, err)
	must(t, st.PutCycles(ctx, "php", []source.Cycle{
		{Line: "8.4", Released: day("2025-11-20"), EOL: now.AddDate(1, 0, 0), EOLKnown: true, Latest: "8.4.9"},
		{Line: "8.3", Released: day("2024-11-20"), EOL: now.AddDate(0, 0, 30), EOLKnown: true, Latest: "8.3.31",
			LTS: true},
		{Line: "8.2", Released: day("2023-11-20"), EOLKnown: true, Latest: "8.2.20"},
		{Line: "8.1", Released: day("2022-11-20"), EOL: now.AddDate(0, 0, -10), EOLKnown: true, Latest: "8.1.40"},
	}))
	must(t, st.PutComponentVersions(ctx, "boot", "3.4.1", map[string]string{"spring-framework": "6.2.1"}))

	vulnA, _, err := st.UpsertAdvisory(ctx, source.Advisory{Source: "osv", ID: "GHSA-aaaa-bbbb-cccc",
		Aliases: []string{"CVE-2026-1111"}, Summary: "SQL injection in the proxy", Details: "Long text.",
		URL: "https://osv.dev/GHSA-aaaa-bbbb-cccc", Severity: source.SeverityCritical, CVSSScore: 9.8,
		CVSSVector: "CVSS:3.1/AV:N", CWEs: []string{"CWE-89"}, Published: day("2026-11-01"),
		Modified: day("2026-11-02"), Affected: []source.Affected{{Package: source.PackageRef{Ecosystem: "PyPI",
			Name: "litellm"}, Ranges: []vercmp.Range{{Introduced: "0", Fixed: "1.99.0"}}}}},
		now.Add(-50*time.Hour))
	must(t, err)
	vulnB, _, err := st.UpsertAdvisory(ctx, source.Advisory{Source: "ghsa", ID: "GHSA-xxxx-yyyy-zzzz",
		Summary: "Path traversal in spring-core", Severity: source.SeverityHigh, CVSSScore: 7.5}, now)
	must(t, err)
	vulnC, _, err := st.UpsertAdvisory(ctx, source.Advisory{Source: "osv", ID: "PYSEC-2026-1",
		Summary: "Header leak", Severity: source.SeverityMedium}, now)
	must(t, err)
	// Boot's latest 3.5.0 is clean, its line's latest 3.4.2 has one affected and one unknown vuln, the running 3.4.1
	// was checked incompletely.
	_, err = st.PutReleaseChecks(ctx, "boot", []store.ReleaseCheck{
		{Component: "spring-boot", Version: "3.5.0", Complete: true, CheckedAt: now},
		{Component: "spring-boot", Version: "3.4.2", Affected: []string{vulnB}, Unknown: []string{vulnC},
			Complete: true, CheckedAt: now},
		{Component: "spring-boot", Version: "3.4.1", Affected: []string{vulnB}, CheckedAt: now},
	})
	must(t, err)
	kev := now.Add(-72 * time.Hour)
	must(t, st.PutSignal(ctx, store.Signal{VulnID: vulnA, KEVAdded: &kev, EPSS: 0.7, EPSSDate: now,
		ExploitRef: "cves/2026/CVE-2026-1111.yaml", RedHatSeverity: source.SeverityCritical}, now))
	must(t, st.PutLLMOutput(ctx, store.LLMOutput{VulnID: vulnA, Kind: "needs", Model: "m1", InputHash: "h",
		Output: "Patch the proxy", CreatedAt: now}))
	must(t, st.PutLLMOutput(ctx, store.LLMOutput{VulnID: vulnA, Kind: "plain", Model: "m1", InputHash: "h",
		Output: "Attackers can read the database.", CreatedAt: now}))

	fx := &fixture{st: st}
	save := func(f *store.Finding) {
		t.Helper()
		_, _, err := st.SaveFinding(ctx, f)
		must(t, err)
	}
	fx.f1 = store.Finding{VulnID: vulnA, ProductID: "litellm", Component: "litellm", Running: "1.98.4",
		Version: "1.98.4", Verdict: store.VerdictAffected, FixedIn: "1.99.0", Level: store.LevelNow,
		Triggers: []string{"kev", "critical"}, FirstSeen: now.Add(-48 * time.Hour), LastSeen: now}
	save(&fx.f1)
	must(t, st.PutSnapshot(ctx, "2026-11-24"))
	fx.f2 = store.Finding{VulnID: vulnC, ProductID: "litellm", Component: "litellm", Running: "1.98.4",
		Version: "1.98.4", Verdict: store.VerdictUnknown, Level: store.LevelWatch, FirstSeen: now.Add(-24 * time.Hour),
		LastSeen: now}
	save(&fx.f2)
	fixKnown := 1
	fx.f3 = store.Finding{VulnID: vulnB, ProductID: "boot", Component: "spring-framework", Running: "3.4.1",
		Version: "6.2.1", Verdict: store.VerdictAffected, FixedIn: "6.2.2", CleanIn: "6.2.3", FixKnown: &fixKnown,
		Level:    store.LevelSoon,
		Triggers: []string{"high"}, FirstSeen: now.Add(-12 * time.Hour), LastSeen: now}
	save(&fx.f3)
	must(t, st.PutSnapshot(ctx, "2026-11-26"))
	fx.f4 = store.Finding{VulnID: vulnC, ProductID: "php", Component: "php", Running: "8.1.2", Version: "8.1.2",
		Verdict: store.VerdictAffected, Level: store.LevelWatch, FirstSeen: now.Add(-96 * time.Hour),
		LastSeen: now.Add(-2 * time.Hour)}
	save(&fx.f4)
	resolved := now.Add(-time.Hour)
	must(t, st.ResolveFinding(ctx, fx.f4.ID, resolved))
	fx.f4.ResolvedAt = &resolved
	must(t, st.PutSnapshot(ctx, "2026-12-01"))
	must(t, st.PutSnapshot(ctx, "2026-08-03")) // before the trend's 12 weeks

	a := &store.Alert{FindingID: fx.f1.ID, ProductID: "litellm", Dedup: "f1:kev", Level: store.LevelNow,
		Title: "CVE-2026-1111 in LiteLLM", Body: "b", CreatedAt: now.Add(-47 * time.Hour)}
	_, err = st.QueueAlert(ctx, a)
	must(t, err)
	must(t, st.MarkAlertSent(ctx, a.ID, now.Add(-47*time.Hour)))

	must(t, st.AddActivity(ctx, store.Activity{At: now.Add(-2 * time.Hour), Kind: "finding-new",
		ProductID: "litellm", VulnID: vulnC, Text: "older"}))
	must(t, st.AddActivity(ctx, store.Activity{At: now.Add(-time.Hour), Kind: "release", ProductID: "php",
		Text: "PHP 8.3.31 released"}))

	must(t, st.SourceOK(ctx, "osv", now.Add(-time.Hour), ""))
	must(t, st.SourceOK(ctx, "nvd", now.Add(-3*time.Hour), ""))
	must(t, st.SourceFailed(ctx, "nvd", now.Add(-2*time.Hour), "timeout"))
	must(t, st.SourceFailed(ctx, "ghsa", now.Add(-3*time.Hour), "rate limited"))
	must(t, st.SourceOK(ctx, "ghsa", now.Add(-2*time.Hour), ""))

	fx.host, err = st.AddHost(ctx, "web1", enroll.Hash(hostToken), day("2026-10-01"))
	must(t, err)

	fx.hub = NewHub()
	t.Cleanup(fx.hub.Close)
	fx.inv = inventory.New(inventory.Options{Store: st, Mapper: inventory.NewMapper(wl), Log: quiet(),
		Now: func() time.Time { return now }, DropAfter: 7 * 24 * time.Hour, OnChange: fx.hub.Publish})
	fx.h = New(Deps{Log: quiet(), Dist: built, Store: st, Secret: secret, Events: fx.hub,
		Now: func() time.Time { return now }, Inventory: fx.inv, AdminToken: adminToken})
	return fx
}

// do sends a request with the admin token to the fixture's handler.
func (fx *fixture) do(method, path string, body any) *httptest.ResponseRecorder {
	return fx.send(method, path, body, true)
}

// anon sends a request without any credential.
func (fx *fixture) anon(method, path string, body any) *httptest.ResponseRecorder {
	return fx.send(method, path, body, false)
}

func (fx *fixture) send(method, path string, body any, admin bool) *httptest.ResponseRecorder {
	var rd *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			panic(err)
		}
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("Content-Type", "application/json")
	if admin {
		asAdmin(req)
	}
	rec := httptest.NewRecorder()
	fx.h.ServeHTTP(rec, req)
	return rec
}

// getJSON asks path and decodes a 200 into dst.
func (fx *fixture) getJSON(t *testing.T, path string, dst any) {
	t.Helper()
	rec := fx.do(http.MethodGet, path, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("GET %s: Cache-Control = %q", path, cc)
	}
	decode(t, rec, dst)
}

func decode(t *testing.T, rec *httptest.ResponseRecorder, dst any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), dst); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
}

// wantError asserts a status and kit's error body.
func wantError(t *testing.T, rec *httptest.ResponseRecorder, status int, msg string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d %s, want %d", rec.Code, rec.Body.String(), status)
	}
	var body map[string]string
	decode(t, rec, &body)
	if msg != "" && body["error"] != msg {
		t.Errorf("error = %q, want %q", body["error"], msg)
	}
}

func str(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}
