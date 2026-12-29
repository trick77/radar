package httpapi

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/radar/internal/alert"
	"github.com/trick77/radar/internal/store"
)

func TestOverview(t *testing.T) {
	fx := newFixture(t)
	var ov Overview
	fx.getJSON(t, "/api/v1/overview", &ov)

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
	if lite.Level != "now" || lite.Counts != (Counts{Now: 1, Watch: 1}) || !lite.Baselined ||
		lite.Newest == nil || lite.Newest.VulnID != "CVE-2026-1111" ||
		!reflect.DeepEqual(lite.Newest.Triggers, []string{"kev", "critical"}) || lite.Newest.FixedIn != "1.99.0" {
		t.Errorf("litellm = %+v", lite)
	}

	boot := ov.Products[1]
	want := RunningRow{Version: "3.4.1", Line: "3.4", Hosts: 0, Since: "2026-10-01T00:00:00Z", Support: "unknown",
		LatestInLine: "3.4.2", Latest: "3.5.0", Behind: true,
		LatestInLineCheck: &TargetCheck{Affected: 1, Unknown: 1, Complete: true},
		LatestCheck:       &TargetCheck{Complete: true},
		Manual:            true,
		Pending:           true,
		Upgrade:           &RunningUpgrade{Level: "soon", Open: 1, Components: []string{"spring-framework"}, ComponentsFirst: true}}
	if ex := ov.Exposure["php"]; len(ex) != 1 || ex[0].To == nil || len(ov.Exposure["litellm"]) != 2 {
		t.Errorf("exposure = %+v", ov.Exposure)
	}
	if boot.Level != "soon" || len(boot.Running) != 1 || !reflect.DeepEqual(boot.Running[0], want) {
		t.Errorf("boot running = %+v, want %+v", boot.Running, want)
	}

	php := ov.Products[2]
	if php.Level != "clear" || len(php.Running) != 2 {
		t.Fatalf("php = %+v", php)
	}
	if r83, r81 := php.Running[0], php.Running[1]; r83.Support != "ending" || !r83.Behind ||
		r81.Support != "eol" || r81.LatestInLine != "8.1.2" || !r81.Behind {
		t.Errorf("php running = %+v", php.Running)
	}

	health := map[string]bool{}
	for _, s := range ov.Sources {
		health[s.Source] = s.Healthy
	}
	if !reflect.DeepEqual(health, map[string]bool{"ghsa": true, "nvd": false, "osv": true}) {
		t.Errorf("sources = %+v", ov.Sources)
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
	if f1 := all.Findings[0]; !f1.Signals.KEV || f1.Signals.CVSS == nil || *f1.Signals.CVSS != 9.8 ||
		f1.FixedIn != "1.99.0" || !reflect.DeepEqual(f1.Triggers, []string{"kev", "critical"}) {
		t.Errorf("f1 = %+v", f1)
	}

	for _, c := range []struct {
		query string
		want  []int64
	}{
		{"level=watch", []int64{fx.f2.ID}},
		{"product=boot", []int64{fx.f3.ID}},
		{"q=ghsa-aaaa", []int64{fx.f1.ID}},        // alias
		{"q=spring-framework", []int64{fx.f3.ID}}, // component
		{"product=php", []int64{}},                // resolved only
		{"product=php&resolved=1", []int64{fx.f4.ID}},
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
	if boot.Product.ID != "boot" || len(boot.Findings) != 1 || boot.Findings[0].ID != fx.f3.ID {
		t.Errorf("boot = %+v", boot)
	}
	wantComps := []ComponentRow{
		{Name: "spring-boot", Role: "self", Ecosystem: "Maven",
			Packages: []string{"org.springframework.boot:spring-boot"},
			Versions: []ComponentVersionRow{{Running: "3.4.1", Version: "3.4.1"}}},
		{Name: "spring-framework", Role: "managed", Ecosystem: "Maven",
			Packages: []string{"org.springframework:spring-core"},
			Versions: []ComponentVersionRow{{Running: "3.4.1", Version: "6.2.1"}}, Counts: Counts{Soon: 1}},
	}
	if !reflect.DeepEqual(boot.Components, wantComps) {
		t.Errorf("components = %+v, want %+v", boot.Components, wantComps)
	}
	var versions []string
	for _, v := range boot.Versions {
		versions = append(versions, v.Version)
	}
	if !reflect.DeepEqual(versions, []string{"3.5.0", "3.4.2", "3.4.1"}) || len(boot.VersionVulns) != 2 {
		t.Errorf("boot versions = %v, vulns %+v", versions, boot.VersionVulns)
	}

	var php ProductDetail
	fx.getJSON(t, "/api/v1/products/php", &php)
	var lines []string
	for _, l := range php.Lines {
		lines = append(lines, l.Line+":"+l.Support)
	}
	if want := []string{"8.4:supported", "8.3:ending", "8.2:supported", "8.1:eol"}; !reflect.DeepEqual(lines, want) {
		t.Errorf("php lines = %v, want %v", lines, want)
	}
	if len(php.Findings) != 0 || len(php.Resolved) != 1 || len(php.Exposure) != 1 || php.Exposure[0].To == nil {
		t.Errorf("php findings = %+v resolved = %+v", php.Findings, php.Resolved)
	}

	wantError(t, fx.do(http.MethodGet, "/api/v1/products/nope", nil), http.StatusNotFound, "not found")
}

func TestVuln(t *testing.T) {
	fx := newFixture(t)
	var v VulnDetail
	fx.getJSON(t, "/api/v1/vulns/ghsa-aaaa-bbbb-cccc", &v)
	if v.ID != "CVE-2026-1111" || v.Level != "now" || len(v.Records) != 1 || len(v.Findings) != 1 ||
		v.Needs == nil || v.Needs.Text != "Patch the proxy" {
		t.Errorf("vuln = %+v", v)
	}
	var kinds []string
	for _, e := range v.Timeline {
		kinds = append(kinds, e.Kind)
	}
	if want := []string{"published", "source", "kev", "found", "alert"}; !reflect.DeepEqual(kinds, want) {
		t.Errorf("timeline = %v, want %v", kinds, want)
	}

	// The level comes from the open findings; the resolved one is listed too.
	var c VulnDetail
	fx.getJSON(t, "/api/v1/vulns/PYSEC-2026-1", &c)
	if c.Level != "watch" || len(c.Findings) != 2 {
		t.Errorf("PYSEC = %+v", c)
	}

	wantError(t, fx.do(http.MethodGet, "/api/v1/vulns/CVE-1999-0001", nil), http.StatusNotFound, "not found")
}

func TestMute_roundTrip(t *testing.T) {
	fx := newFixture(t)
	changes, cancel, _ := fx.hub.h.Subscribe("")
	defer cancel()
	path := "/api/v1/mute/" + alert.Token(secret, fx.f1.ID)

	// GET only reads: chat apps prefetch link previews.
	var st MuteState
	fx.getJSON(t, path, &st)
	if st.Muted || st.Finding.ID != fx.f1.ID {
		t.Errorf("before = %+v", st)
	}

	rec := fx.do(http.MethodPost, path, map[string]string{"action": "mute", "note": "  patched on Friday "})
	if rec.Code != http.StatusOK {
		t.Fatalf("mute = %d %s", rec.Code, rec.Body.String())
	}
	decode(t, rec, &st)
	if !st.Muted || st.Note != "patched on Friday" {
		t.Errorf("muted = %+v", st)
	}
	if m, ok, err := fx.st.Mute(ctx, fx.f1.ID); err != nil || !ok || m.Level != store.LevelNow {
		t.Errorf("stored mute = %+v %v %v", m, ok, err)
	}
	select {
	case <-changes:
	default:
		t.Error("mute published no change")
	}
	if acts, err := fx.st.RecentActivity(ctx, 1); err != nil || len(acts) != 1 || acts[0].Kind != "muted" {
		t.Errorf("activity = %+v %v", acts, err)
	}

	rec = fx.do(http.MethodPost, path, map[string]string{"action": "unmute"})
	decode(t, rec, &st)
	if rec.Code != http.StatusOK || st.Muted {
		t.Errorf("unmuted = %d %+v", rec.Code, st)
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

// Mute and unmute act on every open running version of the vuln; after a rolling upgrade the link of the resolved
// version acts on the open one.
func TestMute_actsOnOpenSiblings(t *testing.T) {
	fx := newFixture(t)
	b := fx.sibling(t, "1.98.5")
	path := "/api/v1/mute/" + alert.Token(secret, fx.f1.ID)
	if rec := fx.do(http.MethodPost, path, map[string]string{"action": "mute"}); rec.Code != http.StatusOK {
		t.Fatalf("mute = %d %s", rec.Code, rec.Body.String())
	}
	ms, err := fx.st.Mutes(ctx)
	must(t, err)
	if _, ok := ms[fx.f1.ID]; !ok || len(ms) != 2 {
		t.Errorf("mutes = %v, want f1 and %d", ms, b.ID)
	}
	if rec := fx.do(http.MethodPost, path, map[string]string{"action": "unmute"}); rec.Code != http.StatusOK {
		t.Fatalf("unmute = %d", rec.Code)
	}
	if ms, _ := fx.st.Mutes(ctx); len(ms) != 0 {
		t.Errorf("mutes after unmute = %v", ms)
	}

	must(t, fx.st.ResolveFinding(ctx, fx.f1.ID, now))
	rec := fx.do(http.MethodPost, path, map[string]string{"action": "mute"})
	if rec.Code != http.StatusOK {
		t.Fatalf("mute = %d %s", rec.Code, rec.Body.String())
	}
	var st MuteState
	decode(t, rec, &st)
	if !st.Muted || st.Finding.ID != b.ID {
		t.Errorf("POST = %+v, want the open sibling %d", st, b.ID)
	}
	if _, ok, _ := fx.st.Mute(ctx, fx.f1.ID); ok {
		t.Error("resolved finding muted")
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
		wantError(t, fx.do(http.MethodPost, "/api/v1/mute/"+token, map[string]string{"action": "mute"}),
			http.StatusNotFound, "not found")
	}
	wantError(t, fx.do(http.MethodPost, "/api/v1/mute/"+alert.Token(secret, fx.f2.ID),
		map[string]string{"action": "mute"}), http.StatusConflict, "")
	wantError(t, fx.do(http.MethodPost, good, map[string]string{"action": "snooze"}), http.StatusBadRequest, "")

	// Without a secret no token is valid.
	h := New(Deps{Log: quiet(), Dist: built, Store: fx.st, AdminToken: adminToken})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, asAdmin(httptest.NewRequest(http.MethodGet, good, nil)))
	wantError(t, rec, http.StatusNotFound, "not found")
}

func TestRoutes_storeFailureIs500(t *testing.T) {
	fx := newFixture(t)
	must(t, fx.st.Close())
	wantError(t, fx.do(http.MethodGet, "/api/v1/overview", nil), http.StatusInternalServerError, "internal error")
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

// What a mute covers keeps the product's level, but nothing is due for it.
func TestOverview_dueSkipsMuted(t *testing.T) {
	fx := newFixture(t)
	if due := fx.overviewRow(t, "litellm").Due; due == nil || due.VulnID != fx.f1.VulnID || due.Level != "now" {
		t.Errorf("due = %+v, want %s", due, fx.f1.VulnID)
	}
	mute := func(f store.Finding) {
		t.Helper()
		must(t, fx.st.SetMute(t.Context(), store.Mute{FindingID: f.ID, MutedAt: f.FirstSeen, Level: f.Level}))
	}
	mute(fx.f1)
	row := fx.overviewRow(t, "litellm")
	if row.Level != "now" || row.Newest == nil || row.Newest.VulnID != fx.f1.VulnID {
		t.Errorf("level = %s, newest = %+v, want them unchanged by the mute", row.Level, row.Newest)
	}
	if row.Due == nil || row.Due.VulnID != fx.f2.VulnID || row.Due.Level != "watch" {
		t.Errorf("due = %+v, want %s", row.Due, fx.f2.VulnID)
	}
	mute(fx.f2)
	if due := fx.overviewRow(t, "litellm").Due; due != nil {
		t.Errorf("due = %+v, want none with everything muted", due)
	}
}

// A burst of sent alerts leaves the changes behind it on the overview; one that could not be sent is news.
func TestOverview_activityWithoutSentAlerts(t *testing.T) {
	fx := newFixture(t)
	add := func(kind string, n int, at time.Time) {
		t.Helper()
		for range n {
			must(t, fx.st.AddActivity(ctx, store.Activity{At: at, Kind: kind, ProductID: "php", Text: kind}))
		}
	}
	add("release", 8, now.Add(-time.Hour))
	add("alert-sent", activityLimit, now)
	add("alert-failed", 1, now)
	var ov Overview
	fx.getJSON(t, "/api/v1/overview", &ov)
	got := map[string]int{}
	for _, a := range ov.Activity {
		got[a.Kind]++
	}
	if want := map[string]int{"release": 8, "alert-failed": 1}; !reflect.DeepEqual(got, want) {
		t.Errorf("activity = %v, want %v", got, want)
	}
	if len(ov.Activity) == 0 || ov.Activity[0].Kind != "alert-failed" {
		t.Errorf("activity = %+v, want the newest first", ov.Activity)
	}
}

func TestOverview_exposureMuted(t *testing.T) {
	fx := newFixture(t)
	must(t, fx.st.SetMute(ctx, store.Mute{FindingID: fx.f1.ID, MutedAt: now, Level: fx.f1.Level}))
	want := map[string]bool{fx.f1.VulnID: true, fx.f2.VulnID: false}
	muted := func(rows []ExposureRow) map[string]bool {
		out := map[string]bool{}
		for _, r := range rows {
			out[r.VulnID] = r.Muted
		}
		return out
	}
	var ov Overview
	fx.getJSON(t, "/api/v1/overview", &ov)
	if got := muted(ov.Exposure["litellm"]); !reflect.DeepEqual(got, want) {
		t.Errorf("overview muted = %v, want %v", got, want)
	}
	var d ProductDetail
	fx.getJSON(t, "/api/v1/products/litellm", &d)
	if got := muted(d.Exposure); !reflect.DeepEqual(got, want) {
		t.Errorf("product muted = %v, want %v", got, want)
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
