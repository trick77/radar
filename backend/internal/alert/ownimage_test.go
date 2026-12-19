package alert

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/radar/internal/store"
)

// ownRunning is the running version of the tests' own images.
const ownRunning = "1.4.2"

// xnet is the bundled component the tests' own images carry.
var xnet = store.Bundled{Component: "golang.org/x/net", Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.20.0"}

// ownProduct creates the own-image product of ghcr.io/trick77/<name> (id trick77-<name>, repo trick77/<name>) with
// comps bundled at ownRunning; no scan, no baseline.
func (e *env) ownProduct(name string, comps ...store.Bundled) string {
	e.t.Helper()
	ctx := e.t.Context()
	id := "trick77-" + name
	if _, err := e.st.UpsertImageProduct(ctx, store.ImageProduct{ID: id, Name: name,
		Image: "ghcr.io/trick77/" + name}, e.now); err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.SetProductRepo(ctx, id, "trick77/"+name); err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.SetBundled(ctx, id, ownRunning, store.PartSBOM, comps); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// scan stores the image scan of productID's one digest.
func (e *env) scan(productID, sbom, sbomErr, npm, npmErr string) {
	e.t.Helper()
	if err := e.st.PutImageScan(e.t.Context(), store.ImageScan{ProductID: productID, Digest: "sha256:" + productID,
		Version: ownRunning, SBOMStatus: sbom, SBOMError: sbomErr, NPMStatus: npm, NPMError: npmErr}); err != nil {
		e.t.Fatal(err)
	}
}

// ownImage is ownProduct scanned completely and baselined, its summary gone out and forgotten.
func (e *env) ownImage(name string) string {
	e.t.Helper()
	id := e.ownProduct(name, xnet)
	e.scan(id, "ok", "", "none", "")
	e.baselined(id)
	return id
}

// ownFinding saves (or updates) a finding of vuln on the x/net component of an own image.
func (e *env) ownFinding(productID, vulnID, lvl, fixedIn string, triggers ...string) store.Finding {
	e.t.Helper()
	return e.ownFindingOn(productID, xnet.Component, xnet.Version, vulnID, lvl, fixedIn, triggers...)
}

func (e *env) ownFindingOn(productID, component, version, vulnID, lvl, fixedIn string,
	triggers ...string) store.Finding {
	e.t.Helper()
	f := &store.Finding{VulnID: vulnID, ProductID: productID, Component: component, Running: ownRunning,
		Version: version, Verdict: store.VerdictAffected, FixedIn: fixedIn, Level: lvl, Triggers: triggers,
		LastSeen: e.now}
	if _, _, err := e.st.SaveFinding(e.t.Context(), f); err != nil {
		e.t.Fatal(err)
	}
	return *f
}

func (e *env) hooks() []store.HookDelivery {
	e.t.Helper()
	h, err := e.st.PendingHooks(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	return h
}

// hookFindings decodes a hook delivery's payload.
func (e *env) hookFindings(h store.HookDelivery) []hookFinding {
	e.t.Helper()
	var p hookPayload
	if err := json.Unmarshal([]byte(h.Payload), &p); err != nil {
		e.t.Fatal(err)
	}
	if p.Schema != 1 {
		e.t.Errorf("schema = %d", p.Schema)
	}
	return p.Findings
}

func (e *env) wantHooks(n int) []store.HookDelivery {
	e.t.Helper()
	h := e.hooks()
	if len(h) != n {
		e.t.Fatalf("hook deliveries = %d, want %d", len(h), n)
	}
	return h
}

func TestOwnImages_onePushPerVuln(t *testing.T) {
	e := newEnv(t)
	a, b, c := e.ownImage("radar"), e.ownImage("radar-agent"), e.ownImage("radar-hub")
	e.vuln("GHSA-1", "HTTP/2 rapid reset")
	fa := e.ownFinding(a, "GHSA-1", store.LevelNow, "0.23.0", "critical")
	fb := e.ownFinding(b, "GHSA-1", store.LevelNow, "0.23.0", "critical")

	e.run()
	e.wantPushes(1)
	m := e.snd.sent[0]
	if want := "Patch now: GHSA-1" + titleSep + "2 images"; m.Title != want {
		t.Errorf("title = %q, want %q", m.Title, want)
	}
	for _, want := range []string{"HTTP/2 rapid reset", "Why: critical severity",
		"- radar 1.4.2: golang.org/x/net v0․20․0 → 0․23․0", "- radar-agent 1.4.2: golang.org/x/net",
		"Details: https://radar.example.org/v/GHSA-1"} {
		if !strings.Contains(m.Body, want) {
			t.Errorf("body %q lacks %q", m.Body, want)
		}
	}
	if strings.Contains(m.Body, "/m/") || strings.Contains(m.Body, "radar-hub") {
		t.Errorf("body = %q", m.Body)
	}
	ra, rb := e.rows(fa.ID), e.rows(fb.ID)
	if len(ra) != 1 || ra[0].Dedup != findingDedup(fa.ID, "critical") || ra[0].Body == "" || ra[0].Covered {
		t.Errorf("first rows = %+v", ra)
	}
	if len(rb) != 1 || rb[0].Dedup != findingDedup(fb.ID, "critical") || !rb[0].Covered ||
		rb[0].Title != fmt.Sprintf(coveredByGroup, "GHSA-1") {
		t.Errorf("second rows = %+v", rb)
	}
	e.run()
	e.wantPushes(1)

	// A third image hit later: one push, naming only that one.
	e.ownFinding(c, "GHSA-1", store.LevelNow, "0.23.0", "critical")
	e.run()
	e.wantPushes(2)
	m = e.snd.sent[1]
	if want := "Patch now: radar-hub 1.4.2" + titleSep + "GHSA-1"; m.Title != want {
		t.Errorf("title = %q, want %q", m.Title, want)
	}
	if strings.Contains(m.Body, "- radar 1.4.2") || strings.Contains(m.Body, "radar-agent") {
		t.Errorf("body = %q", m.Body)
	}

	// A new strong trigger on a told finding: one push.
	e.ownFinding(a, "GHSA-1", store.LevelNow, "0.23.0", "kev", "critical")
	e.run()
	e.run()
	e.wantPushes(3)
	if m := e.snd.sent[2]; !strings.HasPrefix(m.Body, "Escalated: exploited in the wild") ||
		!strings.HasPrefix(m.Title, "Patch now: radar 1.4.2") {
		t.Errorf("escalation = %+v", m)
	}
}

func TestOwnImages_groupCappedAndWithinMaxText(t *testing.T) {
	e := newEnv(t)
	e.vuln("GHSA-1", strings.Repeat("s", 2000))
	var ids []string
	for i := range maxListed + 2 {
		ids = append(ids, e.ownImage(fmt.Sprintf("img%d", i)))
	}
	for _, id := range ids {
		e.ownFinding(id, "GHSA-1", store.LevelSoon, "0.23.0", "high")
	}
	e.run()
	e.wantPushes(1)
	m := e.snd.sent[0]
	if n := runes(m.Title) + runes(m.Body); n > maxText {
		t.Errorf("length = %d", n)
	}
	if !strings.HasPrefix(m.Title, "Patch soon: GHSA-1") || !strings.Contains(m.Body, "\n…and 2 more\n") ||
		!strings.HasSuffix(m.Body, "\nDetails: https://radar.example.org/v/GHSA-1") {
		t.Errorf("push = %q\n%s", m.Title, m.Body)
	}
}

func TestOwnImages_watchlistProductKeepsItsPush(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	own := e.ownImage("radar")
	e.vuln("CVE-2026-1", "x")
	e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "critical")
	e.ownFinding(own, "CVE-2026-1", store.LevelNow, "0.23.0", "critical")
	e.run()
	e.wantPushes(2)
	var wl, img string
	for _, m := range e.snd.sent {
		if strings.Contains(m.Title, "LiteLLM") {
			wl = m.Body
		} else {
			img = m.Title + "\n" + m.Body
		}
	}
	if !strings.Contains(wl, "\nMute: https://radar.example.org/m/") || !strings.Contains(wl, "Affected: litellm") {
		t.Errorf("watchlist push = %q", wl)
	}
	if !strings.Contains(img, "Patch now: radar 1.4.2") || strings.Contains(img, "/m/") {
		t.Errorf("own image push = %q", img)
	}
}

func TestOwnImages_baselineWaitsForTheScan(t *testing.T) {
	e := newEnv(t)
	id := e.ownProduct("radar", xnet)
	e.vuln("GHSA-1", "x")
	f := &store.Finding{VulnID: "GHSA-1", ProductID: id, Component: xnet.Component, Running: ownRunning,
		Version: xnet.Version, Verdict: store.VerdictAffected, FixedIn: "0.23.0", Level: store.LevelNow,
		Triggers: []string{"critical"}, Baseline: true, LastSeen: e.now}
	if _, _, err := e.st.SaveFinding(t.Context(), f); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetBaseline(t.Context(), id, e.now); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.wantPushes(0) // no scan row
	e.scan(id, "ok", "", "", "")
	e.run()
	e.wantPushes(0) // npm part pending
	e.scan(id, "", "", "none", "")
	e.run()
	e.wantPushes(0) // SBOM part pending
	e.scan(id, "ok", "", "none", "")
	e.run()
	e.run()
	e.wantPushes(1)
	m := e.snd.sent[0]
	if m.Title != "Radar watches radar" || !strings.Contains(m.Body, "1 now, 0 soon, 0 watch") ||
		strings.Contains(m.Body, "Scan incomplete") {
		t.Errorf("summary = %+v", m)
	}
	if rows := e.rows(f.ID); len(rows) != 1 || rows[0].Title != coveredByBaseline {
		t.Errorf("rows = %+v", rows)
	}
}

func TestOwnImages_baselineNamesIncompleteParts(t *testing.T) {
	e := newEnv(t)
	a := e.ownProduct("radar")
	e.scan(a, "missing", "", "error", "github: 404 Not\nFound")
	if err := e.st.SetBaseline(t.Context(), a, e.now); err != nil {
		t.Fatal(err)
	}
	b := e.ownProduct("radar-agent")
	e.scan(b, "error", strings.Repeat("e", 500), "ok", "")
	if err := e.st.SetBaseline(t.Context(), b, e.now); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.wantPushes(2)
	ma, mb := e.snd.sent[0], e.snd.sent[1]
	want := "No open findings.\nScan incomplete: contents unknown (no SBOM attestation)\n" +
		"Scan incomplete: npm unknown (github∶ 404 Not Found)"
	if ma.Body != want {
		t.Errorf("summary a =\n%s\nwant\n%s", ma.Body, want)
	}
	lines := strings.Split(mb.Body, "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[1], "Scan incomplete: contents unknown (eee") ||
		runes(lines[1]) > 200 {
		t.Errorf("summary b = %q", mb.Body)
	}
}

func TestOwnImages_bundledComponentAddedLaterPushes(t *testing.T) {
	e := newEnv(t)
	id := e.ownImage("radar")
	crypto := store.Bundled{Component: "golang.org/x/crypto", Ecosystem: "Go", Name: "golang.org/x/crypto",
		Version: "v0.1.0"}
	if err := e.st.SetBundled(t.Context(), id, ownRunning, store.PartSBOM, []store.Bundled{xnet, crypto}); err != nil {
		t.Fatal(err)
	}
	e.vuln("GHSA-2", "y")
	e.ownFindingOn(id, crypto.Component, crypto.Version, "GHSA-2", store.LevelSoon, "0.2.0", "high")
	e.run()
	e.wantPushes(1)
	if m := e.snd.sent[0]; !strings.HasPrefix(m.Title, "Patch soon: radar 1.4.2") {
		t.Errorf("push = %+v", m)
	}
}

func TestOwnImages_noFixPushAndFixAppears(t *testing.T) {
	e := newEnv(t)
	id := e.ownImage("radar")
	e.vuln("GHSA-1", "x")
	f := e.ownFinding(id, "GHSA-1", store.LevelNow, "", "critical")
	e.run()
	e.wantPushes(1)
	if m := e.snd.sent[0]; !strings.HasPrefix(m.Title, "No fix yet: radar") ||
		!strings.Contains(m.Body, "→ no fix yet") {
		t.Errorf("push = %+v", m)
	}
	if got := dedups(e.rows(f.ID)); !slices.Contains(got, findingDedup(f.ID, triggerNoFix)) {
		t.Errorf("rows = %q", got)
	}
	e.ownFinding(id, "GHSA-1", store.LevelNow, "0.23.0", "critical")
	e.run()
	e.run()
	e.wantPushes(2)
	if m := e.snd.sent[1]; !strings.HasPrefix(m.Body, "Stable fix released: 0․23․0") {
		t.Errorf("fix push = %+v", m)
	}
}

// The fix of a vuln told "no fix yet" for several images is told once for all of them, with one hook delivery.
func TestOwnImages_fixAppearsOncePerVuln(t *testing.T) {
	e := newEnv(t)
	e.a.o.Hook = true
	ids := []string{e.ownImage("radar"), e.ownImage("radar-agent"), e.ownImage("radar-hub")}
	e.vuln("GHSA-1", "x")
	for _, id := range ids {
		e.ownFinding(id, "GHSA-1", store.LevelNow, "", "critical")
	}
	e.run()
	e.wantPushes(1)
	e.wantHooks(0)

	var fs []store.Finding
	for _, id := range ids {
		fs = append(fs, e.ownFinding(id, "GHSA-1", store.LevelNow, "0.23.0", "critical"))
	}
	e.run()
	e.run()
	e.wantPushes(2)
	m := e.snd.sent[1]
	if want := "Patch now: GHSA-1" + titleSep + "3 images"; m.Title != want {
		t.Errorf("title = %q, want %q", m.Title, want)
	}
	if !strings.HasPrefix(m.Body, "Stable fix released: 0․23․0") || strings.Contains(m.Body, "/m/") ||
		!strings.Contains(m.Body, "Details: https://radar.example.org/v/GHSA-1") {
		t.Errorf("body = %q", m.Body)
	}
	for _, name := range []string{"- radar 1.4.2", "- radar-agent 1.4.2", "- radar-hub 1.4.2"} {
		if !strings.Contains(m.Body, name+": golang.org/x/net v0․20․0 → 0․23․0") {
			t.Errorf("body %q lacks %q", m.Body, name)
		}
	}
	got := e.hookFindings(e.wantHooks(1)[0])
	if len(got) != 3 {
		t.Errorf("hook findings = %+v, want 3", got)
	}
	for _, f := range fs {
		rows := e.rows(f.ID)
		i := slices.IndexFunc(rows, func(r store.Alert) bool { return r.Dedup == findingDedup(f.ID, triggerFixed) })
		switch {
		case i < 0:
			t.Errorf("finding %d has no fix row: %q", f.ID, dedups(rows))
		case f.ID == fs[0].ID && (rows[i].Covered || rows[i].Body == ""):
			t.Errorf("first fix row = %+v, want the push", rows[i])
		case f.ID != fs[0].ID && (!rows[i].Covered || rows[i].Title != fmt.Sprintf(coveredByGroup, "GHSA-1")):
			t.Errorf("fix row %d = %+v, want covered by the push", i, rows[i])
		}
	}
	if acts := e.activity("fix-available"); len(acts) != 3 {
		t.Errorf("fix-available activity = %+v, want one per image", acts)
	}
	e.run()
	e.wantPushes(2)
	e.wantHooks(1)
}

func TestOwnImages_hook(t *testing.T) {
	e := newEnv(t)
	e.a.o.Hook = true
	id := e.ownImage("radar")
	e.vuln("GHSA-1", "SECRET-SUMMARY")
	f := e.ownFinding(id, "GHSA-1", store.LevelSoon, "0.23.0", "high", "epss")
	e.run()
	e.wantPushes(1)
	h := e.wantHooks(1)
	if strings.Contains(h[0].Payload, "SECRET-SUMMARY") {
		t.Errorf("payload carries advisory text: %s", h[0].Payload)
	}
	got := e.hookFindings(h[0])
	want := []hookFinding{{Repo: "trick77/radar", Image: "ghcr.io/trick77/radar", ProductID: id, VulnID: "GHSA-1",
		Level: store.LevelSoon, Triggers: f.Triggers, Ecosystem: "Go", Package: "golang.org/x/net",
		Version: "v0.20.0", FixedIn: "0.23.0", Running: ownRunning, URL: "https://radar.example.org/v/GHSA-1"}}
	if len(got) != 1 || !slices.Equal(got[0].Triggers, want[0].Triggers) {
		t.Fatalf("findings = %+v", got)
	}
	got[0].Triggers, want[0].Triggers = nil, nil
	if !reflect.DeepEqual(got[0], want[0]) {
		t.Errorf("finding =\n%+v\nwant\n%+v", got[0], want[0])
	}
	e.run()
	e.wantHooks(1)
}

func TestOwnImages_hookOnlyForPatchableOwnImages(t *testing.T) {
	for _, tc := range []struct {
		name string
		hook bool
		lvl  string
		fix  string
		wl   bool
	}{
		{name: "no fix", hook: true, lvl: store.LevelNow},
		{name: "watch", hook: true, lvl: store.LevelWatch, fix: "0.23.0"},
		{name: "watchlist product", hook: true, lvl: store.LevelNow, fix: "0.23.0", wl: true},
		{name: "hook off", lvl: store.LevelNow, fix: "0.23.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.a.o.Hook = tc.hook
			e.vuln("GHSA-1", "x")
			if tc.wl {
				e.baselined("litellm")
				e.finding("litellm", "GHSA-1", tc.lvl, false, "critical")
			} else {
				e.ownFinding(e.ownImage("radar"), "GHSA-1", tc.lvl, tc.fix, "critical")
			}
			e.run()
			if tc.lvl != store.LevelWatch {
				e.wantPushes(1)
			}
			e.wantHooks(0)
		})
	}
}

func TestOwnImages_hookHoldsOnlyPatchableFindings(t *testing.T) {
	e := newEnv(t)
	e.a.o.Hook = true
	a, b := e.ownImage("radar"), e.ownImage("radar-agent")
	e.vuln("GHSA-1", "x")
	e.ownFinding(a, "GHSA-1", store.LevelNow, "", "critical")
	e.ownFinding(b, "GHSA-1", store.LevelNow, "0.23.0", "critical")
	e.run()
	e.wantPushes(1)
	got := e.hookFindings(e.wantHooks(1)[0])
	if len(got) != 1 || got[0].ProductID != b {
		t.Errorf("findings = %+v", got)
	}
}

func TestOwnImages_hookWithBaselineSummary(t *testing.T) {
	e := newEnv(t)
	e.a.o.Hook = true
	id := e.ownProduct("radar", xnet)
	e.scan(id, "ok", "", "none", "")
	e.vuln("GHSA-1", "x")
	e.vuln("GHSA-2", "y")
	for _, f := range []store.Finding{
		{VulnID: "GHSA-1", Level: store.LevelNow, Triggers: []string{"critical"}},
		{VulnID: "GHSA-2", Level: store.LevelWatch},
	} {
		f.ProductID, f.Component, f.Running, f.Version = id, xnet.Component, ownRunning, xnet.Version
		f.Verdict, f.FixedIn, f.Baseline, f.LastSeen = store.VerdictAffected, "0.23.0", true, e.now
		if _, _, err := e.st.SaveFinding(t.Context(), &f); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.st.SetBaseline(t.Context(), id, e.now); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.run()
	e.wantPushes(1)
	if e.snd.sent[0].Title != "Radar watches radar" {
		t.Errorf("summary = %+v", e.snd.sent[0])
	}
	got := e.hookFindings(e.wantHooks(1)[0])
	if len(got) != 1 || got[0].VulnID != "GHSA-1" || got[0].Level != store.LevelNow {
		t.Errorf("findings = %+v", got)
	}
}

func TestOwnImages_hookWithoutSender(t *testing.T) {
	e := newEnv(t)
	e.a.o.Hook = true
	id := e.ownImage("radar")
	e.a.o.Sender = nil
	e.vuln("GHSA-1", "x")
	f := e.ownFinding(id, "GHSA-1", store.LevelNow, "0.23.0", "critical")
	e.run()
	h := e.wantHooks(1)
	rows := e.rows(f.ID)
	if len(rows) != 1 || !rows[0].Covered || h[0].AlertID == nil || *h[0].AlertID != rows[0].ID {
		t.Errorf("rows = %+v, hook = %+v", rows, h[0])
	}
}
