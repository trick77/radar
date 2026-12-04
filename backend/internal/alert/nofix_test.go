package alert

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/toolkit/notify"

	"github.com/trick77/radar/internal/patch"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
)

// releases stores LiteLLM releases: version ending in "rc1" as pre-releases.
func (e *env) releases(vs ...string) {
	e.t.Helper()
	rs := make([]source.Release, 0, len(vs))
	for _, v := range vs {
		rs = append(rs, source.Release{Version: v, Prerelease: strings.HasSuffix(v, "rc1")})
	}
	if _, err := e.st.PutReleases(e.t.Context(), "litellm", "litellm", rs, e.now); err != nil {
		e.t.Fatal(err)
	}
}

// restart replaces the Alerter by a new one over the same store.
func (e *env) restart() {
	e.a = New(Options{Store: e.st, Sender: e.snd, PublicURL: "https://radar.example.org", Secret: []byte("k"),
		Now: func() time.Time { return e.now }})
}

func TestPlan_noFixPushThenFixAppearsOnce(t *testing.T) {
	e := newEnv(t)
	e.releases("1.82.0", "1.84.0rc1") // a pre-release above the fix: reason prerelease
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "SQL injection")
	f := e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "critical")
	e.run()
	e.wantPushes(1)
	m := e.snd.sent[0]
	if !strings.HasPrefix(m.Title, "No fix yet: LiteLLM 1.82.0") || m.Severity != notify.High {
		t.Errorf("push = %+v", m)
	}
	if !strings.Contains(m.Body, "No stable release with the fix yet (fixed in "+plain("1.83.7")+")") ||
		strings.Contains(m.Body, "upgrade") {
		t.Errorf("body = %q", m.Body)
	}
	e.run()
	e.wantPushes(1)

	// A newer pre-release changes nothing.
	e.releases("1.83.8rc1")
	e.run()
	e.wantPushes(1)

	e.restart()
	e.releases("1.83.7")
	e.run()
	e.wantPushes(2)
	m = e.snd.sent[1]
	if !strings.HasPrefix(m.Title, "Patch now: LiteLLM 1.82.0") || m.Severity != notify.High {
		t.Errorf("fix push = %+v", m)
	}
	for _, want := range []string{"Stable fix released: " + plain("1.83.7"), "Fix: upgrade to " + plain("1.83.7") + " or later"} {
		if !strings.Contains(m.Body, want) {
			t.Errorf("fix body %q lacks %q", m.Body, want)
		}
	}
	acts := e.activity("fix-available")
	if len(acts) != 1 || acts[0].Text != "CVE-2026-1 on LiteLLM 1.82.0 can now be patched: 1.83.7" {
		t.Errorf("fix-available activity = %+v", acts)
	}

	e.restart()
	e.releases("1.83.9")
	e.run()
	e.run()
	e.wantPushes(2)
	if acts := e.activity("fix-available"); len(acts) != 1 {
		t.Errorf("fix-available activity = %+v", acts)
	}
	have := map[string]bool{}
	for _, r := range e.rows(f.ID) {
		have[r.Dedup] = true
	}
	if !have[fmt.Sprintf("f%d:nofix", f.ID)] || !have[fmt.Sprintf("f%d:fixed", f.ID)] {
		t.Errorf("rows = %q", dedups(e.rows(f.ID)))
	}
}

func TestPlan_noFixSoonPushesAsSoonOnceFixed(t *testing.T) {
	e := newEnv(t)
	e.releases("1.82.0", "1.83.7rc1")
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	e.finding("litellm", "CVE-2026-1", store.LevelSoon, false, "high")
	e.run()
	e.wantPushes(1)
	if m := e.snd.sent[0]; !strings.HasPrefix(m.Title, "No fix yet: ") || m.Severity != notify.Normal {
		t.Errorf("push = %+v", m)
	}
	e.releases("1.83.7")
	e.run()
	e.wantPushes(2)
	if m := e.snd.sent[1]; !strings.HasPrefix(m.Title, "Patch soon: ") || m.Severity != notify.Normal {
		t.Errorf("fix push = %+v", m)
	}
}

// A finding the baseline summary told as "no fix yet" gets the fix push once a stable release carries the fix.
func TestPlan_fixAppearsAfterBaselineSummary(t *testing.T) {
	e := newEnv(t)
	e.releases("1.82.0", "1.83.7rc1")
	e.vuln("CVE-2026-1", "SQL injection")
	e.vuln("CVE-2026-2", "XSS")
	f := e.finding("litellm", "CVE-2026-1", store.LevelNow, true, "critical")
	e.finding("litellm", "CVE-2026-2", store.LevelSoon, true, "high")
	if err := e.st.SetBaseline(t.Context(), "litellm", e.now); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.wantPushes(1)
	if m := e.snd.sent[0]; !strings.Contains(m.Body, "0 now, 0 soon, 2 no fix yet, 0 watch") ||
		strings.Contains(m.Body, "Patch now:") {
		t.Errorf("summary = %q", m.Body)
	}
	if !slices.Contains(dedups(e.rows(f.ID)), fmt.Sprintf("f%d:nofix", f.ID)) {
		t.Errorf("rows = %q", dedups(e.rows(f.ID)))
	}
	e.releases("1.83.7")
	e.run()
	e.run()
	e.wantPushes(3) // one fix push per finding: both are fixed in 1.83.7
	for _, m := range e.snd.sent[1:] {
		if !strings.HasPrefix(m.Title, "Patch now: ") && !strings.HasPrefix(m.Title, "Patch soon: ") {
			t.Errorf("fix push = %+v", m)
		}
	}
	if acts := e.activity("fix-available"); len(acts) != 2 {
		t.Errorf("fix-available activity = %+v", acts)
	}
}

func TestPlan_noBaselineFixPushForAPatchableFinding(t *testing.T) {
	e := newEnv(t)
	e.releases("1.82.0", "1.83.7")
	e.vuln("CVE-2026-1", "SQL injection")
	f := e.finding("litellm", "CVE-2026-1", store.LevelNow, true, "critical")
	if err := e.st.SetBaseline(t.Context(), "litellm", e.now); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.wantPushes(1)
	if m := e.snd.sent[0]; !strings.Contains(m.Body, "Patch now:") {
		t.Errorf("summary = %q", m.Body)
	}
	e.releases("1.83.8")
	e.run()
	e.wantPushes(1)
	if slices.Contains(dedups(e.rows(f.ID)), fmt.Sprintf("f%d:nofix", f.ID)) {
		t.Errorf("rows = %q", dedups(e.rows(f.ID)))
	}
}

// f1 is pushed "no fix yet" on 1.82.0, f2 on 1.82.1 is covered by it; f1 goes (rolling upgrade), and once the
// stable fix ships f2 gets the one fix push.
func TestPlan_fixAppearsForSiblingAfterThePushedOneResolved(t *testing.T) {
	e := newEnv(t)
	e.releases("1.82.0", "1.82.1", "1.83.7rc1")
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	f1 := e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelNow, "critical")
	e.run()
	e.wantPushes(1)
	f2 := e.findingOn("litellm", "litellm", "1.82.1", "CVE-2026-1", store.LevelNow, "critical")
	e.run()
	e.wantPushes(1)
	if !slices.Contains(dedups(e.rows(f2.ID)), fmt.Sprintf("f%d:nofix", f2.ID)) {
		t.Fatalf("f2 rows = %q", dedups(e.rows(f2.ID)))
	}
	if err := e.st.ResolveFinding(t.Context(), f1.ID, e.now); err != nil {
		t.Fatal(err)
	}
	e.releases("1.83.7")
	e.run()
	e.run()
	e.wantPushes(2)
	if m := e.snd.sent[1]; !strings.HasPrefix(m.Title, "Patch now: LiteLLM 1.82.1") {
		t.Errorf("fix push = %+v", m)
	}
}

// Both siblings open: the fix is pushed once for the vuln.
func TestPlan_fixAppearsOnceForOpenSiblings(t *testing.T) {
	e := newEnv(t)
	e.releases("1.82.0", "1.82.1", "1.83.7rc1")
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelNow, "critical")
	e.run()
	e.findingOn("litellm", "litellm", "1.82.1", "CVE-2026-1", store.LevelNow, "critical")
	e.run()
	e.wantPushes(1)
	e.releases("1.83.7")
	e.run()
	e.run()
	e.wantPushes(2)
	if acts := e.activity("fix-available"); len(acts) != 1 {
		t.Errorf("fix-available activity = %+v", acts)
	}
}

// A finding marked "no fix yet" whose patchability cannot be decided (its component is no longer the self one, or
// no release is stored) gets no fix push and no fixed row: there is no release behind it.
func TestPlan_noFixPushWithoutAStableRelease(t *testing.T) {
	e := newEnv(t)
	e.releases("1.82.0", "1.83.7")
	e.baselined("litellm")
	e.baselined("php")
	e.vuln("CVE-2026-1", "x")
	renamed := e.findingOn("litellm", "litellm-old", "1.82.0", "CVE-2026-1", store.LevelNow)
	noReleases := e.findingOn("php", "php", "8.3.1", "CVE-2026-1", store.LevelNow)
	for _, f := range []store.Finding{renamed, noReleases} {
		if _, err := e.st.CoverAlert(t.Context(), &store.Alert{FindingID: f.ID, ProductID: f.ProductID,
			Dedup: fmt.Sprintf("f%d:nofix", f.ID), Level: f.Level, Title: pushedNoFix, CreatedAt: e.now}); err != nil {
			t.Fatal(err)
		}
	}
	e.run()
	e.run()
	e.wantPushes(0)
	for _, f := range []store.Finding{renamed, noReleases} {
		if got := dedups(e.rows(f.ID)); slices.Contains(got, fmt.Sprintf("f%d:fixed", f.ID)) {
			t.Errorf("rows of %s = %q", f.Component, got)
		}
	}
	if acts := e.activity("fix-available"); len(acts) != 0 {
		t.Errorf("fix-available activity = %+v", acts)
	}
}

// The push and its no-fix marker are stored together: a failing marker leaves no push behind.
func TestPush_markerInSameTransaction(t *testing.T) {
	e := newEnv(t)
	e.vuln("CVE-2026-1", "x")
	f := e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "critical")
	p := &planner{a: e.a, st: e.st, now: e.now, vulns: map[string]store.Vuln{}, pushed: map[int64]bool{},
		alerts: map[int64][]store.Alert{}}
	al := &store.Alert{FindingID: f.ID, ProductID: f.ProductID, Dedup: fmt.Sprintf("f%d:critical", f.ID),
		Level: f.Level, Title: "t", Body: "b", CreatedAt: e.now}
	// The marker names a finding that does not exist: its insert fails on the foreign key.
	in := findingInput{finding: store.Finding{ID: f.ID + 1000, ProductID: f.ProductID, Level: f.Level}, noFix: true}
	if err := p.push(t.Context(), al, in); err == nil {
		t.Fatal("push with a failing marker succeeded")
	}
	if rows := e.rows(f.ID); len(rows) != 0 {
		t.Errorf("rows = %q, want none", dedups(rows))
	}
	in.finding = f
	al.ID = 0
	if err := p.push(t.Context(), al, in); err != nil {
		t.Fatal(err)
	}
	if got := dedups(e.rows(f.ID)); !slices.Equal(got, []string{fmt.Sprintf("f%d:critical", f.ID),
		fmt.Sprintf("f%d:nofix", f.ID)}) {
		t.Errorf("rows = %q", got)
	}
}

// Fixed only on an older line: the message does not claim the fix is unreleased.
func TestPlan_noFixOlderLineText(t *testing.T) {
	e := newEnv(t)
	e.releases("1.81.5", "1.82.0")
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	f := &store.Finding{VulnID: "CVE-2026-1", ProductID: "litellm", Component: "litellm", Running: "1.82.0",
		Version: "1.82.0", Verdict: store.VerdictAffected, FixedIn: "1.81.5", Level: store.LevelNow,
		Triggers: []string{"critical"}, LastSeen: e.now}
	if _, _, err := e.st.SaveFinding(t.Context(), f); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.wantPushes(1)
	m := e.snd.sent[0]
	if want := "No newer stable release carries the fix (fixed in " + plain("1.81.5") + " on an older line)"; !strings.HasPrefix(m.Title, "No fix yet: ") ||
		!strings.Contains(m.Body, want) || strings.Contains(m.Body, "No stable release with the fix yet") {
		t.Errorf("push = %+v", m)
	}
}

func TestPlan_fixAppearsNotForAPatchablePush(t *testing.T) {
	e := newEnv(t)
	e.releases("1.82.0", "1.83.7")
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "critical")
	e.run()
	e.wantPushes(1)
	if m := e.snd.sent[0]; !strings.HasPrefix(m.Title, "Patch now: ") {
		t.Errorf("push = %+v", m)
	}
	e.releases("1.83.8")
	e.run()
	e.wantPushes(1)
}

func TestPlan_fixAppearsRespectsMute(t *testing.T) {
	e := newEnv(t)
	e.releases("1.82.0", "1.83.7rc1")
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	f := e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "critical")
	e.run()
	e.wantPushes(1)
	e.mute(f.ID, store.LevelNow)
	e.releases("1.83.7")
	e.run()
	e.run()
	e.wantPushes(1)
	if got := dedups(e.rows(f.ID)); slices.Contains(got, fmt.Sprintf("f%d:fixed", f.ID)) {
		t.Errorf("muted rows = %q", got)
	}
	if acts := e.activity("fix-available"); len(acts) != 0 {
		t.Errorf("fix-available activity while muted = %+v", acts)
	}
	// Lifting the mute: the fix push it waited for goes out, once.
	if _, err := e.st.ClearMuteGroup(t.Context(), f.ID); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.run()
	e.wantPushes(2)
	if m := e.snd.sent[1]; !strings.HasPrefix(m.Title, "Patch now: LiteLLM 1.82.0") {
		t.Errorf("fix push = %+v", m)
	}
	if acts := e.activity("fix-available"); len(acts) != 1 {
		t.Errorf("fix-available activity = %+v", acts)
	}
}

func TestFindingMessage_noFix(t *testing.T) {
	f := store.Finding{VulnID: "CVE-2026-130156", Component: "bazarr", Running: "1.6.2", Version: "1.6.2",
		Verdict: store.VerdictAffected, FixedIn: "1.6.3-beta.11", Level: store.LevelNow, Triggers: []string{"critical"}}
	in := findingInput{finding: f, product: store.Product{Name: "Bazarr"}, noFix: true, reason: patch.ReasonPrerelease}
	title, body := findingMessage(in, links{})
	if title != "No fix yet: Bazarr 1.6.2"+titleSep+"CVE-2026-130156" {
		t.Errorf("title = %q", title)
	}
	// The version is untrusted text: notify.Plain defangs its dots.
	if !strings.Contains(body, "No stable release with the fix yet (fixed in "+notify.Plain("1.6.3-beta.11", maxVersion)+")") ||
		strings.Contains(body, "upgrade") {
		t.Errorf("body = %q", body)
	}
	// unknown: no release with the fix stored, not even a pre-release.
	in.finding.FixedIn, in.reason = "1.7.0", patch.ReasonUnknown
	if _, body := findingMessage(in, links{}); !strings.Contains(body, "No release with the fix known yet (fixed in "+
		plain("1.7.0")+")") || strings.Contains(body, "stable") {
		t.Errorf("body for an unknown release = %q", body)
	}
	in.finding.FixedIn = ""
	if _, body := findingMessage(in, links{}); !strings.Contains(body, "No fixed version known yet") {
		t.Errorf("body without fixed version = %q", body)
	}
	// The fix push of a pre-release fix names the stable release, not the pre-release.
	in = findingInput{finding: f, product: store.Product{Name: "Bazarr"}, released: "1.6.3", upgradeTo: "1.6.3"}
	title, body = findingMessage(in, links{})
	if !strings.HasPrefix(title, "Patch now: ") || !strings.Contains(body, "Fix: upgrade to "+plain("1.6.3")+
		" or later") || strings.Contains(body, plain("1.6.3-beta.11")) {
		t.Errorf("fix push = %q %q", title, body)
	}
}

// plain is a version as a message shows it.
func plain(v string) string { return notify.Plain(v, maxVersion) }

// The no-fix marker moves to a successor with the other rows, so the fix push follows the upgrade.
func TestPlan_noFixMarkerInherited(t *testing.T) {
	e := newEnv(t)
	e.releases("1.82.0", "1.82.1", "1.83.7rc1")
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	f1 := e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelNow, "critical")
	e.run()
	e.wantPushes(1)
	if err := e.st.ResolveFinding(t.Context(), f1.ID, e.now); err != nil {
		t.Fatal(err)
	}
	f2 := e.findingOn("litellm", "litellm", "1.82.1", "CVE-2026-1", store.LevelNow, "critical")
	if err := e.st.InheritFinding(t.Context(), f1.ID, f2.ID); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(dedups(e.rows(f2.ID)), fmt.Sprintf("f%d:nofix", f2.ID)) {
		t.Fatalf("f2 rows = %q", dedups(e.rows(f2.ID)))
	}
	e.releases("1.83.7")
	e.run()
	e.wantPushes(2)
	if m := e.snd.sent[1]; !strings.HasPrefix(m.Title, "Patch now: LiteLLM 1.82.1") {
		t.Errorf("fix push = %+v", m)
	}
}

// toldBefore stores what code without the no-fix marker left for f: the baseline summary with f's trigger covered by
// it, or (pushed) a sent "Patch now" push of f's trigger.
func (e *env) toldBefore(f store.Finding, pushed bool) {
	e.t.Helper()
	ctx := e.t.Context()
	if err := e.st.SetBaseline(ctx, f.ProductID, e.now); err != nil {
		e.t.Fatal(err)
	}
	cover := []store.Alert{{FindingID: f.ID, ProductID: f.ProductID, Dedup: findingDedup(f.ID, f.Triggers[0]),
		Level: f.Level, Title: coveredByBaseline, CreatedAt: e.now}}
	if pushed {
		cover = nil
	}
	if _, err := e.st.QueueSummary(ctx, &store.Alert{ProductID: f.ProductID,
		Dedup: fmt.Sprintf("baseline:%s:%d", f.ProductID, e.now.Unix()), Title: "Radar watches LiteLLM",
		Body: "summary", CreatedAt: e.now, Covered: true}, cover); err != nil {
		e.t.Fatal(err)
	}
	if pushed {
		al := &store.Alert{FindingID: f.ID, ProductID: f.ProductID, Dedup: findingDedup(f.ID, f.Triggers[0]),
			Level: f.Level, Title: "Patch now: LiteLLM 1.82.0", Body: "Fix: upgrade to 1.83.7rc1 or later",
			CreatedAt: e.now}
		if _, err := e.st.QueueAlert(ctx, al); err != nil {
			e.t.Fatal(err)
		}
		if err := e.st.MarkAlertSent(ctx, al.ID, e.now); err != nil {
			e.t.Fatal(err)
		}
	}
}

// Findings told before the no-fix marker existed get it silently, then the fix push once a stable release ships.
func TestPlan_noFixMarkerForFindingsToldBefore(t *testing.T) {
	for _, pushed := range []bool{false, true} {
		t.Run(fmt.Sprintf("pushed=%v", pushed), func(t *testing.T) {
			e := newEnv(t)
			e.releases("1.82.0", "1.83.7rc1")
			e.vuln("CVE-2026-1", "x")
			f := e.finding("litellm", "CVE-2026-1", store.LevelNow, !pushed, "critical")
			e.toldBefore(f, pushed)
			e.run()
			e.run()
			e.wantPushes(0)
			var marker *store.Alert
			for _, r := range e.rows(f.ID) {
				if r.Dedup == fmt.Sprintf("f%d:nofix", f.ID) {
					marker = &r
				}
			}
			if marker == nil || !marker.Covered || marker.Body != "" {
				t.Fatalf("rows = %q, marker %+v", dedups(e.rows(f.ID)), marker)
			}
			e.releases("1.83.7")
			e.run()
			e.run()
			e.wantPushes(1)
			if m := e.snd.sent[0]; !strings.HasPrefix(m.Title, "Patch now: LiteLLM 1.82.0") ||
				!strings.Contains(m.Body, "Stable fix released: "+plain("1.83.7")) {
				t.Errorf("fix push = %+v", m)
			}
			if acts := e.activity("fix-available"); len(acts) != 1 {
				t.Errorf("fix-available activity = %+v", acts)
			}
		})
	}
}

func TestPlan_noFixMarkerNotForMuted(t *testing.T) {
	e := newEnv(t)
	e.releases("1.82.0", "1.83.7rc1")
	e.vuln("CVE-2026-1", "x")
	f := e.finding("litellm", "CVE-2026-1", store.LevelNow, true, "critical")
	e.toldBefore(f, false)
	e.mute(f.ID, store.LevelNow)
	e.run()
	e.wantPushes(0)
	if got := dedups(e.rows(f.ID)); slices.Contains(got, fmt.Sprintf("f%d:nofix", f.ID)) {
		t.Errorf("muted rows = %q", got)
	}
	e.releases("1.83.7")
	e.run()
	e.wantPushes(0)
	if got := dedups(e.rows(f.ID)); slices.Contains(got, fmt.Sprintf("f%d:fixed", f.ID)) {
		t.Errorf("muted rows = %q", got)
	}
}

// olderLine saves a finding on 1.82.0 fixed only in 1.81.5 (an older line), clean in clean.
func (e *env) olderLine(clean string) store.Finding {
	e.t.Helper()
	f := &store.Finding{VulnID: "CVE-2026-1", ProductID: "litellm", Component: "litellm", Running: "1.82.0",
		Version: "1.82.0", Verdict: store.VerdictAffected, FixedIn: "1.81.5", CleanIn: clean, Level: store.LevelNow,
		Triggers: []string{"critical"}, LastSeen: e.now}
	if _, _, err := e.st.SaveFinding(e.t.Context(), f); err != nil {
		e.t.Fatal(err)
	}
	return *f
}

// A newer release shipped for another reason is no fix of an older-line finding: no fix push.
func TestPlan_olderLineUnrelatedReleaseNoFixPush(t *testing.T) {
	e := newEnv(t)
	e.releases("1.81.5", "1.82.0")
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	f := e.olderLine("")
	e.run()
	e.wantPushes(1)
	e.releases("1.82.1")
	e.run()
	e.run()
	e.wantPushes(1)
	if got := dedups(e.rows(f.ID)); slices.Contains(got, fmt.Sprintf("f%d:fixed", f.ID)) {
		t.Errorf("rows = %q", got)
	}
}

// An older-line finding's clean version is no fix either (its check leaves out the finding's own vuln). Once
// upstream fixes the running line, the fixed version moves above the running one and its release gets the fix push.
func TestPlan_olderLineFixedOnlyWhenTheRunningLineIs(t *testing.T) {
	e := newEnv(t)
	e.releases("1.81.5", "1.82.0")
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	f := e.olderLine("1.82.2")
	e.run()
	e.wantPushes(1)
	e.releases("1.82.1", "1.82.2")
	e.run()
	e.run()
	e.wantPushes(1)
	if got := dedups(e.rows(f.ID)); slices.Contains(got, fmt.Sprintf("f%d:fixed", f.ID)) {
		t.Errorf("rows = %q", got)
	}

	f.FixedIn, f.CleanIn = "1.82.3", ""
	if _, _, err := e.st.SaveFinding(t.Context(), &f); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.wantPushes(1)
	e.releases("1.82.3")
	e.run()
	e.run()
	e.wantPushes(2)
	m := e.snd.sent[1]
	for _, want := range []string{"Stable fix released: " + plain("1.82.3"), "Fix: upgrade to " + plain("1.82.3") +
		" or later"} {
		if !strings.Contains(m.Body, want) {
			t.Errorf("fix body %q lacks %q", m.Body, want)
		}
	}
	if strings.Contains(m.Body, plain("1.81.5")) {
		t.Errorf("fix body names the older-line fix: %q", m.Body)
	}
}

// The fix push of a finding fixed in a pre-release names the stable release.
func TestPlan_fixPushNamesTheStableRelease(t *testing.T) {
	e := newEnv(t)
	e.releases("1.82.0", "1.83.7rc1")
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	f := &store.Finding{VulnID: "CVE-2026-1", ProductID: "litellm", Component: "litellm", Running: "1.82.0",
		Version: "1.82.0", Verdict: store.VerdictAffected, FixedIn: "1.83.7rc1", Level: store.LevelNow,
		Triggers: []string{"critical"}, LastSeen: e.now}
	if _, _, err := e.st.SaveFinding(t.Context(), f); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.wantPushes(1)
	if !strings.Contains(e.snd.sent[0].Body, "No stable release with the fix yet") {
		t.Errorf("no-fix body = %q", e.snd.sent[0].Body)
	}
	e.releases("1.83.7")
	e.run()
	e.wantPushes(2)
	if m := e.snd.sent[1]; !strings.Contains(m.Body, "Fix: upgrade to "+plain("1.83.7")+" or later") ||
		strings.Contains(m.Body, plain("1.83.7rc1")) {
		t.Errorf("fix body = %q", m.Body)
	}
}

// The plan reads a finding's rows once and reads them again after it wrote a row.
func TestPlanner_alertCache(t *testing.T) {
	e := newEnv(t)
	e.vuln("CVE-2026-1", "x")
	f := e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "critical")
	p := &planner{a: e.a, st: e.st, now: e.now, alerts: map[int64][]store.Alert{}}
	rows, err := p.alertsFor(t.Context(), f.ID)
	if err != nil || len(rows) != 0 {
		t.Fatalf("rows = %v %v", rows, err)
	}
	// A write outside the plan is not seen: the rows come from the cache.
	if _, err := e.st.CoverAlert(t.Context(), &store.Alert{FindingID: f.ID, ProductID: f.ProductID,
		Dedup: "outside", Level: f.Level, Title: "t", CreatedAt: e.now}); err != nil {
		t.Fatal(err)
	}
	if rows, _ := p.alertsFor(t.Context(), f.ID); len(rows) != 0 {
		t.Errorf("cached rows = %q", dedups(rows))
	}
	if err := p.covered(t.Context(), f, "critical", "t"); err != nil {
		t.Fatal(err)
	}
	if rows, _ := p.alertsFor(t.Context(), f.ID); len(rows) != 2 {
		t.Errorf("rows after a plan write = %q", dedups(rows))
	}
}
