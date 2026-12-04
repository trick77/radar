package alert

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/trick77/toolkit/notify"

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
	e.releases("1.82.0", "1.83.7rc1")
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

func TestPlan_fixAppearsNotForBaselineFindings(t *testing.T) {
	e := newEnv(t)
	e.releases("1.82.0", "1.83.7rc1")
	e.vuln("CVE-2026-1", "SQL injection")
	e.finding("litellm", "CVE-2026-1", store.LevelNow, true, "critical")
	if err := e.st.SetBaseline(t.Context(), "litellm", e.now); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.wantPushes(1)
	if m := e.snd.sent[0]; !strings.Contains(m.Body, "0 now, 0 soon, 1 no fix yet, 0 watch") ||
		strings.Contains(m.Body, "Patch now:") {
		t.Errorf("summary = %q", m.Body)
	}
	e.releases("1.83.7")
	e.run()
	e.run()
	e.wantPushes(1)
	if acts := e.activity("fix-available"); len(acts) != 0 {
		t.Errorf("fix-available activity = %+v", acts)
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
	e.wantPushes(1)
	// Lifting the mute later does not send the fix push it skipped.
	if _, err := e.st.ClearMuteGroup(t.Context(), f.ID); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.wantPushes(1)
}

func TestFindingMessage_noFix(t *testing.T) {
	f := store.Finding{VulnID: "CVE-2026-130156", Component: "bazarr", Running: "1.6.2", Version: "1.6.2",
		Verdict: store.VerdictAffected, FixedIn: "1.6.3-beta.11", Level: store.LevelNow, Triggers: []string{"critical"}}
	in := findingInput{finding: f, product: store.Product{Name: "Bazarr"}, noFix: true}
	title, body := findingMessage(in, links{})
	if title != "No fix yet: Bazarr 1.6.2"+titleSep+"CVE-2026-130156" {
		t.Errorf("title = %q", title)
	}
	// The version is untrusted text: notify.Plain defangs its dots.
	if !strings.Contains(body, "No stable release with the fix yet (fixed in "+notify.Plain("1.6.3-beta.11", maxVersion)+")") ||
		strings.Contains(body, "upgrade") {
		t.Errorf("body = %q", body)
	}
	in.finding.FixedIn = ""
	if _, body := findingMessage(in, links{}); !strings.Contains(body, "No fixed version known yet") {
		t.Errorf("body without fixed version = %q", body)
	}
}

// plain is a version as a message shows it.
func plain(v string) string { return notify.Plain(v, maxVersion) }
