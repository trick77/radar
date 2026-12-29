package alert

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/toolkit/notify"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/watch"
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

// lib is the library of LiteLLM the library tests use.
const lib = "webp"

// library baselines LiteLLM with its library lib, a stable release above the running one stored. The kind is one whose
// products have both a component of their own and others.
func (e *env) library() {
	e.t.Helper()
	wl := watch.Watchlist{Products: []watch.Product{{ID: "litellm", Name: "LiteLLM", Kind: watch.KindWordPress,
		Plugins: []string{lib}, Running: []string{"1.82.0"}}}}
	if _, err := e.st.SyncWatchlist(e.t.Context(), wl, e.now); err != nil {
		e.t.Fatal(err)
	}
	e.releases("1.82.0", "1.84.0")
	e.baselined("litellm")
	if err := e.st.SetComponentBaseline(e.t.Context(), "litellm", lib, e.now); err != nil {
		e.t.Fatal(err)
	}
}

// libFinding saves (or updates) a finding of vuln on lib of LiteLLM at running, fixed in fixedIn ("" for no fix).
func (e *env) libFinding(running, vulnID, lvl, fixedIn string, triggers ...string) store.Finding {
	e.t.Helper()
	f := &store.Finding{VulnID: vulnID, ProductID: "litellm", Component: lib, Running: running, Version: "1.2.0",
		Verdict: store.VerdictAffected, FixedIn: fixedIn, Level: lvl, Triggers: triggers, LastSeen: e.now}
	if _, _, err := e.st.SaveFinding(e.t.Context(), f); err != nil {
		e.t.Fatal(err)
	}
	return *f
}

// has reports whether f has a row of trigger.
func (e *env) has(f store.Finding, trigger string) bool {
	e.t.Helper()
	return slices.Contains(dedups(e.allRows(f.ID)), findingDedup(f.ID, trigger))
}

// A library's finding without a fixed version is told as "no fix yet" however new the product's releases are, and gets
// one fix push naming the library once the advisory gains a fixed version.
func TestPlan_libraryNoFixThenFixAppearsOnce(t *testing.T) {
	for _, tc := range []struct {
		lvl, trigger, patch string
		severity            notify.Severity
	}{
		{store.LevelNow, "critical", "Patch now: ", notify.High},
		{store.LevelSoon, "high", "Patch soon: ", notify.Normal},
	} {
		t.Run(tc.lvl, func(t *testing.T) {
			e := newEnv(t)
			e.a.o.Hook = true
			e.library()
			e.vuln("CVE-2026-1", "Heap overflow")
			f := e.libFinding("1.82.0", "CVE-2026-1", tc.lvl, "", tc.trigger)
			e.run()
			e.run()
			e.wantPushes(1)
			m := e.snd.sent[0]
			if !strings.HasPrefix(m.Title, "No fix yet: LiteLLM 1.82.0") || m.Severity != tc.severity ||
				!strings.Contains(m.Body, "No fixed version known yet") {
				t.Errorf("push = %+v", m)
			}
			if !e.has(f, triggerNoFix) {
				t.Errorf("rows = %q", dedups(e.rows(f.ID)))
			}

			// A product release says nothing about the library.
			e.releases("1.85.0")
			e.run()
			e.wantPushes(1)

			// Nor is a pre-release of the library or a fix on its older line something to install.
			for _, v := range []string{"1.3.2-rc1", "1.1.9"} {
				e.libFinding("1.82.0", "CVE-2026-1", tc.lvl, v, tc.trigger)
				e.run()
				e.wantPushes(1)
				if e.has(f, triggerFixed) {
					t.Errorf("fixed row for %s", v)
				}
			}

			e.restart()
			e.libFinding("1.82.0", "CVE-2026-1", tc.lvl, "1.3.2", tc.trigger)
			e.run()
			e.run()
			e.wantPushes(2)
			m = e.snd.sent[1]
			if !strings.HasPrefix(m.Title, tc.patch+"LiteLLM 1.82.0") || m.Severity != tc.severity ||
				!strings.HasPrefix(m.Body, "Fix released: webp "+plain("1.3.2")+"\n") ||
				!strings.Contains(m.Body, "Fix: upgrade webp to "+plain("1.3.2")+" or later") {
				t.Errorf("fix push = %+v", m)
			}
			if acts := e.activity("fix-available"); len(acts) != 1 ||
				acts[0].Text != "CVE-2026-1 on LiteLLM 1.82.0 can now be patched: webp 1.3.2" {
				t.Errorf("fix-available activity = %+v", acts)
			}
			// The fixed version goes and comes back: told once.
			e.libFinding("1.82.0", "CVE-2026-1", tc.lvl, "", tc.trigger)
			e.run()
			e.libFinding("1.82.0", "CVE-2026-1", tc.lvl, "1.3.2", tc.trigger)
			e.run()
			e.wantPushes(2)
			e.wantHooks(0) // not an own image
		})
	}
}

// The same for the product's own component while no release of the product is stored.
func TestPlan_noFixWithoutStoredReleases(t *testing.T) {
	e := newEnv(t)
	e.baselined("php")
	e.vuln("CVE-2026-1", "x")
	f := &store.Finding{VulnID: "CVE-2026-1", ProductID: "php", Component: "php", Running: "8.3.1", Version: "8.3.1",
		Verdict: store.VerdictAffected, Level: store.LevelNow, Triggers: []string{"critical"}, LastSeen: e.now}
	save := func() {
		t.Helper()
		if _, _, err := e.st.SaveFinding(t.Context(), f); err != nil {
			t.Fatal(err)
		}
		e.run()
	}
	save()
	e.wantPushes(1)
	if m := e.snd.sent[0]; !strings.HasPrefix(m.Title, "No fix yet: PHP 8.3.1") {
		t.Errorf("push = %+v", m)
	}
	// A pre-release and a fix on an older line are nothing to install: no push, and the real release still gets it.
	for _, v := range []string{"8.4.0RC1", "8.2.9"} {
		f.FixedIn = v
		save()
		e.run()
		e.wantPushes(1)
		if e.has(*f, triggerFixed) {
			t.Errorf("fixed row for %s", v)
		}
	}
	f.FixedIn = "8.3.2"
	save()
	e.run()
	e.wantPushes(2)
	if m := e.snd.sent[1]; !strings.HasPrefix(m.Title, "Patch now: PHP 8.3.1") ||
		!strings.HasPrefix(m.Body, "Fix released: php "+plain("8.3.2")+"\n") {
		t.Errorf("fix push = %+v", m)
	}
}

// The first-check summary counts library findings without a fix as such and lists an exploited one to shield.
func TestPlan_libraryNoFixInSummary(t *testing.T) {
	e := newEnv(t)
	e.releases("1.82.0", "1.84.0")
	for _, id := range []string{"CVE-2026-1", "CVE-2026-2", "CVE-2026-3", "CVE-2026-4"} {
		e.vuln(id, "x")
	}
	var fs []store.Finding
	for _, f := range []store.Finding{
		{VulnID: "CVE-2026-1", Level: store.LevelNow, Triggers: []string{"critical"}},
		{VulnID: "CVE-2026-2", Level: store.LevelSoon, Triggers: []string{"high"}},
		{VulnID: "CVE-2026-3", Level: store.LevelNow, Triggers: []string{"kev"}},
		{VulnID: "CVE-2026-4", Level: store.LevelNow, Triggers: []string{"kev"}, FixedIn: "1.3.2"},
	} {
		f.ProductID, f.Component, f.Running, f.Version = "litellm", lib, "1.82.0", "1.2.0"
		f.Verdict, f.Baseline, f.LastSeen = store.VerdictAffected, true, e.now
		if _, _, err := e.st.SaveFinding(t.Context(), &f); err != nil {
			t.Fatal(err)
		}
		fs = append(fs, f)
	}
	if err := e.st.SetBaseline(t.Context(), "litellm", e.now); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetComponentBaseline(t.Context(), "litellm", lib, e.now); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.run()
	e.wantPushes(1)
	want := "Open findings: 1 now, 0 soon, 3 no fix yet, 0 watch\nNo fix yet, take offline or shield:\n" +
		"- CVE-2026-3 x\nPatch now:\n- CVE-2026-4 x"
	if m := e.snd.sent[0]; m.Body != want {
		t.Errorf("summary =\n%s\nwant\n%s", m.Body, want)
	}
	for i, f := range fs {
		if got := e.has(f, triggerNoFix); got != (i < 3) {
			t.Errorf("%s has marker = %v", f.VulnID, got)
		}
	}
}

// What is exploited without a fix keeps the priority of "Patch now" and asks for what can be done, on a library, on
// an own image and when the exploit comes later. A package bundled in an own image may not be used by it: there the
// push asks to check that, not to take the image offline.
func TestPlan_exploitedWithoutFix(t *testing.T) {
	const prefix, check = "Take offline or shield: ", "No fix, check use: "
	for _, trigger := range []string{"kev", "exploit", "compromised"} {
		t.Run(trigger, func(t *testing.T) {
			e := newEnv(t)
			e.library()
			own := e.ownImage("radar")
			e.vuln("CVE-2026-1", "x")
			e.vuln("CVE-2026-2", "x")
			e.libFinding("1.82.0", "CVE-2026-1", store.LevelNow, "", trigger)
			e.ownFinding(own, "CVE-2026-2", store.LevelNow, "", trigger)
			e.run()
			e.wantPushes(2)
			var shield, use int
			for _, m := range e.snd.sent {
				if m.Severity != notify.High || !strings.Contains(strings.ToLower(m.Body), "no fix") {
					t.Errorf("push = %+v", m)
				}
				all := strings.ToLower(m.Title + m.Body)
				switch {
				case strings.HasPrefix(m.Title, prefix+"LiteLLM ") && !strings.Contains(all, "check whether"):
					shield++
				case strings.HasPrefix(m.Title, check+"radar ") && !strings.Contains(all, "offline") &&
					strings.Contains(m.Body, "check whether it is used"):
					use++
				default:
					t.Errorf("push = %+v", m)
				}
			}
			if shield != 1 || use != 1 {
				t.Errorf("%d to shield, %d to check; want one each: %+v", shield, use, e.snd.sent)
			}
		})
	}
	t.Run("later", func(t *testing.T) {
		e := newEnv(t)
		e.library()
		e.vuln("CVE-2026-1", "x")
		e.libFinding("1.82.0", "CVE-2026-1", store.LevelNow, "", "critical")
		e.run()
		e.libFinding("1.82.0", "CVE-2026-1", store.LevelNow, "", "critical", "kev")
		e.run()
		e.run()
		e.wantPushes(2)
		if m := e.snd.sent[1]; !strings.HasPrefix(m.Title, prefix) || m.Severity != notify.High ||
			!strings.HasPrefix(m.Body, "Escalated: exploited in the wild") {
			t.Errorf("push = %+v", m)
		}
	})
}

// oldPush stores what the rule without the fixed-version check left for f: a sent "Patch now" push of its first
// trigger, the others covered by it, no marker.
func (e *env) oldPush(f store.Finding) {
	e.t.Helper()
	ctx := e.t.Context()
	al := &store.Alert{FindingID: f.ID, ProductID: f.ProductID, Dedup: findingDedup(f.ID, f.Triggers[0]), Level: f.Level,
		Title: "Patch now: LiteLLM " + f.Running, Body: "No fixed version known yet", CreatedAt: e.now}
	if _, err := e.st.QueueAlert(ctx, al); err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.MarkAlertSent(ctx, al.ID, e.now); err != nil {
		e.t.Fatal(err)
	}
	for _, t := range f.Triggers[1:] {
		if _, err := e.st.CoverAlert(ctx, &store.Alert{FindingID: f.ID, ProductID: f.ProductID,
			Dedup: findingDedup(f.ID, t), Level: f.Level, Title: fmt.Sprintf(coveredByPush, f.Triggers[0]),
			CreatedAt: e.now}); err != nil {
			e.t.Fatal(err)
		}
	}
}

// yank marks the release v of LiteLLM as yanked.
func (e *env) yank(v string) {
	e.t.Helper()
	if _, err := e.st.PutReleases(e.t.Context(), "litellm", "litellm",
		[]source.Release{{Version: v, Yanked: true}}, e.now); err != nil {
		e.t.Fatal(err)
	}
}

// An exploited finding told with a fix, by a push or by the summary, is pushed once when the fixing release is
// yanked, and once more when there is a fix again. One that is not exploited steps down silently.
func TestPlan_yankedFixPushesShieldOnce(t *testing.T) {
	for _, tc := range []struct {
		name, trigger   string
		baseline, muted bool
		want            int
	}{
		{name: "pushed", trigger: "kev", want: 1},
		{name: "summarised", trigger: "exploit", baseline: true, want: 1},
		{name: "muted", trigger: "kev", muted: true, want: 1},
		{name: "not exploited", trigger: "critical"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.releases("1.82.0", "1.83.7")
			e.vuln("CVE-2026-1", "x")
			if !tc.baseline {
				e.baselined("litellm")
			}
			f := e.finding("litellm", "CVE-2026-1", store.LevelNow, tc.baseline, tc.trigger)
			if tc.baseline {
				e.baselined("litellm")
			}
			e.run()
			e.snd.sent = nil
			if tc.muted {
				e.mute(f.ID, store.LevelNow)
			}

			e.yank("1.83.7")
			e.run()
			if tc.muted {
				e.wantPushes(0)
				if _, err := e.st.ClearMuteGroup(t.Context(), f.ID); err != nil {
					t.Fatal(err)
				}
				e.run()
			}
			e.wantPushes(tc.want)
			e.restart()
			e.run()
			e.wantPushes(tc.want)
			if !e.has(f, triggerNoFix) {
				t.Errorf("rows = %q", dedups(e.allRows(f.ID)))
			}
			if tc.want == 0 {
				return
			}
			if m := e.snd.sent[0]; !strings.HasPrefix(m.Title, "Take offline or shield: LiteLLM 1.82.0") ||
				m.Severity != notify.High || !strings.HasPrefix(m.Body, fixLostLine+"\n") {
				t.Errorf("push = %+v", m)
			}
			e.releases("1.83.8")
			e.run()
			e.run()
			e.wantPushes(2)
			if m := e.snd.sent[1]; !strings.HasPrefix(m.Title, "Patch now: LiteLLM 1.82.0") ||
				!strings.HasPrefix(m.Body, "Stable fix released: "+plain("1.83.8")) {
				t.Errorf("fix push = %+v", m)
			}
			e.yank("1.83.8")
			e.run()
			e.wantPushes(2)
		})
	}
}

// No fix, then a fix, then the fix yanked, then another: each is told, the last one too.
func TestPlan_fixYankedAfterItsFixPush(t *testing.T) {
	e := newEnv(t)
	e.releases("1.82.0")
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "kev")
	for i, step := range []struct {
		do     func()
		prefix string
	}{
		{func() {}, "Take offline or shield: "},
		{func() { e.releases("1.83.7") }, "Patch now: "},
		{func() { e.yank("1.83.7") }, "Take offline or shield: "},
		{func() { e.releases("1.83.8") }, "Patch now: "},
	} {
		step.do()
		e.run()
		e.run()
		e.wantPushes(i + 1)
		if m := e.snd.sent[i]; !strings.HasPrefix(m.Title, step.prefix) {
			t.Errorf("push %d = %+v", i, m)
		}
	}
}

// Two running versions, and two own images: a lost fix is told once per vuln, as the fix that follows.
func TestPlan_fixLostOncePerVuln(t *testing.T) {
	t.Run("siblings", func(t *testing.T) {
		e := newEnv(t)
		e.releases("1.82.0", "1.82.1", "1.83.7")
		e.baselined("litellm")
		e.vuln("CVE-2026-1", "x")
		e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelNow, "kev")
		e.findingOn("litellm", "litellm", "1.82.1", "CVE-2026-1", store.LevelNow, "kev")
		e.run()
		e.wantPushes(1)
		e.yank("1.83.7")
		e.run()
		e.run()
		e.wantPushes(2)
		// A third version joins what the others wait for.
		e.findingOn("litellm", "litellm", "1.81.0", "CVE-2026-1", store.LevelNow, "kev")
		e.run()
		e.wantPushes(2)
		e.releases("1.83.8")
		e.run()
		e.run()
		e.wantPushes(3)
	})
	t.Run("own images", func(t *testing.T) {
		e := newEnv(t)
		a, b := e.ownImage("radar"), e.ownImage("radar-agent")
		e.vuln("GHSA-1", "x")
		save := func(fixedIn string) {
			e.ownFinding(a, "GHSA-1", store.LevelNow, fixedIn, "kev", "critical")
			e.ownFinding(b, "GHSA-1", store.LevelNow, fixedIn, "kev", "critical")
			e.run()
			e.run()
		}
		save("0.23.0")
		e.wantPushes(1)
		save("")
		e.wantPushes(2)
		if m := e.snd.sent[1]; m.Title != "No fix, check use: GHSA-1"+titleSep+"2 images" ||
			!strings.HasPrefix(m.Body, fixLostLine+"\n") ||
			!strings.Contains(m.Body, "Why: exploited in the wild (CISA KEV), critical severity") {
			t.Errorf("push = %+v", m)
		}
		save("0.24.0")
		e.wantPushes(3)
	})
}

// One image loses its fix in the plan another gets a new finding to patch: the push asks to check the use and names
// the image whose fix is gone, whichever of the two sorts first, and its image lines tell the two apart.
func TestPlan_fixLostBesideAPatchableImage(t *testing.T) {
	for _, names := range [][2]string{{"aaa", "bbb"}, {"bbb", "aaa"}} {
		e := newEnv(t)
		lost, fresh := e.ownImage(names[0]), e.ownImage(names[1])
		e.vuln("GHSA-1", "x")
		e.ownFinding(lost, "GHSA-1", store.LevelNow, "0.23.0", "kev")
		e.run()
		e.wantPushes(1)
		f := e.ownFinding(lost, "GHSA-1", store.LevelNow, "", "kev")
		e.ownFinding(fresh, "GHSA-1", store.LevelNow, "0.23.0", "kev")
		e.run()
		e.run()
		e.wantPushes(2)
		m := e.snd.sent[1]
		if m.Title != "No fix, check use: GHSA-1"+titleSep+"2 images" ||
			!strings.HasPrefix(m.Body, fixLostLine+" for "+names[0]+" 1.4.2\n") ||
			!strings.Contains(m.Body, "\n- "+names[0]+" 1.4.2: golang.org/x/net "+plain("v0.20.0")+
				" → no fix yet, check whether it is used\n- "+names[1]+" 1.4.2: golang.org/x/net "+plain("v0.20.0")+
				" → "+plain("0.23.0")+"\n") {
			t.Errorf("push = %q\n%s", m.Title, m.Body)
		}
		if !e.has(f, triggerShield) {
			t.Errorf("rows = %q", dedups(e.allRows(f.ID)))
		}
	}
}

// A library told with a fix whose advisory then names only a pre-release is one to shield, in the pushes too.
func TestPlan_libraryFixTurnsPrerelease(t *testing.T) {
	e := newEnv(t)
	e.library()
	e.vuln("CVE-2026-1", "x")
	for i, step := range []struct{ fixedIn, prefix string }{
		{"", "Take offline or shield: "}, {"1.3.2-rc1", ""}, {"1.3.2", "Patch now: "},
		{"1.4.0-rc1", "Take offline or shield: "}, {"", ""}, {"1.4.0", "Patch now: "},
	} {
		before := len(e.snd.sent)
		e.libFinding("1.82.0", "CVE-2026-1", store.LevelNow, step.fixedIn, "kev")
		e.run()
		e.run()
		got := e.snd.sent[before:]
		if step.prefix == "" && len(got) != 0 ||
			step.prefix != "" && (len(got) != 1 || !strings.HasPrefix(got[0].Title, step.prefix)) {
			t.Errorf("step %d, fixed in %q: %+v, want %q", i, step.fixedIn, got, step.prefix)
		}
	}
}

// Findings of a library the old rule told as "Patch now" for a pre-release: silent, and the real fix is still told.
func TestPlan_oldPrereleaseFindingsStaySilent(t *testing.T) {
	e := newEnv(t)
	e.library()
	e.vuln("CVE-2026-1", "x")
	f := e.libFinding("1.82.0", "CVE-2026-1", store.LevelNow, "1.3.2-rc1", "kev")
	e.oldPush(f)
	e.run()
	e.run()
	e.wantPushes(0)
	if !e.has(f, triggerNoFix) || e.has(f, triggerPatchable) {
		t.Errorf("rows = %q", dedups(e.allRows(f.ID)))
	}
	e.libFinding("1.82.0", "CVE-2026-1", store.LevelNow, "1.3.2", "kev")
	e.run()
	e.wantPushes(1)
}

// The fix push comes also where the version scheme is not known (no such component) and for a Debian package.
func TestPlan_fixAppearsWithoutAKnownScheme(t *testing.T) {
	e := newEnv(t)
	e.library()
	deb := store.Bundled{Component: "deb:openssl", Ecosystem: "Debian:13", Name: "openssl", Version: "3.5.1-1"}
	own := e.ownProduct("radar", deb)
	e.scan(own, "ok", "", "none", "")
	e.baselined(own)
	e.vuln("CVE-2026-1", "x")
	e.vuln("CVE-2026-2", "x")
	if err := e.st.SetComponentBaseline(t.Context(), "litellm", "ghost", e.now); err != nil {
		t.Fatal(err)
	}
	save := func(ghostFix, debFix string) {
		f := &store.Finding{VulnID: "CVE-2026-1", ProductID: "litellm", Component: "ghost", Running: "1.82.0",
			Version: "r7", FixedIn: ghostFix, Verdict: store.VerdictAffected, Level: store.LevelNow,
			Triggers: []string{"critical"}, LastSeen: e.now}
		if _, _, err := e.st.SaveFinding(t.Context(), f); err != nil {
			t.Fatal(err)
		}
		e.ownFindingOn(own, deb.Component, deb.Version, "CVE-2026-2", store.LevelNow, debFix, "critical")
		e.run()
		e.run()
	}
	save("", "")
	e.wantPushes(2)
	save("r8", "3.5.1-1+deb13u1")
	e.wantPushes(4)
	for _, m := range e.snd.sent[2:] {
		if !strings.HasPrefix(m.Title, "Patch now: ") {
			t.Errorf("fix push = %+v", m)
		}
	}
}

// Exploited, but nobody verified that the running version is affected: no call to take anything offline, by push, by
// group or by summary.
func TestPlan_unverifiedIsNotToBeShielded(t *testing.T) {
	e := newEnv(t)
	e.library()
	own := e.ownImage("radar")
	e.vuln("CVE-2026-1", "x")
	e.vuln("CVE-2026-2", "x")
	save := func(e *env, productID, component, running, vulnID string, baseline bool) {
		f := &store.Finding{VulnID: vulnID, ProductID: productID, Component: component, Running: running,
			Version: "1.2.0", Verdict: store.VerdictUnknown, Level: store.LevelNow, Triggers: []string{"kev"},
			Baseline: baseline, LastSeen: e.now}
		if _, _, err := e.st.SaveFinding(t.Context(), f); err != nil {
			t.Fatal(err)
		}
	}
	save(e, "litellm", lib, "1.82.0", "CVE-2026-1", false)
	save(e, own, xnet.Component, ownRunning, "CVE-2026-2", false)
	e.run()
	e.wantPushes(2)
	for _, m := range e.snd.sent {
		if !strings.HasPrefix(m.Title, "No fix yet: ") || strings.Contains(m.Body, "shield") ||
			!strings.Contains(m.Body, "not be verified") && !strings.Contains(m.Body, "not verified") {
			t.Errorf("push = %+v", m)
		}
	}
	e = newEnv(t)
	e.vuln("CVE-2026-3", "x")
	save(e, "php", "php", "8.3.1", "CVE-2026-3", true)
	if err := e.st.SetBaseline(t.Context(), "php", e.now); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.wantPushes(1)
	if m := e.snd.sent[0]; !strings.Contains(m.Body, "1 no fix yet") || strings.Contains(m.Body, "shield") {
		t.Errorf("summary = %+v", m)
	}
}

// A finding that turns exploited in the same plan its fix is lost gets one push.
func TestPlan_fixLostWithFreshExploit(t *testing.T) {
	e := newEnv(t)
	e.releases("1.82.0", "1.83.7")
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "exploit")
	e.run()
	e.yank("1.83.7")
	f := e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "exploit", "kev")
	e.run()
	e.run()
	e.wantPushes(2)
	if !e.has(f, triggerShield) {
		t.Errorf("rows = %q", dedups(e.allRows(f.ID)))
	}
}

// The first plan after the update over exploited findings told before: those without a fix stay silent, also when it
// was lost just then, those with one are marked, and only losing it later pushes.
func TestPlan_oldExploitedFindingsStaySilent(t *testing.T) {
	e := newEnv(t)
	e.library()
	e.vuln("CVE-2026-1", "x")
	e.vuln("CVE-2026-2", "x")
	none := e.libFinding("1.82.0", "CVE-2026-1", store.LevelNow, "", "kev")
	fixed := e.libFinding("1.82.0", "CVE-2026-2", store.LevelNow, "1.3.2", "kev")
	e.oldPush(none)
	e.oldPush(fixed)
	e.run()
	e.run()
	e.wantPushes(0)
	if e.has(none, triggerPatchable) || e.has(none, triggerShield) || !e.has(fixed, triggerPatchable) {
		t.Errorf("rows = %q, %q", dedups(e.allRows(none.ID)), dedups(e.allRows(fixed.ID)))
	}
	e.libFinding("1.82.0", "CVE-2026-2", store.LevelNow, "", "kev")
	e.run()
	e.run()
	e.wantPushes(1)
	if m := e.snd.sent[0]; !strings.HasPrefix(m.Title, "Take offline or shield: ") ||
		!strings.Contains(m.Title, "CVE-2026-2") {
		t.Errorf("push = %+v", m)
	}
}

// The first plan after the update over findings the old rule pushed as "Patch now" or "Patch soon": no push at all,
// a marker each, and the fix push still comes, once.
func TestPlan_libraryToldPatchNowByTheOldRule(t *testing.T) {
	e := newEnv(t)
	e.library()
	const n = 25 // more than one run may send
	var fs []store.Finding
	save := func(i int, fixedIn string) store.Finding {
		lvl, triggers := store.LevelNow, []string{"kev", "critical"}
		if i%2 == 1 {
			lvl, triggers = store.LevelSoon, []string{"high"}
		}
		return e.libFinding("1.82.0", fmt.Sprintf("CVE-2026-%d", i), lvl, fixedIn, triggers...)
	}
	for i := range n {
		e.vuln(fmt.Sprintf("CVE-2026-%d", i), "x")
		f := save(i, "")
		e.oldPush(f)
		fs = append(fs, f)
	}
	before := e.pending()
	e.run()
	e.run()
	e.wantPushes(0)
	if after := e.pending(); len(before) != 0 || len(after) != 0 {
		t.Fatalf("pending = %d before, %d after", len(before), len(after))
	}
	for _, f := range fs {
		rows := e.rows(f.ID)
		i := slices.IndexFunc(rows, func(r store.Alert) bool { return r.Dedup == findingDedup(f.ID, triggerNoFix) })
		if len(rows) != len(f.Triggers)+1 || i < 0 || !rows[i].Covered || rows[i].Body != "" || rows[i].Title != toldNoFix {
			t.Fatalf("rows of %s = %+v", f.VulnID, rows)
		}
	}
	save(0, "1.3.2")
	e.run()
	e.run()
	e.wantPushes(1)
	if m := e.snd.sent[0]; !strings.HasPrefix(m.Title, "Patch now: LiteLLM 1.82.0") ||
		!strings.HasPrefix(m.Body, "Fix released: webp "+plain("1.3.2")) {
		t.Errorf("fix push = %+v", m)
	}
}

// A finding the old rule pushed and the user then muted: silent while muted also when its fix appears, told once the
// mute is lifted.
func TestPlan_oldRuleMutedKeepsItsFixPush(t *testing.T) {
	e := newEnv(t)
	e.library()
	e.vuln("CVE-2026-1", "x")
	f := e.libFinding("1.82.0", "CVE-2026-1", store.LevelNow, "", "critical")
	e.oldPush(f)
	e.mute(f.ID, store.LevelNow)
	e.run()
	e.libFinding("1.82.0", "CVE-2026-1", store.LevelNow, "1.3.2", "critical")
	e.run()
	e.wantPushes(0)
	if _, err := e.st.ClearMuteGroup(t.Context(), f.ID); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.run()
	e.wantPushes(1)
	if m := e.snd.sent[0]; !strings.HasPrefix(m.Body, "Fix released: webp") {
		t.Errorf("fix push = %+v", m)
	}
}

// The marker of a muted finding does not count as telling its level: a rise during the mute still pushes after it.
func TestPlan_markerWhileMutedKeepsTheLevelRise(t *testing.T) {
	e := newEnv(t)
	e.library()
	e.vuln("CVE-2026-1", "x")
	f := e.libFinding("1.82.0", "CVE-2026-1", store.LevelSoon, "", "high")
	e.oldPush(f)
	e.mute(f.ID, store.LevelNow)
	e.libFinding("1.82.0", "CVE-2026-1", store.LevelNow, "", "high", "critical")
	e.run()
	e.wantPushes(0)
	if !e.has(f, triggerNoFix) {
		t.Fatalf("rows = %q", dedups(e.rows(f.ID)))
	}
	if _, err := e.st.ClearMuteGroup(t.Context(), f.ID); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.run()
	e.wantPushes(1)
	if m := e.snd.sent[0]; !strings.HasPrefix(m.Title, "No fix yet: LiteLLM") || m.Severity != notify.High {
		t.Errorf("push = %+v", m)
	}
}

// Two running versions told by the old rule, only one of them without a fix: the marker of that one brings no "fix
// released" push for the other, which was told with its fix.
func TestPlan_oldRuleSiblingWithFixIsNoNews(t *testing.T) {
	e := newEnv(t)
	e.library()
	e.vuln("CVE-2026-1", "x")
	noFix := e.libFinding("1.82.0", "CVE-2026-1", store.LevelNow, "", "critical")
	fixed := e.libFinding("1.81.0", "CVE-2026-1", store.LevelNow, "1.3.2", "critical")
	e.oldPush(noFix)
	e.oldPush(fixed)
	e.run()
	e.run()
	e.wantPushes(0)
	if !e.has(noFix, triggerNoFix) || e.has(fixed, triggerNoFix) || e.has(fixed, triggerFixed) {
		t.Errorf("rows = %q, %q", dedups(e.rows(noFix.ID)), dedups(e.rows(fixed.ID)))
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

// A newer release shipped for another reason is no fix of an older-line finding, nor is its clean version (its check
// leaves out the finding's own vuln). Once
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
