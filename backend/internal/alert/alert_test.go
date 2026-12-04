package alert

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/toolkit/notify"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/watch"
)

// fakeSender records the messages it takes; errs are returned one per call, then nil.
type fakeSender struct {
	calls int
	sent  []notify.Message
	errs  []error
}

func (f *fakeSender) SendMessage(m notify.Message) error {
	f.calls++
	if len(f.errs) > 0 {
		err := f.errs[0]
		f.errs = f.errs[1:]
		if err != nil {
			var se *notify.SendError
			if !errors.As(err, &se) || !se.Partial {
				return err
			}
		}
		f.sent = append(f.sent, m)
		return err
	}
	f.sent = append(f.sent, m)
	return nil
}

type env struct {
	t   *testing.T
	st  *store.Store
	snd *fakeSender
	now time.Time
	a   *Alerter
}

// t0 is the tests' start time.
var t0 = time.Date(2026, 12, 7, 5, 0, 0, 0, time.UTC)

func newEnv(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "radar.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	wl := watch.Watchlist{Products: []watch.Product{
		{ID: "litellm", Name: "LiteLLM", Kind: watch.KindPyPI, Package: "litellm", Running: []string{"1.82.0"}},
		{ID: "php", Name: "PHP", Kind: watch.KindPHP, Running: []string{"8.3.1"}},
	}}
	if err := st.SyncWatchlist(t.Context(), wl, t0); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, st: st, snd: &fakeSender{}, now: t0}
	e.a = New(Options{Store: st, Sender: e.snd, PublicURL: "https://radar.example.org", Secret: []byte("k"),
		Now: func() time.Time { return e.now }})
	return e
}

// baselined sets the product's baseline and lets its (empty) summary go out.
func (e *env) baselined(productID string) {
	e.t.Helper()
	if err := e.st.SetBaseline(e.t.Context(), productID, e.now); err != nil {
		e.t.Fatal(err)
	}
	e.run()
	e.snd.sent, e.snd.calls = nil, 0
}

func (e *env) run() {
	e.t.Helper()
	if err := e.a.Run(e.t.Context()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) vuln(id, summary string) {
	e.t.Helper()
	if _, _, err := e.st.UpsertAdvisory(e.t.Context(), source.Advisory{Source: "osv", ID: id, Summary: summary,
		Severity: source.SeverityCritical}, e.now); err != nil {
		e.t.Fatal(err)
	}
}

// finding saves (or updates) a finding of vuln on product's running version.
func (e *env) finding(productID, vulnID, lvl string, baseline bool, triggers ...string) store.Finding {
	e.t.Helper()
	f := &store.Finding{VulnID: vulnID, ProductID: productID, Component: productID, Running: "1.82.0",
		Version: "1.82.0", Verdict: store.VerdictAffected, FixedIn: "1.83.7", Level: lvl, Triggers: triggers,
		Baseline: baseline, LastSeen: e.now}
	if _, _, err := e.st.SaveFinding(e.t.Context(), f); err != nil {
		e.t.Fatal(err)
	}
	return *f
}

func (e *env) rows(findingID int64) []store.Alert {
	e.t.Helper()
	rows, err := e.st.AlertsFor(e.t.Context(), findingID)
	if err != nil {
		e.t.Fatal(err)
	}
	return rows
}

func (e *env) activity(kind string) []store.Activity {
	e.t.Helper()
	all, err := e.st.RecentActivity(e.t.Context(), 1000)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []store.Activity
	for _, a := range all {
		if a.Kind == kind {
			out = append(out, a)
		}
	}
	return out
}

func (e *env) pending() []store.Alert {
	e.t.Helper()
	p, err := e.st.PendingAlerts(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

func (e *env) wantPushes(n int) {
	e.t.Helper()
	if len(e.snd.sent) != n {
		titles := make([]string, 0, len(e.snd.sent))
		for _, m := range e.snd.sent {
			titles = append(titles, m.Title)
		}
		e.t.Fatalf("pushes = %d %q, want %d", len(e.snd.sent), titles, n)
	}
}

func dedups(rows []store.Alert) []string {
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.Dedup)
	}
	slices.Sort(out)
	return out
}

func TestPlan_baselineSummaryOnceAndNoFindingPushes(t *testing.T) {
	e := newEnv(t)
	e.vuln("CVE-2026-1", "SQL injection")
	e.vuln("CVE-2026-2", "XSS")
	e.vuln("CVE-2026-3", "Info leak")
	f1 := e.finding("litellm", "CVE-2026-1", store.LevelNow, true, "kev", "critical")
	e.finding("litellm", "CVE-2026-2", store.LevelSoon, true, "high")
	e.finding("litellm", "CVE-2026-3", store.LevelWatch, true)

	e.run()
	e.wantPushes(0) // first ingest still running

	if err := e.st.SetBaseline(t.Context(), "litellm", e.now); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.run()
	e.wantPushes(1)
	m := e.snd.sent[0]
	if m.Title != "Radar watches LiteLLM" || m.Severity != notify.Normal {
		t.Errorf("summary = %+v", m)
	}
	for _, want := range []string{"1 now, 1 soon, 1 watch", "CVE-2026-1", "SQL injection"} {
		if !strings.Contains(m.Body, want) {
			t.Errorf("summary body %q lacks %q", m.Body, want)
		}
	}
	rows := e.rows(f1.ID)
	if got := dedups(rows); !slices.Equal(got, []string{fmt.Sprintf("f%d:critical", f1.ID),
		fmt.Sprintf("f%d:kev", f1.ID)}) {
		t.Errorf("rows = %q", got)
	}
	for _, r := range rows {
		if r.SentAt == nil || r.Title != coveredByBaseline {
			t.Errorf("row %+v is not covered by the baseline", r)
		}
	}
	// A new reason after the baseline pushes.
	e.finding("litellm", "CVE-2026-1", store.LevelNow, true, "kev", "exploit", "critical")
	e.run()
	e.wantPushes(2)
	if !strings.HasPrefix(e.snd.sent[1].Body, "Escalated: public exploit available") {
		t.Errorf("body = %q", e.snd.sent[1].Body)
	}
}

func TestPlan_watchNeverPushes(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	e.finding("litellm", "CVE-2026-1", store.LevelWatch, false)
	e.run()
	e.wantPushes(0)
}

func TestPlan_triggers(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "SQL injection")
	f := e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "kev", "critical", "epss")
	e.run()
	e.wantPushes(1)
	if m := e.snd.sent[0]; m.Severity != notify.High || !strings.HasPrefix(m.Title, "Patch now: LiteLLM 1.82.0") ||
		strings.Contains(m.Body, "Escalated") {
		t.Errorf("push = %+v", m)
	}
	rows := e.rows(f.ID)
	if len(rows) != 3 {
		t.Fatalf("rows = %q, want 3", dedups(rows))
	}
	for _, r := range rows {
		if r.SentAt == nil {
			t.Errorf("row %s not sent", r.Dedup)
		}
		if r.Dedup == fmt.Sprintf("f%d:kev", f.ID) && r.Body == "" {
			t.Error("the push is not the kev row")
		}
	}

	e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "kev", "exploit", "critical", "epss")
	e.run()
	e.wantPushes(2)
	if !strings.HasPrefix(e.snd.sent[1].Body, "Escalated: public exploit available\n") {
		t.Errorf("escalation body = %q", e.snd.sent[1].Body)
	}

	// epss on a finding already pushed at its level: a row, no push.
	e.vuln("CVE-2026-2", "y")
	g := e.finding("litellm", "CVE-2026-2", store.LevelNow, false, "critical")
	e.run()
	e.wantPushes(3)
	e.finding("litellm", "CVE-2026-2", store.LevelNow, false, "critical", "epss")
	e.run()
	e.run()
	e.wantPushes(3)
	rows = e.rows(g.ID)
	if len(rows) != 2 || rows[1].Title != coveredByEarlier || rows[1].SentAt == nil {
		t.Errorf("rows = %+v", rows)
	}
}

func TestPlan_levelRiseAndMute(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	f := e.finding("litellm", "CVE-2026-1", store.LevelSoon, false, "high")
	e.run()
	e.wantPushes(1)
	if m := e.snd.sent[0]; m.Severity != notify.Normal || !strings.HasPrefix(m.Title, "Patch soon: ") {
		t.Errorf("push = %+v", m)
	}
	if err := e.st.SetMute(t.Context(), store.Mute{FindingID: f.ID, MutedAt: e.now, Level: store.LevelSoon}); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.wantPushes(1)

	// Escalation soon → now clears the mute and pushes.
	e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "critical", "high")
	e.run()
	e.wantPushes(2)
	if !strings.HasPrefix(e.snd.sent[1].Body, "Escalated: critical severity") {
		t.Errorf("body = %q", e.snd.sent[1].Body)
	}
	if _, muted, err := e.st.Mute(t.Context(), f.ID); err != nil || muted {
		t.Errorf("mute kept: %v %v", muted, err)
	}
	if acts := e.activity("unmuted"); len(acts) != 1 || !strings.Contains(acts[0].Text, "escalated") {
		t.Errorf("unmuted activity = %+v", acts)
	}

	// Muted at now: a strong new trigger pushes once and clears the mute.
	if err := e.st.SetMute(t.Context(), store.Mute{FindingID: f.ID, MutedAt: e.now, Level: store.LevelNow}); err != nil {
		t.Fatal(err)
	}
	e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "kev", "critical", "high")
	e.run()
	e.wantPushes(3)
	if _, muted, err := e.st.Mute(t.Context(), f.ID); err != nil || muted {
		t.Errorf("mute kept: %v %v", muted, err)
	}
	if acts := e.activity("unmuted"); len(acts) != 2 {
		t.Errorf("unmuted activity = %+v", acts)
	}
}

func TestPlan_strongTriggerLiftsMuteAtNow(t *testing.T) {
	// mutedAtNow returns an env with one finding pushed at now with trigger critical and muted at now.
	mutedAtNow := func(t *testing.T, triggers ...string) (*env, store.Finding) {
		e := newEnv(t)
		e.baselined("litellm")
		e.vuln("CVE-2026-1", "x")
		f := e.finding("litellm", "CVE-2026-1", store.LevelNow, false, triggers...)
		e.run()
		e.wantPushes(1)
		if err := e.st.SetMute(t.Context(), store.Mute{FindingID: f.ID, MutedAt: e.now, Level: store.LevelNow}); err != nil {
			t.Fatal(err)
		}
		return e, f
	}
	wantMuted := func(t *testing.T, e *env, f store.Finding, want bool) {
		t.Helper()
		if _, muted, err := e.st.Mute(t.Context(), f.ID); err != nil || muted != want {
			t.Errorf("muted = %v (%v), want %v", muted, err, want)
		}
	}

	t.Run("kev arrives", func(t *testing.T) {
		e, f := mutedAtNow(t, "critical")
		e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "kev", "critical")
		e.run()
		e.wantPushes(2)
		if b := e.snd.sent[1].Body; !strings.HasPrefix(b, "Now exploited: exploited in the wild (CISA KEV)\n") {
			t.Errorf("body = %q", b)
		}
		wantMuted(t, e, f, false)
		acts := e.activity("unmuted")
		if len(acts) != 1 || acts[0].Text != "CVE-2026-1 on litellm 1.82.0 gained kev: unmuted" {
			t.Errorf("unmuted activity = %+v", acts)
		}
		e.run()
		e.wantPushes(2)
	})

	t.Run("kev and exploit arrive together", func(t *testing.T) {
		e, f := mutedAtNow(t, "critical")
		e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "exploit", "kev", "critical", "epss")
		e.run()
		e.wantPushes(2)
		if b := e.snd.sent[1].Body; !strings.HasPrefix(b,
			"Now exploited: exploited in the wild (CISA KEV), public exploit available\n") {
			t.Errorf("body = %q", b)
		}
		wantMuted(t, e, f, false)
		if acts := e.activity("unmuted"); len(acts) != 1 || !strings.Contains(acts[0].Text, "gained kev, exploit") {
			t.Errorf("unmuted activity = %+v", acts)
		}
		e.run()
		e.wantPushes(2)
	})

	t.Run("only epss arrives", func(t *testing.T) {
		e, f := mutedAtNow(t, "critical")
		e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "critical", "epss")
		e.run()
		e.wantPushes(1)
		wantMuted(t, e, f, true)
		if acts := e.activity("unmuted"); len(acts) != 0 {
			t.Errorf("unmuted activity = %+v", acts)
		}
	})

	t.Run("kev alerted before the mute", func(t *testing.T) {
		e, f := mutedAtNow(t, "kev", "critical")
		e.run()
		e.wantPushes(1)
		wantMuted(t, e, f, true)
		if acts := e.activity("unmuted"); len(acts) != 0 {
			t.Errorf("unmuted activity = %+v", acts)
		}
	})
}

func TestPlan_levelRiseWithoutMute(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	e.finding("litellm", "CVE-2026-1", store.LevelSoon, false, "high")
	e.run()
	e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "critical", "high")
	e.run()
	e.wantPushes(2)
}

func TestSend_resolvedBeforeSending(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	f := e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "kev")
	e.snd.errs = []error{errors.New("down")}
	e.run()
	e.wantPushes(0)
	if err := e.st.ResolveFinding(t.Context(), f.ID, e.now); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.wantPushes(0)
	if e.snd.calls != 1 {
		t.Errorf("calls = %d, want 1", e.snd.calls)
	}
	rows := e.rows(f.ID)
	if len(rows) != 1 || rows[0].GaveUpAt == nil || rows[0].LastError != resolvedText {
		t.Errorf("rows = %+v", rows)
	}
	if acts := e.activity("alert-failed"); len(acts) != 0 {
		t.Errorf("alert-failed = %+v", acts)
	}
}

// queue puts n plain alerts in the queue.
func (e *env) queue(n int, lvl string) {
	e.t.Helper()
	for i := range n {
		if _, err := e.st.QueueAlert(e.t.Context(), &store.Alert{Dedup: fmt.Sprintf("test:%d", i), Level: lvl,
			Title: fmt.Sprintf("alert %d", i), Body: "b", CreatedAt: e.now}); err != nil {
			e.t.Fatal(err)
		}
	}
}

func TestSend_retryThenSuccess(t *testing.T) {
	e := newEnv(t)
	e.queue(1, store.LevelNow)
	e.snd.errs = []error{errors.New("channel 1 (ntfy): timeout")}
	e.run()
	e.wantPushes(0)
	if p := e.pending(); len(p) != 1 || p[0].Attempts != 1 || p[0].LastError != "channel 1 (ntfy): timeout" {
		t.Fatalf("pending = %+v", p)
	}
	e.run() // the next pass comes before the first retry is due
	e.wantPushes(0)
	e.now = e.now.Add(5 * time.Minute)
	e.run()
	e.wantPushes(1)
	if e.snd.sent[0].Severity != notify.High {
		t.Errorf("severity = %q", e.snd.sent[0].Severity)
	}
	if len(e.pending()) != 0 || len(e.activity("alert-sent")) != 1 {
		t.Error("not recorded as sent")
	}
}

// The passes of a short outage do not use the retries up: they are spaced 5, 15, 60, 180 minutes, then 6 hours, and
// the alert goes out once the channel is back.
func TestSend_shortOutageDoesNotLoseThePush(t *testing.T) {
	e := newEnv(t)
	e.queue(1, store.LevelNow)
	start := e.now
	for range 10 { // ten passes within three minutes, the channel down
		e.snd.errs = []error{errors.New("down")}
		e.run()
		e.now = e.now.Add(20 * time.Second)
	}
	if e.snd.calls != 1 {
		t.Fatalf("calls during the outage = %d, want 1", e.snd.calls)
	}
	e.snd.errs = nil
	e.now = start.Add(5 * time.Minute)
	e.run()
	e.wantPushes(1)
	if acts := e.activity("alert-failed"); len(acts) != 0 {
		t.Errorf("alert-failed = %+v", acts)
	}
}

func TestRetryAfter(t *testing.T) {
	for n, want := range map[int]time.Duration{1: 5 * time.Minute, 2: 15 * time.Minute, 3: time.Hour,
		4: 3 * time.Hour, 5: 6 * time.Hour, 9: 6 * time.Hour} {
		if got := retryAfter(n); got != want {
			t.Errorf("retryAfter(%d) = %v, want %v", n, got, want)
		}
	}
}

// A channel that stays down: the alert is tried on the backoff and given up 72 hours after it was queued, with one
// alert-failed activity.
func TestSend_givesUpByAge(t *testing.T) {
	e := newEnv(t)
	e.queue(1, store.LevelSoon)
	start := e.now
	for e.now.Before(start.Add(80 * time.Hour)) {
		e.snd.errs = []error{errors.New("down")}
		e.run()
		e.now = e.now.Add(15 * time.Minute)
	}
	// Attempts at 0, 5m, 20m, 80m, 260m, then every 6h until 72h: 5 + 12 = 17 at most.
	if e.snd.calls < 10 || e.snd.calls > 17 {
		t.Errorf("calls = %d", e.snd.calls)
	}
	if acts := e.activity("alert-failed"); len(acts) != 1 || !strings.Contains(acts[0].Text, "alert 0") ||
		!strings.Contains(acts[0].Text, "72 hours") {
		t.Errorf("alert-failed = %+v", acts)
	}
	if len(e.pending()) != 0 {
		t.Error("alert still pending after 72 hours")
	}
}

func TestSend_partialCountsAsSent(t *testing.T) {
	e := newEnv(t)
	e.queue(1, store.LevelSoon)
	e.snd.errs = []error{&notify.SendError{Failed: []string{"channel 2 (smtp)"}, Partial: true,
		Err: errors.New("channel 2 (smtp): refused")}}
	e.run()
	e.run()
	if e.snd.calls != 1 || len(e.pending()) != 0 {
		t.Errorf("calls = %d, pending = %d", e.snd.calls, len(e.pending()))
	}
}

func TestSend_capPerRun(t *testing.T) {
	e := newEnv(t)
	e.queue(MaxSends+5, store.LevelSoon)
	e.run()
	e.wantPushes(MaxSends)
	e.run()
	e.wantPushes(MaxSends + 5)
}

func TestSend_failingOneDoesNotHoldUpNext(t *testing.T) {
	e := newEnv(t)
	e.queue(2, store.LevelSoon)
	e.snd.errs = []error{errors.New("down")}
	e.run()
	e.wantPushes(1)
	if e.snd.sent[0].Title != "alert 1" {
		t.Errorf("sent %q", e.snd.sent[0].Title)
	}
}

func TestSend_withoutSenderKeepsAlerts(t *testing.T) {
	e := newEnv(t)
	e.a = New(Options{Store: e.st, Now: func() time.Time { return e.now }})
	e.queue(1, store.LevelNow)
	e.run()
	if len(e.pending()) != 1 {
		t.Error("alert left the queue without a sender")
	}
	if err := e.a.Test(t.Context()); err == nil {
		t.Error("Test without a sender succeeded")
	}
}

// Without a channel the planned alerts are stored as covered: a channel configured later sends no backlog, and an
// older backlog is dropped after 72 hours.
func TestPlan_withoutChannelNoBacklog(t *testing.T) {
	e := newEnv(t)
	e.a = New(Options{Store: e.st, Now: func() time.Time { return e.now }})
	e.queue(1, store.LevelNow) // queued before: an old backlog
	e.vuln("CVE-2026-1", "x")
	e.finding("litellm", "CVE-2026-1", store.LevelNow, true, "kev")
	if err := e.st.SetBaseline(t.Context(), "litellm", e.now); err != nil {
		t.Fatal(err)
	}
	e.vuln("CVE-2026-2", "y")
	f := e.finding("litellm", "CVE-2026-2", store.LevelNow, false, "kev")
	e.run()
	if p := e.pending(); len(p) != 1 || p[0].Dedup != "test:0" {
		t.Fatalf("pending without a channel = %+v, want only the old backlog", p)
	}
	if rows := e.rows(f.ID); len(rows) != 1 || !rows[0].Covered {
		t.Errorf("finding rows = %+v, want the push stored as covered", rows)
	}
	// A channel arrives three days later: nothing old goes out.
	e.a = New(Options{Store: e.st, Sender: e.snd, Now: func() time.Time { return e.now }})
	e.now = e.now.Add(MaxAge)
	e.run()
	e.wantPushes(0)
	if len(e.pending()) != 0 || len(e.activity("alert-failed")) != 1 {
		t.Errorf("pending %d, alert-failed %d", len(e.pending()), len(e.activity("alert-failed")))
	}
}

// A muted finding whose level rises pushes once although each of its triggers was told before.
func TestPlan_escalationAboveMutePushesOnce(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	f := e.finding("litellm", "CVE-2026-1", store.LevelSoon, false, "kev")
	e.run()
	e.wantPushes(1)
	mutedAt := e.now
	if err := e.st.SetMute(t.Context(), store.Mute{FindingID: f.ID, MutedAt: mutedAt, Level: store.LevelSoon}); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(10 * time.Minute)
	e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "kev") // level up, no new trigger
	e.run()
	e.run()
	e.wantPushes(2)
	if !strings.HasPrefix(e.snd.sent[1].Body, "Escalated") {
		t.Errorf("escalation body = %q", e.snd.sent[1].Body)
	}
	if _, muted, _ := e.st.Mute(t.Context(), f.ID); muted {
		t.Error("still muted after the escalation")
	}
	want := fmt.Sprintf("f%d:escalated:now:%d", f.ID, mutedAt.Unix())
	if !slices.Contains(dedups(e.rows(f.ID)), want) {
		t.Errorf("rows = %q, want %s", dedups(e.rows(f.ID)), want)
	}
	if len(e.activity("unmuted")) != 1 {
		t.Errorf("unmuted activity = %+v", e.activity("unmuted"))
	}
}

func TestSend_cancelled(t *testing.T) {
	e := newEnv(t)
	e.queue(1, store.LevelNow)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := e.a.Send(ctx); err == nil {
		t.Error("Send on a cancelled context succeeded")
	}
	e.wantPushes(0)
}

func TestTest(t *testing.T) {
	e := newEnv(t)
	if err := e.a.Test(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.wantPushes(1)
	if m := e.snd.sent[0]; m.Severity != notify.Low || !strings.Contains(m.Body, "Radar") {
		t.Errorf("test message = %+v", m)
	}
	e.snd.errs = []error{errors.New("down")}
	if err := e.a.Test(t.Context()); err == nil {
		t.Error("a failed test reported success")
	}
}

func TestRun_storeClosed(t *testing.T) {
	e := newEnv(t)
	_ = e.st.Close()
	err := e.a.Run(t.Context())
	if err == nil || !strings.Contains(err.Error(), "plan alerts") || !strings.Contains(err.Error(), "send alerts") {
		t.Errorf("Run = %v", err)
	}
}

func TestNew_defaults(t *testing.T) {
	a := New(Options{})
	if a.o.Now == nil || a.o.Log == nil {
		t.Error("defaults not set")
	}
}

func TestPlan_baselineSummaryAgainAfterRemoveAndReAdd(t *testing.T) {
	e := newEnv(t)
	e.vuln("CVE-2026-1", "x")
	e.finding("litellm", "CVE-2026-1", store.LevelNow, true, "kev")
	e.baselined("litellm")

	php := watch.Product{ID: "php", Name: "PHP", Kind: watch.KindPHP, Running: []string{"8.3.1"}}
	if err := e.st.SyncWatchlist(t.Context(), watch.Watchlist{Products: []watch.Product{php}}, e.now); err != nil {
		t.Fatal(err)
	}
	lite := watch.Product{ID: "litellm", Name: "LiteLLM", Kind: watch.KindPyPI, Package: "litellm",
		Running: []string{"1.82.0"}}
	e.now = e.now.Add(time.Hour)
	if err := e.st.SyncWatchlist(t.Context(), watch.Watchlist{Products: []watch.Product{lite, php}}, e.now); err != nil {
		t.Fatal(err)
	}
	f := e.finding("litellm", "CVE-2026-1", store.LevelNow, true, "kev")
	e.run()
	e.wantPushes(0)
	if err := e.st.SetBaseline(t.Context(), "litellm", e.now); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.wantPushes(1)
	if e.snd.sent[0].Title != "Radar watches LiteLLM" {
		t.Errorf("push = %+v, want the summary", e.snd.sent[0])
	}
	if rows := e.rows(f.ID); len(rows) != 1 || !rows[0].Covered {
		t.Errorf("rows = %+v, want the trigger covered", rows)
	}
}

func TestPlan_reopenedFindingAlertsAgain(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	f := e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "kev")
	e.run()
	e.wantPushes(1)
	if err := e.st.SetMute(t.Context(), store.Mute{FindingID: f.ID, MutedAt: e.now, Level: store.LevelNow}); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(10 * time.Minute)
	if err := e.st.ResolveFinding(t.Context(), f.ID, e.now); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(10 * time.Minute)
	e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "kev")
	e.run()
	e.wantPushes(2)
	if strings.HasPrefix(e.snd.sent[1].Body, "Escalated") {
		t.Errorf("re-open push = %q, want a first push", e.snd.sent[1].Body)
	}
}

func TestComponentMessage(t *testing.T) {
	title, body := componentMessage(store.Product{Name: "WordPress"}, "elementor", levelCounts{now: 1},
		[]listedFinding{{finding: store.Finding{VulnID: "CVE-2026-7"}, summary: "XSS"}})
	if title != "Radar watches elementor on WordPress" || !strings.Contains(body, "1 now, 0 soon, 0 watch") ||
		!strings.Contains(body, "- CVE-2026-7 XSS") {
		t.Errorf("message = %q, %q", title, body)
	}
}

// findingOn saves (or updates) a finding of vuln on a component of product at a running version.
func (e *env) findingOn(productID, component, running, vulnID, lvl string, triggers ...string) store.Finding {
	e.t.Helper()
	f := &store.Finding{VulnID: vulnID, ProductID: productID, Component: component, Running: running,
		Version: running, Verdict: store.VerdictAffected, FixedIn: "1.83.7", Level: lvl, Triggers: triggers,
		LastSeen: e.now}
	if _, _, err := e.st.SaveFinding(e.t.Context(), f); err != nil {
		e.t.Fatal(err)
	}
	return *f
}

func (e *env) mute(findingID int64, lvl string) {
	e.t.Helper()
	if err := e.st.SetMute(e.t.Context(), store.Mute{FindingID: findingID, MutedAt: e.now, Level: lvl}); err != nil {
		e.t.Fatal(err)
	}
}

func TestPlan_siblingAlreadyToldDoesNotPushAgain(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelNow, "kev", "critical")
	e.run()
	e.wantPushes(1)
	b := e.findingOn("litellm", "litellm", "1.83.0", "CVE-2026-1", store.LevelNow, "kev", "critical")
	e.run()
	e.run()
	e.wantPushes(1)
	rows := e.rows(b.ID)
	if got := dedups(rows); !slices.Equal(got, []string{fmt.Sprintf("f%d:critical", b.ID),
		fmt.Sprintf("f%d:kev", b.ID)}) {
		t.Fatalf("rows = %q", got)
	}
	for _, r := range rows {
		if r.Title != coveredBySibling || r.SentAt == nil {
			t.Errorf("row %+v is not covered by the sibling", r)
		}
	}
}

func TestPlan_siblingStrongNewTriggerPushes(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelNow, "critical")
	e.run()
	e.wantPushes(1)
	b := e.findingOn("litellm", "litellm", "1.83.0", "CVE-2026-1", store.LevelNow, "kev", "critical")
	e.run()
	e.wantPushes(2)
	if body := e.snd.sent[1].Body; !strings.Contains(body, "CISA KEV") || !strings.Contains(body, "1․83․0") {
		t.Errorf("body = %q", body)
	}
	want := []string{fmt.Sprintf("f%d:critical", b.ID), fmt.Sprintf("f%d:kev", b.ID)}
	if got := dedups(e.rows(b.ID)); !slices.Equal(got, want) {
		t.Errorf("rows = %q, want %q", got, want)
	}
}

func TestPlan_siblingWeakNewTriggerAtToldLevel(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelNow, "critical")
	e.run()
	b := e.findingOn("litellm", "litellm", "1.83.0", "CVE-2026-1", store.LevelNow, "critical", "epss")
	e.run()
	e.wantPushes(1)
	for _, r := range e.rows(b.ID) {
		if r.Dedup == fmt.Sprintf("f%d:epss", b.ID) && r.Title != coveredByEarlier {
			t.Errorf("epss row = %+v", r)
		}
	}
}

func TestPlan_siblingLevelAboveToldPushes(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelSoon, "high")
	e.run()
	e.wantPushes(1)
	e.findingOn("litellm", "litellm", "1.83.0", "CVE-2026-1", store.LevelNow, "critical", "high")
	e.run()
	e.wantPushes(2)
	if m := e.snd.sent[1]; m.Severity != notify.High {
		t.Errorf("push = %+v", m)
	}
}

func TestPlan_siblingMute(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	a := e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelSoon, "high")
	e.run()
	e.wantPushes(1)
	e.mute(a.ID, store.LevelSoon)
	b := e.findingOn("litellm", "litellm", "1.83.0", "CVE-2026-1", store.LevelSoon, "high", "epss")
	e.run()
	e.wantPushes(1)
	if len(e.pending()) != 0 || len(e.rows(b.ID)) != 0 {
		t.Errorf("pending = %+v, rows = %+v", e.pending(), e.rows(b.ID))
	}
	e.wantMute(b.ID, a.ID)
	// B rises above its copied mute: it escalates on its own.
	e.findingOn("litellm", "litellm", "1.83.0", "CVE-2026-1", store.LevelNow, "kev", "high", "epss")
	e.run()
	e.wantPushes(2)
	if !strings.HasPrefix(e.snd.sent[1].Body, "Escalated") {
		t.Errorf("body = %q", e.snd.sent[1].Body)
	}
	if _, muted, _ := e.st.Mute(t.Context(), a.ID); muted {
		t.Error("the sibling's mute was kept: the escalation lifts the group's mute")
	}
	if _, muted, _ := e.st.Mute(t.Context(), b.ID); muted {
		t.Error("B still muted after its escalation")
	}
}

// wantMute asserts that finding id carries a mute equal to finding from's.
func (e *env) wantMute(id, from int64) {
	e.t.Helper()
	want, ok, err := e.st.Mute(e.t.Context(), from)
	if err != nil || !ok {
		e.t.Fatalf("mute of %d: %v %v", from, ok, err)
	}
	got, ok, err := e.st.Mute(e.t.Context(), id)
	if err != nil || !ok {
		e.t.Fatalf("finding %d not muted: %v", id, err)
	}
	if got.Level != want.Level || !got.MutedAt.Equal(want.MutedAt) || got.Note != want.Note {
		e.t.Errorf("mute = %+v, want %+v", got, want)
	}
}

func TestPlan_siblingMutedAtNowSilencesNow(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	a := e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelNow, "critical")
	e.run()
	e.mute(a.ID, store.LevelNow)
	b := e.findingOn("litellm", "litellm", "1.83.0", "CVE-2026-1", store.LevelNow, "kev", "critical")
	e.run()
	e.wantPushes(1)
	if len(e.rows(b.ID)) != 0 {
		t.Errorf("rows = %+v", e.rows(b.ID))
	}
	e.wantMute(b.ID, a.ID)
}

// findingSeen saves a new finding at a running version with the given first_seen, which steers the plan's order.
func (e *env) findingSeen(running, lvl string, firstSeen time.Time, triggers ...string) store.Finding {
	e.t.Helper()
	f := &store.Finding{VulnID: "CVE-2026-1", ProductID: "litellm", Component: "litellm", Running: running,
		Version: running, Verdict: store.VerdictAffected, FixedIn: "1.83.7", Level: lvl, Triggers: triggers,
		FirstSeen: firstSeen, LastSeen: e.now}
	if _, _, err := e.st.SaveFinding(e.t.Context(), f); err != nil {
		e.t.Fatal(err)
	}
	return *f
}

// A mute copied from a sibling outlives the sibling's version.
func TestPlan_siblingMuteSurvivesUpgrade(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	a := e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelSoon, "high")
	e.run()
	e.wantPushes(1)
	if err := e.st.SetMute(t.Context(), store.Mute{FindingID: a.ID, MutedAt: e.now, Level: store.LevelSoon,
		Note: "later"}); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(time.Minute)
	b := e.findingOn("litellm", "litellm", "1.83.0", "CVE-2026-1", store.LevelSoon, "high")
	e.run()
	e.wantMute(b.ID, a.ID)
	if err := e.st.ResolveFinding(t.Context(), a.ID, e.now); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.run()
	e.wantPushes(1)
	e.findingOn("litellm", "litellm", "1.83.0", "CVE-2026-1", store.LevelNow, "critical", "high")
	e.run()
	e.run()
	e.wantPushes(2)
	if !strings.HasPrefix(e.snd.sent[1].Body, "Escalated") {
		t.Errorf("body = %q", e.snd.sent[1].Body)
	}
}

// A vuln muted at soon on two running versions rises to now on both in one plan: one push, whichever version the
// plan reaches first, and both mutes are cleared.
func TestPlan_siblingsEscalateOnce(t *testing.T) {
	for _, bFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("bFirst=%v", bFirst), func(t *testing.T) {
			e := newEnv(t)
			e.baselined("litellm")
			e.vuln("CVE-2026-1", "x")
			seenB := e.now.Add(time.Hour) // newer first_seen is planned first
			if !bFirst {
				seenB = e.now.Add(-time.Hour)
			}
			a := e.findingSeen("1.82.0", store.LevelSoon, e.now, "high")
			e.run()
			e.wantPushes(1)
			e.mute(a.ID, store.LevelSoon)
			b := e.findingSeen("1.83.0", store.LevelSoon, seenB, "high")
			e.run()
			e.wantMute(b.ID, a.ID)
			e.now = e.now.Add(time.Minute)
			e.findingSeen("1.82.0", store.LevelNow, e.now, "critical", "high")
			e.findingSeen("1.83.0", store.LevelNow, e.now, "critical", "high")
			e.run()
			e.run()
			e.wantPushes(2)
			for _, id := range []int64{a.ID, b.ID} {
				if _, muted, _ := e.st.Mute(t.Context(), id); muted {
					t.Errorf("finding %d still muted", id)
				}
			}
			if n := len(e.activity("unmuted")); n != 1 { // one mute for the group, lifted once
				t.Errorf("unmuted activities = %d, want 1", n)
			}
		})
	}
}

// A vuln muted at now on two running versions gains kev on both in one plan: the group's mute is lifted with one
// "Now exploited" push, whichever version the plan reaches first, and both mutes are cleared.
func TestPlan_siblingsGainKevOnce(t *testing.T) {
	for _, bFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("bFirst=%v", bFirst), func(t *testing.T) {
			e := newEnv(t)
			e.baselined("litellm")
			e.vuln("CVE-2026-1", "x")
			seenB := e.now.Add(time.Hour) // newer first_seen is planned first
			if !bFirst {
				seenB = e.now.Add(-time.Hour)
			}
			a := e.findingSeen("1.82.0", store.LevelNow, e.now, "critical")
			e.run()
			e.wantPushes(1)
			e.mute(a.ID, store.LevelNow)
			b := e.findingSeen("1.83.0", store.LevelNow, seenB, "critical")
			e.run()
			e.wantMute(b.ID, a.ID)
			e.now = e.now.Add(time.Minute)
			e.findingSeen("1.82.0", store.LevelNow, e.now, "kev", "critical")
			e.findingSeen("1.83.0", store.LevelNow, e.now, "kev", "critical")
			e.run()
			e.run()
			e.wantPushes(2)
			if body := e.snd.sent[1].Body; !strings.HasPrefix(body, "Now exploited: ") {
				t.Errorf("body = %q", body)
			}
			for _, id := range []int64{a.ID, b.ID} {
				if _, muted, _ := e.st.Mute(t.Context(), id); muted {
					t.Errorf("finding %d still muted", id)
				}
			}
			if n := len(e.activity("unmuted")); n != 1 { // one mute for the group, lifted once
				t.Errorf("unmuted activities = %d, want 1", n)
			}
		})
	}
}

// Unmuted, a rise on two running versions without a new strong trigger pushes once.
func TestPlan_siblingsRiseOnce(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelSoon, "high")
	e.run()
	b := e.findingOn("litellm", "litellm", "1.83.0", "CVE-2026-1", store.LevelSoon, "high")
	e.run()
	if rows := e.rows(b.ID); len(rows) != 1 || rows[0].Title != coveredBySibling {
		t.Fatalf("rows = %+v", rows)
	}
	e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelNow, "critical", "high", "epss")
	e.findingOn("litellm", "litellm", "1.83.0", "CVE-2026-1", store.LevelNow, "critical", "high", "epss")
	e.run()
	e.run()
	e.wantPushes(2)
}

// A pending alert whose finding resolved still goes out while another running version has the vuln open.
func TestSend_resolvedWithOpenSiblingStillSends(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	a := e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelNow, "kev")
	e.snd.errs = []error{errors.New("down")}
	e.run()
	e.wantPushes(0)
	b := e.findingOn("litellm", "litellm", "1.83.0", "CVE-2026-1", store.LevelNow, "kev")
	e.run()
	if rows := e.rows(b.ID); len(rows) != 1 || rows[0].Title != coveredBySibling {
		t.Fatalf("rows = %+v", rows)
	}
	if err := e.st.ResolveFinding(t.Context(), a.ID, e.now); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(5 * time.Minute)
	e.run()
	e.wantPushes(1)
	if rows := e.rows(a.ID); len(rows) != 1 || rows[0].SentAt == nil || rows[0].GaveUpAt != nil {
		t.Errorf("rows = %+v", rows)
	}
	if len(e.pending()) != 0 {
		t.Errorf("pending = %+v", e.pending())
	}
}

func TestPlan_siblingsNewInOnePlanPushOnce(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	a := e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelNow, "kev", "critical")
	b := e.findingOn("litellm", "litellm", "1.83.0", "CVE-2026-1", store.LevelNow, "kev", "critical")
	e.run()
	e.run()
	e.wantPushes(1)
	if len(e.rows(a.ID)) != 2 || len(e.rows(b.ID)) != 2 {
		t.Errorf("rows a = %q, b = %q", dedups(e.rows(a.ID)), dedups(e.rows(b.ID)))
	}
}

func TestPlan_otherComponentOrProductIsNoSibling(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.baselined("php")
	if err := e.st.SetComponentBaseline(t.Context(), "litellm", "proxy", e.now); err != nil {
		t.Fatal(err)
	}
	e.vuln("CVE-2026-1", "x")
	e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelNow, "kev")
	e.run()
	e.wantPushes(1)
	e.findingOn("litellm", "proxy", "1.83.0", "CVE-2026-1", store.LevelNow, "kev")
	e.run()
	e.wantPushes(2)
	e.findingOn("php", "php", "8.3.1", "CVE-2026-1", store.LevelNow, "kev")
	e.run()
	e.wantPushes(3)
}

func TestPlan_resolvedIsNoSibling(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	a := e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelNow, "kev")
	e.run()
	e.wantPushes(1)
	e.mute(a.ID, store.LevelNow)
	if err := e.st.ResolveFinding(t.Context(), a.ID, e.now); err != nil {
		t.Fatal(err)
	}
	e.findingOn("litellm", "litellm", "1.83.0", "CVE-2026-1", store.LevelNow, "kev")
	e.run()
	e.wantPushes(2)
	if strings.HasPrefix(e.snd.sent[1].Body, "Escalated") {
		t.Errorf("body = %q, want a first push", e.snd.sent[1].Body)
	}
}

// Unmuting lifts the group's mute: no Plan copies it back from a sibling, and pushes resume.
func TestPlan_unmuteSticksForTheGroup(t *testing.T) {
	e := newEnv(t)
	e.baselined("litellm")
	e.vuln("CVE-2026-1", "x")
	a := e.findingOn("litellm", "litellm", "1.82.0", "CVE-2026-1", store.LevelSoon, "high")
	e.run()
	e.wantPushes(1)
	e.mute(a.ID, store.LevelSoon)
	b := e.findingOn("litellm", "litellm", "1.83.0", "CVE-2026-1", store.LevelSoon, "high")
	e.run()
	e.wantMute(b.ID, a.ID)
	// What the mute link's unmute does.
	if n, err := e.st.ClearMuteGroup(t.Context(), b.ID); err != nil || n != 2 {
		t.Fatalf("cleared = %d, %v", n, err)
	}
	e.run()
	e.run()
	if ms, err := e.st.Mutes(t.Context()); err != nil || len(ms) != 0 {
		t.Fatalf("mutes = %v, %v", ms, err)
	}
	e.wantPushes(1)
	e.findingOn("litellm", "litellm", "1.83.0", "CVE-2026-1", store.LevelSoon, "kev", "high")
	e.run()
	e.wantPushes(2)
}

// A finding that told kev at now, fell to soon and was muted there rises to now again while a new running version
// appears: exactly one push whichever is planned first, and the group ends unmuted.
func TestPlan_mutedRiseWithNewSiblingPushesOnce(t *testing.T) {
	for _, newFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("newFirst=%v", newFirst), func(t *testing.T) {
			e := newEnv(t)
			e.baselined("litellm")
			e.vuln("CVE-2026-1", "x")
			s := e.findingSeen("1.82.0", store.LevelNow, e.now, "kev")
			e.run()
			e.wantPushes(1)
			e.findingSeen("1.82.0", store.LevelSoon, e.now, "kev")
			e.run()
			e.mute(s.ID, store.LevelSoon)
			e.now = e.now.Add(time.Minute)
			seenF := e.now.Add(time.Hour) // newer first_seen is planned first
			if !newFirst {
				seenF = t0.Add(-time.Hour)
			}
			e.findingSeen("1.82.0", store.LevelNow, e.now, "kev")
			f := e.findingSeen("1.83.0", store.LevelNow, seenF, "kev")
			e.run()
			e.run()
			e.wantPushes(2)
			for _, id := range []int64{s.ID, f.ID} {
				if _, muted, _ := e.st.Mute(t.Context(), id); muted {
					t.Errorf("finding %d still muted", id)
				}
			}
		})
	}
}
