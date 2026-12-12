package store

import (
	"reflect"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
)

func TestAlerts_dedupPendingAttempts(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	a := Alert{ProductID: "p", Dedup: "baseline:p", Level: LevelWatch, Title: "Baseline", Body: "3 findings", CreatedAt: t0}
	queued, err := s.QueueAlert(ctx, &a)
	if err != nil || !queued || a.ID == 0 {
		t.Fatalf("queue = %v, %v, id %d", queued, err, a.ID)
	}
	dup := Alert{Dedup: "baseline:p", Level: LevelNow, Title: "again", Body: "x", CreatedAt: t0}
	if queued, err := s.QueueAlert(ctx, &dup); err != nil || queued {
		t.Errorf("duplicate queued = %v, %v", queued, err)
	}
	b := Alert{Dedup: "baseline:q", Level: LevelSoon, Title: "Summary", Body: "y", CreatedAt: t0.Add(-time.Hour)}
	if _, err := s.QueueAlert(ctx, &b); err != nil {
		t.Fatal(err)
	}

	pending, err := s.PendingAlerts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(pending, func(a Alert) string { return a.Dedup }); !reflect.DeepEqual(got, []string{"baseline:q", "baseline:p"}) {
		t.Errorf("pending = %v, want oldest first", got)
	}
	if want := a; !reflect.DeepEqual(pending[1], want) {
		t.Errorf("alert = %+v, want %+v", pending[1], want)
	}

	for i := range 2 {
		if err := s.MarkAlertFailed(ctx, b.ID, "timeout", t0.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.MarkAlertSent(ctx, a.ID, t0); err != nil {
		t.Fatal(err)
	}
	pending, _ = s.PendingAlerts(ctx)
	if len(pending) != 1 || pending[0].Attempts != 2 || pending[0].LastError != "timeout" ||
		pending[0].LastAttempt == nil || !pending[0].LastAttempt.Equal(t0.Add(time.Minute)) {
		t.Errorf("pending after two failures = %+v", pending)
	}
	if err := s.GiveUpAlert(ctx, b.ID, "too old", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if pending, _ := s.PendingAlerts(ctx); len(pending) != 0 {
		t.Errorf("pending = %+v, want the sent one and the given-up one gone", pending)
	}
	if got, _ := s.queryAlerts(ctx, `SELECT `+alertCols+` FROM alert WHERE id = ?`, b.ID); len(got) != 1 ||
		got[0].GaveUpAt == nil || !got[0].GaveUpAt.Equal(t0.Add(time.Hour)) || got[0].LastError != "too old" {
		t.Errorf("given up = %+v", got)
	}
}

func TestQueueSummary_coversTriggersInOneTransaction(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	id, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-1"}, t0)
	f := Finding{VulnID: id, ProductID: "p", Component: "core", Running: "1.0", Version: "1.0",
		Verdict: VerdictAffected, Level: LevelNow, Triggers: []string{"kev"}, LastSeen: t0}
	if _, _, err := s.SaveFinding(ctx, &f); err != nil {
		t.Fatal(err)
	}
	summary := Alert{ProductID: "p", Dedup: "baseline:p:1", Title: "Baseline", Body: "1 finding", CreatedAt: t0}
	cover := []Alert{{FindingID: f.ID, ProductID: "p", Dedup: "fx:kev", Level: LevelNow, Title: "covered",
		CreatedAt: t0}}
	queued, err := s.QueueSummary(ctx, &summary, cover)
	if err != nil || !queued {
		t.Fatalf("queue = %v, %v", queued, err)
	}
	as, _ := s.AlertsFor(ctx, f.ID)
	if len(as) != 1 || !as[0].Covered || as[0].SentAt == nil || !as[0].SentAt.Equal(t0) {
		t.Errorf("covered rows = %+v", as)
	}
	if pending, _ := s.PendingAlerts(ctx); len(pending) != 1 || pending[0].Dedup != "baseline:p:1" ||
		pending[0].Covered {
		t.Errorf("pending = %+v, want only the summary", pending)
	}
	again := Alert{ProductID: "p", Dedup: "baseline:p:1", Title: "again", CreatedAt: t0}
	more := []Alert{{FindingID: f.ID, ProductID: "p", Dedup: "fx:epss", Title: "covered", CreatedAt: t0}}
	if queued, err := s.QueueSummary(ctx, &again, more); err != nil || queued {
		t.Errorf("repeat = %v, %v", queued, err)
	}
	if as, _ := s.AlertsFor(ctx, f.ID); len(as) != 1 {
		t.Errorf("a repeated summary covered more: %+v", as)
	}
	// A failing covered row rolls the summary back.
	bad := Alert{ProductID: "p", Dedup: "baseline:p:2", Title: "b", CreatedAt: t0}
	if _, err := s.QueueSummary(ctx, &bad, []Alert{{FindingID: 999999, Dedup: "f999999:kev", CreatedAt: t0}}); err == nil {
		t.Fatal("a row of an unknown finding was stored")
	}
	if pending, _ := s.PendingAlerts(ctx); len(pending) != 1 {
		t.Errorf("pending after the failed summary = %+v", pending)
	}
	c := Alert{FindingID: f.ID, ProductID: "p", Dedup: "fx:cvss", Title: "covered", CreatedAt: t0}
	if queued, err := s.CoverAlert(ctx, &c); err != nil || !queued || !c.Covered {
		t.Errorf("cover = %v, %v, %+v", queued, err, c)
	}
}
