package store

import (
	"context"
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
	b := Alert{Dedup: "digest:2026-W49", Level: LevelSoon, Title: "Digest", Body: "y", CreatedAt: t0.Add(-time.Hour)}
	if _, err := s.QueueAlert(ctx, &b); err != nil {
		t.Fatal(err)
	}

	pending, err := s.PendingAlerts(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(pending, func(a Alert) string { return a.Dedup }); !reflect.DeepEqual(got, []string{"digest:2026-W49", "baseline:p"}) {
		t.Errorf("pending = %v, want oldest first", got)
	}
	if want := a; !reflect.DeepEqual(pending[1], want) {
		t.Errorf("alert = %+v, want %+v", pending[1], want)
	}

	for range 2 {
		if err := s.MarkAlertFailed(ctx, b.ID, "timeout"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.MarkAlertSent(ctx, a.ID, t0); err != nil {
		t.Fatal(err)
	}
	if pending, _ := s.PendingAlerts(ctx, 2); len(pending) != 0 {
		t.Errorf("pending = %+v, want the sent one and the capped one gone", pending)
	}
	pending, _ = s.PendingAlerts(ctx, 3)
	if len(pending) != 1 || pending[0].Attempts != 2 || pending[0].LastError != "timeout" {
		t.Errorf("pending under a higher cap = %+v", pending)
	}
}

func TestAlertsFor(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	v, _ := upsert(t, s, source.Advisory{Source: "nvd", ID: "CVE-2026-1"}, t0)
	f := Finding{VulnID: v, ProductID: "p", Component: "c", Running: "1", Version: "1", Verdict: VerdictAffected, Level: LevelNow, LastSeen: t0}
	if _, _, err := s.SaveFinding(ctx, &f); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"kev", "level-up"} {
		if _, err := s.QueueAlert(ctx, &Alert{FindingID: f.ID, Dedup: "f1:" + d, Level: LevelNow, Title: d, Body: d, CreatedAt: t0}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.MarkAlertSent(ctx, 1, t0); err != nil {
		t.Fatal(err)
	}
	as, err := s.AlertsFor(ctx, f.ID)
	if err != nil || len(as) != 2 || as[0].FindingID != f.ID || as[0].SentAt == nil || !as[0].SentAt.Equal(t0) {
		t.Errorf("alerts = %+v, %v", as, err)
	}
	if _, err := s.QueueAlert(ctx, &Alert{FindingID: 999, Dedup: "f999:x", Level: LevelNow, Title: "t", Body: "b", CreatedAt: t0}); err == nil {
		t.Error("alert of a missing finding queued")
	}
}

func TestActivity(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	for i, kind := range []string{"finding-new", "kev", "release"} {
		if err := s.AddActivity(ctx, Activity{At: t0.Add(time.Duration(i) * time.Minute), Kind: kind, ProductID: "p", Text: kind}); err != nil {
			t.Fatal(err)
		}
	}
	as, err := s.RecentActivity(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(as, func(a Activity) string { return a.Kind }); !reflect.DeepEqual(got, []string{"release", "kev"}) {
		t.Errorf("activity = %v", got)
	}
	if !as[0].At.Equal(t0.Add(2*time.Minute)) || as[0].ProductID != "p" || as[0].ID == 0 {
		t.Errorf("entry = %+v", as[0])
	}
}

func TestAlertQueries_closedStore(t *testing.T) {
	s := open(t)
	_ = s.Close()
	ctx := context.Background()
	checks := map[string]error{}
	_, checks["QueueAlert"] = s.QueueAlert(ctx, &Alert{})
	_, checks["PendingAlerts"] = s.PendingAlerts(ctx, 1)
	checks["MarkAlertSent"] = s.MarkAlertSent(ctx, 1, t0)
	checks["MarkAlertFailed"] = s.MarkAlertFailed(ctx, 1, "x")
	_, checks["AlertsFor"] = s.AlertsFor(ctx, 1)
	checks["AddActivity"] = s.AddActivity(ctx, Activity{})
	_, checks["RecentActivity"] = s.RecentActivity(ctx, 1)
	for name, err := range checks {
		if err == nil {
			t.Errorf("%s on a closed store succeeded", name)
		}
	}
}
