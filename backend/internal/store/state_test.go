package store

import (
	"context"
	"testing"
	"time"
)

func TestSourceState(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	t1, t2 := t0.Add(time.Hour), t0.Add(2*time.Hour)
	if st, err := s.SourceState(ctx, "osv"); err != nil || st != (SourceState{}) {
		t.Errorf("unknown source = %+v, %v", st, err)
	}
	if err := s.SourceOK(ctx, "osv", t0, "c1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SourceFailed(ctx, "osv", t1, "boom"); err != nil {
		t.Fatal(err)
	}
	st, err := s.SourceState(ctx, "osv")
	if err != nil || st.LastOK == nil || !st.LastOK.Equal(t0) || st.LastErr == nil || !st.LastErr.Equal(t1) ||
		st.ErrText != "boom" || st.Cursor != "c1" {
		t.Errorf("state = %+v, %v", st, err)
	}
	if err := s.SourceOK(ctx, "osv", t2, ""); err != nil {
		t.Fatal(err)
	}
	st, _ = s.SourceState(ctx, "osv")
	if !st.LastOK.Equal(t2) || st.ErrText != "" || st.Cursor != "c1" || !st.LastErr.Equal(t1) {
		t.Errorf("state after recovery = %+v, want the cursor kept and the error text cleared", st)
	}
	if err := s.SourceOK(ctx, "osv", t2, "c2"); err != nil {
		t.Fatal(err)
	}
	if err := s.SourceFailed(ctx, "nvd", t0, "down"); err != nil {
		t.Fatal(err)
	}
	all, err := s.SourceStates(ctx)
	if err != nil || len(all) != 2 || all[0].Source != "nvd" || all[0].LastOK != nil || all[1].Cursor != "c2" {
		t.Errorf("states = %+v, %v", all, err)
	}
}

func TestSetBaseline(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	if err := s.SetBaseline(ctx, "p", t0); err != nil {
		t.Fatal(err)
	}
	ps, err := s.Products(ctx)
	if err != nil || len(ps) != 1 || ps[0].BaselineAt == nil || !ps[0].BaselineAt.Equal(t0) {
		t.Errorf("products = %+v, %v", ps, err)
	}
}

func TestStateQueries_closedStore(t *testing.T) {
	s := open(t)
	_ = s.Close()
	ctx := context.Background()
	checks := map[string]error{}
	checks["SourceOK"] = s.SourceOK(ctx, "x", t0, "")
	checks["SourceFailed"] = s.SourceFailed(ctx, "x", t0, "")
	_, checks["SourceStates"] = s.SourceStates(ctx)
	_, checks["SourceState"] = s.SourceState(ctx, "x")
	checks["SetBaseline"] = s.SetBaseline(ctx, "p", t0)
	for name, err := range checks {
		if err == nil {
			t.Errorf("%s on a closed store succeeded", name)
		}
	}
}
