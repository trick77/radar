package store

import (
	"reflect"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
)

const (
	composeOwn   = "trick77-radar-agent"
	composeOther = "trick77-other"
)

// inProject is a container of a product running in a compose project.
func inProject(container, product, version, project string) HostImage {
	im := img(container, product, version)
	im.ComposeProject = project
	return im
}

func composeOwned(t *testing.T, s *Store, dropBefore time.Time) []ComposeContainer {
	t.Helper()
	got, err := s.ComposeOwned(t.Context(), dropBefore)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestComposeOwned(t *testing.T) {
	php := ComposeContainer{ProductID: "php", Version: "8.3.0", Image: "ghcr.io/x/db:8.3.0", Repo: "trick77/radar"}
	phpOther := php
	phpOther.Repo = "trick77/other"
	otherSocket := inProject("own", composeOwn, "1.0", "stack")
	otherSocket.Socket = "/run/podman.sock"
	further := inProject("db", "", "", "stack")
	further.Extra = []HostImageProduct{{ProductID: "php", Version: "8.3.0", VersionSource: "env"}}
	db := inProject("db", "php", "8.3.0", "stack")
	own := inProject("own", composeOwn, "1.0", "stack")

	for _, tc := range []struct {
		name   string
		a, b   []HostImage // the containers of two hosts
		noRepo bool
		drop   time.Time
		want   []ComposeContainer
	}{
		{name: "same project", a: []HostImage{db, own}, want: []ComposeContainer{php}},
		{name: "seen at the cutoff", a: []HostImage{db, own}, drop: hostT0, want: []ComposeContainer{php}},
		{name: "same stack on two hosts", a: []HostImage{db, own}, b: []HostImage{db, own}, want: []ComposeContainer{php}},
		{name: "two repos", a: []HostImage{db, own, inProject("own2", composeOther, "2.0", "stack")},
			want: []ComposeContainer{phpOther, php}},
		{name: "own image without repo", a: []HostImage{db, own}, noRepo: true},
		{name: "no project", a: []HostImage{inProject("db", "php", "8.3.0", ""), inProject("own", composeOwn, "1.0", "")}},
		{name: "other project", a: []HostImage{db, inProject("own", composeOwn, "1.0", "elsewhere")}},
		{name: "other host", a: []HostImage{db}, b: []HostImage{own}},
		{name: "other socket", a: []HostImage{db, otherSocket}},
		{name: "no version", a: []HostImage{inProject("db", "php", "", "stack"), own}},
		{name: "further product only", a: []HostImage{further, own}},
		{name: "host gone silent", a: []HostImage{db, own}, drop: hostT0.Add(time.Second)},
		{name: "own images only", a: []HostImage{own, inProject("own2", composeOther, "2.0", "stack")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := imageStore(t)
			addImageProduct(t, s, composeOther, "ghcr.io/trick77/other")
			if !tc.noRepo {
				for id, repo := range map[string]string{composeOwn: "trick77/radar", composeOther: "trick77/other"} {
					if err := s.SetProductRepo(t.Context(), id, repo); err != nil {
						t.Fatal(err)
					}
				}
			}
			a, b := addHost(t, s, "a"), addHost(t, s, "b")
			put(t, s, a.ID, HostReport{HasImages: true, Images: tc.a}, hostT0, hostOld, hostOld)
			put(t, s, b.ID, HostReport{HasImages: true, Images: tc.b}, hostT0, hostOld, hostOld)
			drop := tc.drop
			if drop.IsZero() {
				drop = hostOld
			}
			if got := composeOwned(t, s, drop); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("owned = %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func composeRow(vulnID string) HookCompose {
	return HookCompose{Repo: "trick77/radar", Image: "docker.io/library/php:8.3.0", VulnID: vulnID, FixedIn: "8.3.1"}
}

func hookComposes(t *testing.T, s *Store) []HookCompose {
	t.Helper()
	got, err := s.HookComposes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func putCheck(t *testing.T, s *Store, h HookCompose) {
	t.Helper()
	if err := s.PutHookComposeCheck(t.Context(), h); err != nil {
		t.Fatal(err)
	}
}

func TestPutHookComposeCheck(t *testing.T) {
	s := open(t)
	t1, t2 := t0.Add(time.Hour), t0.Add(2*time.Hour)

	// A new row waits, whatever level and queue time it is handed.
	h := composeRow("CVE-1")
	h.CheckedAt, h.Level, h.QueuedAt = t0, LevelNow, &t0
	putCheck(t, s, h)
	want := composeRow("CVE-1")
	want.CheckedAt = t0
	if got := hookComposes(t, s); !reflect.DeepEqual(got, []HookCompose{want}) {
		t.Errorf("new = %+v\nwant %+v", got, want)
	}

	// A queued row keeps its level and queue time.
	h.Level, h.Tag = LevelSoon, "8.3.1"
	if err := s.QueueComposeHook(t.Context(), []HookCompose{h}, []byte(`{}`), nil, t1); err != nil {
		t.Fatal(err)
	}
	h.Level, h.QueuedAt, h.Tag, h.CheckedAt = "", nil, "8.3.2", t2
	putCheck(t, s, h)
	want.Level, want.Tag, want.CheckedAt, want.QueuedAt = LevelSoon, "8.3.2", t2, &t1
	if got := hookComposes(t, s); !reflect.DeepEqual(got, []HookCompose{want}) {
		t.Errorf("queued, checked again = %+v\nwant %+v", got, want)
	}
}

func TestQueueComposeHook(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	t1 := t0.Add(time.Hour)
	waiting := composeRow("CVE-1")
	waiting.CheckedAt = t0
	putCheck(t, s, waiting)

	a, b := composeRow("CVE-1"), composeRow("CVE-2")
	a.Level, a.Tag, b.Level, b.Tag = LevelNow, "8.3.1", LevelSoon, "8.3.1"
	acts := []Activity{{At: t1, Kind: "alert-sent", ProductID: "php", VulnID: "CVE-1", Text: "queued"}}

	for name, call := range map[string]func() error{
		"no payload": func() error { return s.QueueComposeHook(ctx, []HookCompose{a}, nil, acts, t1) },
		"no rows":    func() error { return s.QueueComposeHook(ctx, nil, []byte(`{}`), acts, t1) },
	} {
		if err := call(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// The activity insert comes last: its failure takes the delivery and the rows back.
	if _, err := s.DB().ExecContext(ctx, `CREATE TRIGGER refuse BEFORE INSERT ON activity
		BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.QueueComposeHook(ctx, []HookCompose{a, b}, []byte(`{"n":0}`), acts, t1); err == nil {
		t.Error("refused activity: no error")
	}
	if got := hookComposes(t, s); !reflect.DeepEqual(got, []HookCompose{waiting}) {
		t.Errorf("rows after failed calls = %+v, want the waiting one untouched", got)
	}
	if hooks, err := s.PendingHooks(ctx); err != nil || len(hooks) != 0 {
		t.Errorf("hooks after failed calls = %+v, %v", hooks, err)
	}
	if _, err := s.DB().ExecContext(ctx, `DROP TRIGGER refuse`); err != nil {
		t.Fatal(err)
	}

	if err := s.QueueComposeHook(ctx, []HookCompose{a, b}, []byte(`{"n":1}`), acts, t1); err != nil {
		t.Fatal(err)
	}
	a.CheckedAt, a.QueuedAt, b.CheckedAt, b.QueuedAt = t1, &t1, t1, &t1
	if got := hookComposes(t, s); !reflect.DeepEqual(got, []HookCompose{a, b}) {
		t.Errorf("rows = %+v\nwant %+v", got, []HookCompose{a, b})
	}
	hooks, err := s.PendingHooks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(hooks) != 1 || hooks[0].AlertID != nil || hooks[0].Payload != `{"n":1}` || !hooks[0].CreatedAt.Equal(t1) {
		t.Errorf("hooks = %+v", hooks)
	}
	got, err := s.RecentActivity(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("activity = %+v, want one entry", got)
	}
	acts[0].ID = got[0].ID
	if !reflect.DeepEqual(got, acts) {
		t.Errorf("activity = %+v\nwant %+v", got, acts)
	}
}

func TestDeleteWaitingHookComposes(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	queued := composeRow("CVE-1")
	if err := s.QueueComposeHook(ctx, []HookCompose{queued}, []byte(`{}`), nil, t0); err != nil {
		t.Fatal(err)
	}
	kept, otherFix := composeRow("CVE-2"), composeRow("CVE-2")
	otherFix.FixedIn = "8.4.0"
	for _, h := range []HookCompose{kept, otherFix, composeRow("CVE-3")} {
		h.CheckedAt = t0
		putCheck(t, s, h)
	}
	left := func() []string {
		return ids(hookComposes(t, s), func(h HookCompose) string { return h.VulnID + "/" + h.FixedIn })
	}

	if err := s.DeleteWaitingHookComposes(ctx, []HookCompose{kept}); err != nil {
		t.Fatal(err)
	}
	if got := left(); !reflect.DeepEqual(got, []string{"CVE-1/8.3.1", "CVE-2/8.3.1"}) {
		t.Errorf("left = %v, want the queued and the kept row", got)
	}
	if err := s.DeleteWaitingHookComposes(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if got := left(); !reflect.DeepEqual(got, []string{"CVE-1/8.3.1"}) {
		t.Errorf("nothing kept: left = %v, want the queued row", got)
	}
}

func TestPruneHookComposes(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addProduct(t, s, "p")
	save := func(vulnID, running string) Finding {
		upsert(t, s, source.Advisory{Source: "nvd", ID: vulnID}, t0)
		return saveAt(t, s, vulnID, running, t0)
	}
	resolve := func(f Finding) {
		if err := s.ResolveFinding(ctx, f.ID, t0); err != nil {
			t.Fatal(err)
		}
	}
	muted := save("CVE-2026-1", "1.0")
	if err := s.SetMute(ctx, Mute{FindingID: muted.ID, MutedAt: t0, Level: muted.Level}); err != nil {
		t.Fatal(err)
	}
	resolve(save("CVE-2026-2", "1.0")) // still open at another running version
	save("CVE-2026-2", "2.0")
	resolve(save("CVE-2026-3", "1.0"))
	resolve(save("CVE-2026-4", "1.0"))
	save("CVE-2026-5", "1.0")

	queued := []HookCompose{composeRow("CVE-2026-1"), composeRow("CVE-2026-2"), composeRow("CVE-2026-3")}
	if err := s.QueueComposeHook(ctx, queued, []byte(`{}`), nil, t0); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"CVE-2026-4", "CVE-2026-5"} {
		h := composeRow(id)
		h.CheckedAt = t0
		putCheck(t, s, h)
	}

	if err := s.PruneHookComposes(ctx); err != nil {
		t.Fatal(err)
	}
	got := ids(hookComposes(t, s), func(h HookCompose) string { return h.VulnID })
	if want := []string{"CVE-2026-1", "CVE-2026-2", "CVE-2026-5"}; !reflect.DeepEqual(got, want) {
		t.Errorf("left = %v, want %v", got, want)
	}
}
