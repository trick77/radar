package composehook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/radar/internal/hook"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/store/storetest"
	"github.com/trick77/radar/internal/watch"
)

const (
	ghsa     = "GHSA-QW86-6H7W-V3H8" // the store keeps ids upper-case
	otherID  = "CVE-2099-0002"
	image    = "gotenberg/gotenberg:9-chromium"
	loomRepo = "trick77/loom"
)

var t0 = time.Date(2026, 12, 7, 5, 0, 0, 0, time.UTC)

// fakeLister answers every repository with tags, as missing, or with err.
type fakeLister struct {
	tags    []string
	missing bool
	err     error
	onCall  func()
	calls   []string // the repositories asked
}

func (l *fakeLister) Versions(_ context.Context, repository string, valid func(string) (string, bool),
	less func(a, b string) bool) ([]string, bool, error) {
	l.calls = append(l.calls, repository)
	if l.onCall != nil {
		l.onCall()
	}
	if l.err != nil || l.missing {
		return nil, false, l.err
	}
	var out []string
	for _, tag := range l.tags {
		if v, ok := valid(tag); ok && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	slices.SortFunc(out, func(a, b string) int { // newest first, as the registry client
		switch {
		case less(b, a):
			return -1
		case less(a, b):
			return 1
		}
		return 0
	})
	return out, true, nil
}

type env struct {
	t    *testing.T
	st   *store.Store
	reg  *fakeLister
	now  time.Time
	host int64
	opts Options
	pass *Pass
}

// newEnv is a hub watching Gotenberg (baselined, its fix 9.19.0 released) with the own image trick77/loom and one
// host without containers; the registry has every variant of the fix.
func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := t.Context()
	st := storetest.Open(t)
	e := &env{t: t, st: st, now: t0, reg: &fakeLister{tags: []string{"9.18.0-chromium", "9.19.0", "9.19.0-chromium",
		"9.19.0-libreoffice", "9-chromium", "latest"}}}
	_, err := st.SyncWatchlist(ctx, watch.Watchlist{Products: []watch.Product{{ID: "gotenberg", Name: "Gotenberg",
		Kind: watch.KindGitHub, Repo: "gotenberg/gotenberg", Running: []string{"9.18.0"}}}}, t0)
	e.must(err)
	_, err = st.PutReleases(ctx, "gotenberg", "gotenberg", []source.Release{{Version: "9.18.0"}, {Version: "9.19.0"}}, t0)
	e.must(err)
	e.must(st.SetBaseline(ctx, "gotenberg", t0))
	e.own("loom", loomRepo)
	h, err := st.AddHost(ctx, "host", []byte("hash"), t0)
	e.must(err)
	e.host = h.ID
	e.opts = Options{Store: st, Registry: e.reg, Hook: true, PublicURL: "https://radar.example.org",
		DropAfter: 7 * 24 * time.Hour, Now: func() time.Time { return e.now }}
	e.pass = New(e.opts)
	return e
}

func (e *env) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

// own creates the own-image product trick77-<name>; repo "" = its repo is not known.
func (e *env) own(name, repo string) {
	e.t.Helper()
	_, err := e.st.UpsertImageProduct(e.t.Context(), store.ImageProduct{ID: "trick77-" + name, Name: name,
		Image: "ghcr.io/trick77/" + name}, t0)
	e.must(err)
	e.must(e.st.SetProductRepo(e.t.Context(), "trick77-"+name, repo))
}

// third is a Gotenberg container of ref, ownC one of the own image trick77/<name>, both in a compose project.
func third(ref, project string) store.HostImage {
	return store.HostImage{Socket: "/run/docker.sock", Container: "c-" + ref, Runtime: "docker", Image: ref,
		ProductID: "gotenberg", Version: "9.18.0", ComposeProject: project}
}

func ownC(name, project string) store.HostImage {
	return store.HostImage{Socket: "/run/docker.sock", Container: name, Runtime: "docker",
		Image: "ghcr.io/trick77/" + name + ":1.0.0", ProductID: "trick77-" + name, Version: "1.0.0",
		ComposeProject: project}
}

// report replaces the host's containers.
func (e *env) report(images ...store.HostImage) {
	e.t.Helper()
	_, err := e.st.DB().ExecContext(e.t.Context(), `DELETE FROM host_image`)
	e.must(err)
	_, err = e.st.PutHostReport(e.t.Context(), e.host, store.HostReport{HasImages: true, Images: images}, e.now,
		e.now, e.now.Add(-time.Hour))
	e.must(err)
}

// stack reports Gotenberg beside the own image in the project loom.
func (e *env) stack() {
	e.t.Helper()
	e.report(third(image, "loom"), ownC("loom", "loom"))
}

// finding saves (or updates) a finding on the running Gotenberg.
func (e *env) finding(vulnID, lvl, fixedIn string) store.Finding {
	e.t.Helper()
	_, _, err := e.st.UpsertAdvisory(e.t.Context(), source.Advisory{Source: "osv", ID: vulnID, Summary: "SSRF"}, e.now)
	e.must(err)
	f := &store.Finding{VulnID: vulnID, ProductID: "gotenberg", Component: "gotenberg", Running: "9.18.0",
		Version: "9.18.0", Verdict: store.VerdictAffected, FixedIn: fixedIn, Level: lvl, LastSeen: e.now}
	_, _, err = e.st.SaveFinding(e.t.Context(), f)
	e.must(err)
	return *f
}

func (e *env) run() {
	e.t.Helper()
	e.must(e.pass.Run(e.t.Context()))
}

// deliveries decodes the pending hook deliveries, oldest first.
func (e *env) deliveries() []hook.Payload {
	e.t.Helper()
	hooks, err := e.st.PendingHooks(e.t.Context())
	e.must(err)
	slices.SortFunc(hooks, func(a, b store.HookDelivery) int { return int(a.ID - b.ID) })
	out := make([]hook.Payload, len(hooks))
	for i, h := range hooks {
		e.must(json.Unmarshal([]byte(h.Payload), &out[i]))
	}
	return out
}

func (e *env) want(deliveries, calls int) {
	e.t.Helper()
	if got := e.deliveries(); len(got) != deliveries {
		e.t.Fatalf("deliveries = %+v, want %d", got, deliveries)
	}
	if len(e.reg.calls) != calls {
		e.t.Fatalf("registry calls = %v, want %d", e.reg.calls, calls)
	}
}

func (e *env) rows() []store.HookCompose {
	e.t.Helper()
	rows, err := e.st.HookComposes(e.t.Context())
	e.must(err)
	return rows
}

func TestRun_delivers(t *testing.T) {
	e := newEnv(t)
	e.stack()
	e.finding(ghsa, store.LevelSoon, "9.19.0")
	e.run()
	e.want(1, 1)
	if e.reg.calls[0] != "docker.io/gotenberg/gotenberg" {
		t.Errorf("asked %q", e.reg.calls[0])
	}

	hooks, err := e.st.PendingHooks(t.Context())
	e.must(err)
	const want = `{"schema":1,"findings":[{"repo":"trick77/loom","image":"gotenberg/gotenberg:9-chromium",` +
		`"product_id":"gotenberg","vuln_id":"GHSA-QW86-6H7W-V3H8","level":"soon","triggers":[],` +
		`"ecosystem":"compose-image","package":"gotenberg/gotenberg","version":"9.18.0","fixed_in":"9.19.0",` +
		`"running":"9.18.0","url":"https://radar.example.org/v/GHSA-QW86-6H7W-V3H8"}]}`
	if hooks[0].Payload != want {
		t.Errorf("payload = %s\nwant      %s", hooks[0].Payload, want)
	}

	acts, err := e.st.RecentActivity(t.Context(), 100)
	e.must(err)
	acts = slices.DeleteFunc(acts, func(a store.Activity) bool { return a.Kind != "hook-sent" })
	if len(acts) != 1 || acts[0].ProductID != "gotenberg" || acts[0].VulnID != ghsa ||
		acts[0].Text != "Sent to the hook for trick77/loom: "+ghsa+" on "+image+", tag 9.19.0-chromium" {
		t.Errorf("activity = %+v", acts)
	}
}

func TestRun_waitsForTheVariantsTag(t *testing.T) {
	e := newEnv(t)
	e.stack()
	e.finding(ghsa, store.LevelSoon, "9.19.0")
	e.reg.tags = []string{"9.19.0", "9.19.0-libreoffice"}
	e.run()
	e.want(0, 1)

	e.reg.tags = append(e.reg.tags, "9.19.0-chromium")
	e.now = t0.Add(30 * time.Minute)
	e.run()
	e.want(0, 1)

	e.now = t0.Add(61 * time.Minute)
	e.run()
	e.want(1, 2)
}

func TestRun_lowestTagWithTheFix(t *testing.T) {
	e := newEnv(t)
	e.stack()
	e.finding(ghsa, store.LevelSoon, "9.19.0")
	e.reg.tags = []string{"9.21.0-chromium", "9.20.0-chromium", "9.18.0-chromium"}
	e.run()
	if rows := e.rows(); len(rows) != 1 || rows[0].Tag != "9.20.0-chromium" {
		t.Errorf("rows = %+v", rows)
	}
}

func TestRun_onceUntilTheLevelRises(t *testing.T) {
	e := newEnv(t)
	e.stack()
	f := e.finding(ghsa, store.LevelSoon, "9.19.0")
	if alerts, err := e.st.AlertsFor(t.Context(), f.ID); err != nil || len(alerts) != 0 {
		t.Fatalf("alerts = %v, %v, want none", alerts, err)
	}
	e.run()
	e.want(1, 1)

	e.now = t0.Add(2 * time.Hour)
	e.run()
	e.pass = New(e.opts)
	e.run()
	e.want(1, 1)

	e.finding(ghsa, store.LevelNow, "9.19.0")
	e.run()
	e.run()
	e.want(2, 1)
	if got := e.deliveries()[1].Findings; len(got) != 1 || got[0].Level != store.LevelNow {
		t.Errorf("second delivery = %+v", got)
	}
	if rows := e.rows(); len(rows) != 1 || rows[0].Level != store.LevelNow || rows[0].Tag != "9.19.0-chromium" {
		t.Errorf("rows = %+v", rows)
	}

	// Falling and rising again to a level already told is nothing new.
	e.finding(ghsa, store.LevelSoon, "9.19.0")
	e.run()
	e.finding(ghsa, store.LevelNow, "9.19.0")
	e.run()
	e.want(2, 1)
}

func TestRun_floatingTagStaysInItsLine(t *testing.T) {
	e := newEnv(t)
	e.report(third("gotenberg/gotenberg:9.18.0-chromium", "loom"), third(image, "loom"), ownC("loom", "loom"))
	e.finding(ghsa, store.LevelSoon, "9.19.0")
	e.reg.tags = []string{"10.0.0-chromium"}
	e.run()
	e.want(1, 1) // only the full version's tag may go to the next major
	got := e.deliveries()[0].Findings
	if len(got) != 1 || got[0].Image != "gotenberg/gotenberg:9.18.0-chromium" {
		t.Errorf("findings = %+v, want the full version's only", got)
	}

	e.reg.tags = append(e.reg.tags, "9.19.0-chromium")
	e.now = t0.Add(recheck)
	e.run()
	e.want(2, 2)
	if got := e.deliveries()[1].Findings; len(got) != 1 || got[0].Image != image {
		t.Errorf("findings = %+v, want the floating tag's", got)
	}
}

func TestRun_readsARepositoryOnce(t *testing.T) {
	const libre = "gotenberg/gotenberg:9.18.0-libreoffice"
	questions := func(t *testing.T) *env {
		e := newEnv(t)
		e.report(third(image, "loom"), third(libre, "loom"), ownC("loom", "loom"))
		e.finding(ghsa, store.LevelSoon, "9.19.0")
		e.finding(otherID, store.LevelSoon, "9.18.1")
		return e
	}
	tagsOf := func(e *env) map[string]string {
		got := map[string]string{}
		for _, h := range e.rows() {
			got[h.Image+" "+h.FixedIn] = h.Tag
		}
		return got
	}

	t.Run("variants and fixed versions", func(t *testing.T) {
		e := questions(t)
		e.reg.tags = []string{"9.18.1-chromium", "9.18.1-libreoffice", "9.19.0-chromium", "9.19.0-libreoffice"}
		e.run()
		e.want(1, 1)
		want := map[string]string{image + " 9.18.1": "9.18.1-chromium", image + " 9.19.0": "9.19.0-chromium",
			libre + " 9.18.1": "9.18.1-libreoffice", libre + " 9.19.0": "9.19.0-libreoffice"}
		if got := tagsOf(e); !reflect.DeepEqual(got, want) {
			t.Errorf("tags = %v\nwant %v", got, want)
		}
	})
	t.Run("missing repository", func(t *testing.T) {
		e := questions(t)
		e.reg.missing = true
		e.run()
		e.want(0, 1)
		if rows := e.rows(); len(rows) != 4 {
			t.Errorf("rows = %+v, want four waiting", rows)
		}
	})
}

func TestRun_wordPrefixedTag(t *testing.T) {
	e := newEnv(t)
	e.report(third("gotenberg/gotenberg:main-v9.18.0-stable", "loom"), ownC("loom", "loom"))
	e.finding(ghsa, store.LevelSoon, "9.19.0")
	e.reg.tags = []string{"9.19.0-stable", "main-v9.18.0-stable", "main-v9.19.0-stable"}
	e.run()
	e.want(1, 1)
	if rows := e.rows(); len(rows) != 1 || rows[0].Tag != "main-v9.19.0-stable" {
		t.Errorf("rows = %+v", rows)
	}
}

func TestRun_splitsALargeDelivery(t *testing.T) {
	e := newEnv(t)
	e.stack()
	for i := range hook.FindingsPerDelivery + 1 {
		e.finding(fmt.Sprintf("CVE-2099-%04d", i+1), store.LevelSoon, "9.19.0")
	}
	e.run()
	e.run()
	e.want(2, 1)
	seen := map[string]bool{}
	var sizes []int
	for _, d := range e.deliveries() {
		sizes = append(sizes, len(d.Findings))
		for _, f := range d.Findings {
			seen[f.VulnID] = true
		}
	}
	if !slices.Equal(sizes, []int{hook.FindingsPerDelivery, 1}) || len(seen) != hook.FindingsPerDelivery+1 {
		t.Errorf("sizes = %v with %d vulns", sizes, len(seen))
	}
}

func TestRun_reopenedIsPushedAgain(t *testing.T) {
	e := newEnv(t)
	e.stack()
	f := e.finding(ghsa, store.LevelSoon, "9.19.0")
	e.run()
	e.want(1, 1)

	e.must(e.st.ResolveFinding(t.Context(), f.ID, e.now))
	e.run()
	e.want(1, 1)
	if rows := e.rows(); len(rows) != 0 {
		t.Errorf("rows = %+v, want none once resolved", rows)
	}

	e.finding(ghsa, store.LevelSoon, "9.19.0")
	e.run()
	e.run()
	e.want(2, 2)
}

func TestRun_unmutedIsNotPushedAgain(t *testing.T) {
	e := newEnv(t)
	e.stack()
	f := e.finding(ghsa, store.LevelSoon, "9.19.0")
	e.run()
	e.must(e.st.SetMute(t.Context(), store.Mute{FindingID: f.ID, MutedAt: e.now, Level: f.Level}))
	e.run()
	e.must(e.st.ClearMute(t.Context(), f.ID))
	e.run()
	e.want(1, 1)
}

func TestRun_nothingToSend(t *testing.T) {
	const digest = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for name, set := range map[string]func(e *env){
		"project without own image": func(e *env) { e.report(third(image, "loom"), ownC("loom", "other")) },
		"own image without repo": func(e *env) {
			e.own("bare", "")
			e.report(third(image, "loom"), ownC("bare", "loom"))
		},
		"no compose project": func(e *env) { e.report(third(image, ""), ownC("loom", "")) },
		"muted": func(e *env) {
			f := e.finding(ghsa, store.LevelSoon, "9.19.0")
			e.must(e.st.SetMute(e.t.Context(), store.Mute{FindingID: f.ID, MutedAt: t0, Level: f.Level}))
		},
		"level watch":             func(e *env) { e.finding(ghsa, store.LevelWatch, "9.19.0") },
		"no release with the fix": func(e *env) { e.finding(ghsa, store.LevelSoon, "9.20.0") },
		"no fixed version":        func(e *env) { e.finding(ghsa, store.LevelSoon, "") },
		"digest only":             func(e *env) { e.report(third("gotenberg/gotenberg"+digest, "loom"), ownC("loom", "loom")) },
		"tag of another version":  func(e *env) { e.report(third("gotenberg/gotenberg:8-chromium", "loom"), ownC("loom", "loom")) },
		"ref the receiver refuses": func(e *env) {
			e.report(third("gotenberg/"+strings.Repeat("x", hook.MaxField)+":9-chromium", "loom"), ownC("loom", "loom"))
		},
		"host gone silent": func(e *env) { e.now = t0.Add(8 * 24 * time.Hour) },
		"no hook":          func(e *env) { e.opts.Hook = false },
		"offline":          func(e *env) { e.opts.Registry = nil },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.stack()
			e.finding(ghsa, store.LevelSoon, "9.19.0")
			set(e)
			e.pass = New(e.opts)
			e.run()
			e.want(0, 0)
			if rows := e.rows(); len(rows) != 0 {
				t.Errorf("rows = %+v", rows)
			}
		})
	}
}

func TestRun_noBaselineYet(t *testing.T) {
	e := newEnv(t)
	e.stack()
	e.finding(ghsa, store.LevelSoon, "9.19.0")
	_, err := e.st.DB().ExecContext(t.Context(), `UPDATE product SET baseline_at = NULL WHERE id = 'gotenberg'`)
	e.must(err)
	e.run()
	e.want(0, 0)
}

func TestRun_digestBesideTheTagIsLeftOut(t *testing.T) {
	e := newEnv(t)
	e.report(third(image+"@sha256:ab", "loom"), ownC("loom", "loom"))
	e.finding(ghsa, store.LevelSoon, "9.19.0")
	e.run()
	e.want(1, 1)
	if f := e.deliveries()[0].Findings[0]; f.Image != image || f.Package != "gotenberg/gotenberg" {
		t.Errorf("finding = %+v", f)
	}
}

func TestRun_oneDeliveryPerRepo(t *testing.T) {
	e := newEnv(t)
	e.own("scener", "trick77/scener")
	e.report(third(image, "loom"), ownC("loom", "loom"), ownC("scener", "loom"))
	e.finding(ghsa, store.LevelSoon, "9.19.0")
	e.finding(otherID, store.LevelNow, "9.19.0")
	e.run()
	e.want(2, 1) // one question: the same image, variant and fix
	var got [][]string
	for _, d := range e.deliveries() {
		var fs []string
		for _, f := range d.Findings {
			fs = append(fs, f.Repo+" "+f.VulnID)
		}
		got = append(got, fs)
	}
	want := [][]string{{loomRepo + " " + otherID, loomRepo + " " + ghsa},
		{"trick77/scener " + otherID, "trick77/scener " + ghsa}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("deliveries = %v\nwant %v", got, want)
	}
}

func TestRun_registryError(t *testing.T) {
	e := newEnv(t)
	e.stack()
	e.finding(ghsa, store.LevelSoon, "9.19.0")
	e.finding(otherID, store.LevelSoon, "9.18.1") // another question to the same repository
	e.reg.err = errors.New("429")
	e.run()
	e.want(0, 1)
	rows := e.rows()
	if len(rows) != 2 {
		t.Fatalf("rows = %+v, want two", rows)
	}
	for _, h := range rows {
		if h.QueuedAt != nil || h.Tag != "" || !h.CheckedAt.Equal(t0) {
			t.Errorf("row = %+v, want it waiting since t0", h)
		}
	}

	e.reg.err = nil
	e.now = t0.Add(recheck)
	e.run()
	e.want(1, 2)
}

func TestRun_cancelledStoresNothing(t *testing.T) {
	e := newEnv(t)
	e.stack()
	e.finding(ghsa, store.LevelSoon, "9.19.0")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.reg.onCall, e.reg.err = cancel, context.Canceled
	e.must(e.pass.Run(ctx))
	e.want(0, 1)
	if rows := e.rows(); len(rows) != 0 {
		t.Errorf("rows = %+v", rows)
	}
}

func TestRun_waitingRowGoesWithItsFinding(t *testing.T) {
	for name, end := range map[string]func(e *env, f store.Finding){
		"muted": func(e *env, f store.Finding) {
			e.must(e.st.SetMute(e.t.Context(), store.Mute{FindingID: f.ID, MutedAt: e.now, Level: f.Level}))
		},
		"resolved":       func(e *env, f store.Finding) { e.must(e.st.ResolveFinding(e.t.Context(), f.ID, e.now)) },
		"stack gone":     func(e *env, _ store.Finding) { e.report() },
		"repo not known": func(e *env, _ store.Finding) { e.must(e.st.SetProductRepo(e.t.Context(), "trick77-loom", "")) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.stack()
			f := e.finding(ghsa, store.LevelSoon, "9.19.0")
			e.reg.tags = nil
			e.run()
			if rows := e.rows(); len(rows) != 1 {
				t.Fatalf("rows = %+v, want the waiting one", rows)
			}
			e.now = t0.Add(time.Minute)
			end(e, f)
			e.run()
			if rows := e.rows(); len(rows) != 0 {
				t.Errorf("rows = %+v, want none", rows)
			}
		})
	}
}
