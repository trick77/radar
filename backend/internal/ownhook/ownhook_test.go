package ownhook

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/radar/internal/hook"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/store/storetest"
)

const (
	vuln1 = "CVE-2099-0001"
	vuln2 = "CVE-2099-0002"
	comp  = "golang.org/x/net"
)

var t0 = time.Date(2026, 12, 7, 5, 0, 0, 0, time.UTC)

type env struct {
	t    *testing.T
	st   *store.Store
	opts Options
}

// newEnv is a hub with the own image trick77/radar: baselined, scanned, with x/net bundled in 1.0.0 and 1.1.0.
func newEnv(t *testing.T) *env {
	t.Helper()
	st := storetest.Open(t)
	e := &env{t: t, st: st, opts: Options{Store: st, Hook: true, PublicURL: "https://radar.example.org",
		Now: func() time.Time { return t0 }}}
	e.own("radar", "trick77/radar")
	return e
}

func (e *env) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

// own creates the own image trick77-<name> of repo, ready to push.
func (e *env) own(name, repo string) {
	e.t.Helper()
	ctx, id := e.t.Context(), "trick77-"+name
	_, err := e.st.UpsertImageProduct(ctx, store.ImageProduct{ID: id, Name: name, Image: "ghcr.io/trick77/" + name}, t0)
	e.must(err)
	e.must(e.st.SetProductRepo(ctx, id, repo))
	for _, v := range []string{"1.0.0", "1.1.0"} {
		e.must(e.st.SetBundled(ctx, id, v, store.PartSBOM, []store.Bundled{{Component: comp, Ecosystem: "Go", Name: comp,
			Version: "v0.20.0"}}))
	}
	e.scan(id, "ok")
	e.must(e.st.SetBaseline(ctx, id, t0))
}

func (e *env) scan(productID, sbom string) {
	e.t.Helper()
	e.must(e.st.PutImageScan(e.t.Context(), store.ImageScan{ProductID: productID, Digest: "sha256:1", Version: "1.0.0",
		SBOMStatus: sbom, NPMStatus: "none"}))
}

// finding saves (or updates) a finding of vulnID on x/net in running of trick77-<name>.
func (e *env) finding(name, vulnID, running, lvl, fixedIn string) store.Finding {
	e.t.Helper()
	_, _, err := e.st.UpsertAdvisory(e.t.Context(), source.Advisory{Source: "osv", ID: vulnID, Summary: "SUMMARY"}, t0)
	e.must(err)
	f := &store.Finding{VulnID: vulnID, ProductID: "trick77-" + name, Component: comp, Running: running,
		Version: "v0.20.0", Verdict: store.VerdictAffected, FixedIn: fixedIn, Level: lvl, LastSeen: t0}
	_, _, err = e.st.SaveFinding(e.t.Context(), f)
	e.must(err)
	return *f
}

func (e *env) run() {
	e.t.Helper()
	e.must(New(e.opts).Run(e.t.Context()))
}

// want checks the pending deliveries: each is its findings as "repo vuln running level", joined by ", ".
func (e *env) want(want ...string) {
	e.t.Helper()
	hooks, err := e.st.PendingHooks(e.t.Context())
	e.must(err)
	got := make([]string, 0, len(hooks))
	for _, h := range hooks {
		var p hook.Payload
		e.must(json.Unmarshal([]byte(h.Payload), &p))
		fs := make([]string, 0, len(p.Findings))
		for _, f := range p.Findings {
			fs = append(fs, strings.Join([]string{f.Repo, f.VulnID, f.Running, f.Level}, " "))
		}
		got = append(got, strings.Join(fs, ", "))
	}
	if !slices.Equal(got, want) {
		e.t.Fatalf("deliveries = %q\nwant         %q", got, want)
	}
}

func TestRun_delivers(t *testing.T) {
	e := newEnv(t)
	e.finding("radar", vuln1, "1.0.0", store.LevelSoon, "0.23.0")
	e.run()

	hooks, err := e.st.PendingHooks(t.Context())
	e.must(err)
	const want = `{"schema":1,"findings":[{"repo":"trick77/radar","image":"ghcr.io/trick77/radar",` +
		`"product_id":"trick77-radar","vuln_id":"CVE-2099-0001","level":"soon","triggers":[],"ecosystem":"Go",` +
		`"package":"golang.org/x/net","version":"v0.20.0","fixed_in":"0.23.0","running":"1.0.0",` +
		`"url":"https://radar.example.org/v/CVE-2099-0001"}]}`
	if len(hooks) != 1 || hooks[0].Payload != want {
		t.Fatalf("hooks = %+v\nwant payload %s", hooks, want)
	}

	acts, err := e.st.RecentActivity(t.Context(), 100)
	e.must(err)
	acts = slices.DeleteFunc(acts, func(a store.Activity) bool { return a.Kind != "hook-sent" })
	if len(acts) != 1 || acts[0].ProductID != "trick77-radar" || acts[0].VulnID != vuln1 ||
		acts[0].Text != "Sent to the hook for trick77/radar: CVE-2099-0001 in radar 1.0.0, golang.org/x/net" {
		t.Errorf("activity = %+v", acts)
	}
}

// A release that still has the vuln is pushed, though the version before was: no alert is sent for it.
func TestRun_oncePerRunningVersion(t *testing.T) {
	e := newEnv(t)
	e.finding("radar", vuln1, "1.0.0", store.LevelSoon, "0.23.0")
	e.run()
	e.run()
	e.want("trick77/radar CVE-2099-0001 1.0.0 soon")

	e.finding("radar", vuln1, "1.1.0", store.LevelSoon, "0.23.0")
	e.run()
	e.run()
	e.want("trick77/radar CVE-2099-0001 1.0.0 soon", "trick77/radar CVE-2099-0001 1.1.0 soon")
}

func TestRun_againOnlyAtAHigherLevel(t *testing.T) {
	e := newEnv(t)
	for _, lvl := range []string{store.LevelSoon, store.LevelNow, store.LevelSoon, store.LevelNow} {
		e.finding("radar", vuln1, "1.0.0", lvl, "0.23.0")
		e.run()
	}
	e.want("trick77/radar CVE-2099-0001 1.0.0 soon", "trick77/radar CVE-2099-0001 1.0.0 now")
}

func TestRun_reopenedIsPushedAgain(t *testing.T) {
	e := newEnv(t)
	f := e.finding("radar", vuln1, "1.0.0", store.LevelSoon, "0.23.0")
	e.run()
	e.must(e.st.ResolveFinding(t.Context(), f.ID, t0))
	e.run()
	e.finding("radar", vuln1, "1.0.0", store.LevelSoon, "0.23.0")
	e.run()
	e.want("trick77/radar CVE-2099-0001 1.0.0 soon", "trick77/radar CVE-2099-0001 1.0.0 soon")
}

// A mute or a fixed version that goes and comes back does not push the finding again.
func TestRun_backIsNotPushedAgain(t *testing.T) {
	e := newEnv(t)
	f := e.finding("radar", vuln1, "1.0.0", store.LevelSoon, "0.23.0")
	e.run()
	e.must(e.st.SetMute(t.Context(), store.Mute{FindingID: f.ID, MutedAt: t0, Level: f.Level}))
	e.run()
	e.must(e.st.ClearMute(t.Context(), f.ID))
	e.run()
	e.finding("radar", vuln1, "1.0.0", store.LevelSoon, "")
	e.run()
	e.finding("radar", vuln1, "1.0.0", store.LevelSoon, "0.23.0")
	e.run()
	e.want("trick77/radar CVE-2099-0001 1.0.0 soon")
}

func TestRun_oneDeliveryPerRepo(t *testing.T) {
	e := newEnv(t)
	e.own("radar-agent", "trick77/radar")
	e.own("loom", "trick77/loom")
	e.finding("radar", vuln2, "1.0.0", store.LevelSoon, "0.23.0")
	e.finding("loom", vuln1, "1.0.0", store.LevelNow, "0.23.0")
	e.finding("radar-agent", vuln1, "1.0.0", store.LevelSoon, "0.23.0")
	e.run()
	e.want("trick77/loom CVE-2099-0001 1.0.0 now",
		"trick77/radar CVE-2099-0001 1.0.0 soon, trick77/radar CVE-2099-0002 1.0.0 soon")

	acts, err := e.st.RecentActivity(t.Context(), 100)
	e.must(err)
	acts = slices.DeleteFunc(acts, func(a store.Activity) bool {
		return a.Kind != "hook-sent" || a.ProductID == "trick77-loom"
	})
	if len(acts) != 1 || acts[0].Text != "Sent to the hook for trick77/radar: 2 findings" {
		t.Errorf("activity = %+v, want one for the delivery", acts)
	}
}

// The mute of a version still running holds for one that just appeared, up to the level it was set at.
func TestRun_muteHoldsForANewVersion(t *testing.T) {
	e := newEnv(t)
	f := e.finding("radar", vuln1, "1.0.0", store.LevelSoon, "0.23.0")
	e.must(e.st.SetMute(t.Context(), store.Mute{FindingID: f.ID, MutedAt: t0, Level: f.Level}))
	e.finding("radar", vuln1, "1.1.0", store.LevelSoon, "0.23.0")
	e.run()
	e.want()

	e.finding("radar", vuln1, "1.1.0", store.LevelNow, "0.23.0")
	e.run()
	e.want("trick77/radar CVE-2099-0001 1.1.0 now")
}

func TestRun_nothingToSend(t *testing.T) {
	for name, set := range map[string]func(e *env){
		"no fixed version": func(e *env) { e.finding("radar", vuln1, "1.0.0", store.LevelNow, "") },
		"level watch":      func(e *env) { e.finding("radar", vuln1, "1.0.0", store.LevelWatch, "0.23.0") },
		"muted": func(e *env) {
			f := e.finding("radar", vuln1, "1.0.0", store.LevelSoon, "0.23.0")
			e.must(e.st.SetMute(e.t.Context(), store.Mute{FindingID: f.ID, MutedAt: t0, Level: f.Level}))
		},
		"only in a program from upstream": func(e *env) {
			e.must(e.st.SetBundled(e.t.Context(), "trick77-radar", "1.0.0", store.PartSBOM, []store.Bundled{{Component: comp,
				Ecosystem: "Go", Name: comp, Version: "v0.20.0", Upstream: "cosign"}}))
		},
		"fixed by a release not deployed yet": func(e *env) { e.exec(`UPDATE finding SET deploy = '1.2.0'`) },
		"scan pending":                        func(e *env) { e.scan("trick77-radar", "") },
		"no repo":                             func(e *env) { e.must(e.st.SetProductRepo(e.t.Context(), "trick77-radar", "")) },
		"not baselined":                       func(e *env) { e.exec(`UPDATE product SET baseline_at = NULL`) },
		"watchlist":                           func(e *env) { e.exec(`UPDATE product SET origin = 'file'`) },
		"text the receiver refuses": func(e *env) {
			e.finding("radar", vuln1, "1.0.0", store.LevelSoon, strings.Repeat("9", hook.MaxField+1))
		},
		"no hook": func(e *env) { e.opts.Hook = false },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.finding("radar", vuln1, "1.0.0", store.LevelSoon, "0.23.0")
			set(e)
			e.run()
			e.want()
		})
	}
}

func (e *env) exec(query string) {
	e.t.Helper()
	_, err := e.st.DB().ExecContext(e.t.Context(), query)
	e.must(err)
}
