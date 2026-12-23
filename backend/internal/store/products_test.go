package store

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
	"github.com/trick77/radar/internal/watch"
)

func TestSelfPackages(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    watch.Product
		want [][2]string
	}{
		{"pypi", watch.Product{ID: "litellm", Kind: watch.KindPyPI, Package: "litellm"}, [][2]string{{"PyPI", "litellm"}}},
		{"github", watch.Product{ID: "sonarr", Kind: watch.KindGitHub, Repo: "Sonarr/Sonarr"},
			[][2]string{{"GitHub", "sonarr/sonarr"}}},
		{"maven-boot without spring-boot", watch.Product{ID: "boot", Kind: watch.KindMavenBoot,
			Components: []watch.Component{{Name: "jackson", Packages: []string{"g:a"}}}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := SelfPackages(tc.p); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("SelfPackages = %v, want %v", got, tc.want)
			}
		})
	}
}

// The fully fetched CPE set is the poller's: stored sorted, untouched by a watchlist sync, cleared with nil.
func TestSetNVDCPEs(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	p := watch.Product{ID: "nginx", Name: "nginx", Kind: watch.KindGitHub, Repo: "nginx/nginx",
		CPEs: []string{"f5:nginx_open_source", "f5:nginx"}}
	wl := watch.Watchlist{Products: []watch.Product{p}}
	if _, err := s.SyncWatchlist(ctx, wl, time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	nvd := func() []string {
		t.Helper()
		ps, err := s.Products(ctx)
		if err != nil || len(ps) != 1 {
			t.Fatal(ps, err)
		}
		return ps[0].NVDCPEs
	}
	if got := nvd(); got != nil {
		t.Errorf("before a fetch = %v", got)
	}
	if err := s.SetNVDCPEs(ctx, "nginx", p.CPEs); err != nil {
		t.Fatal(err)
	}
	want := []string{"f5:nginx", "f5:nginx_open_source"}
	if got := nvd(); !reflect.DeepEqual(got, want) {
		t.Errorf("after a fetch = %v, want %v", got, want)
	}
	if _, err := s.SyncWatchlist(ctx, wl, time.Unix(2, 0)); err != nil {
		t.Fatal(err)
	}
	if got := nvd(); !reflect.DeepEqual(got, want) {
		t.Errorf("after a sync = %v, want it kept", got)
	}
	if err := s.SetNVDCPEs(ctx, "nginx", nil); err != nil {
		t.Fatal(err)
	}
	if got := nvd(); got != nil {
		t.Errorf("cleared = %v", got)
	}
}

// nvdAffected stores an NVD record of id naming pkgs and returns a reader of the packages it still names.
func nvdAffected(t *testing.T, s *Store, id string, pkgs ...source.PackageRef) func() []source.PackageRef {
	t.Helper()
	a := source.Advisory{Source: "nvd", ID: id, Summary: "s"}
	for _, p := range pkgs {
		a.Affected = append(a.Affected, source.Affected{Package: p, Ranges: []vercmp.Range{{Fixed: "1.31.9"}}})
	}
	vulnID, _, err := s.UpsertAdvisory(t.Context(), a, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	return func() []source.PackageRef {
		t.Helper()
		recs, err := s.Records(t.Context(), vulnID)
		if err != nil || len(recs) != 1 {
			t.Fatal(recs, err)
		}
		var out []source.PackageRef
		for _, e := range recs[0].Affected {
			out = append(out, e.Package)
		}
		return out
	}
}

func TestResetNVD(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	nginx := source.PackageRef{Ecosystem: "GitHub", Name: "nginx/nginx"}
	php := source.PackageRef{Ecosystem: "PHP", Name: "php"}
	wl := watch.Watchlist{Products: []watch.Product{
		{ID: "nginx", Name: "nginx", Kind: watch.KindGitHub, Repo: "nginx/nginx", CPEs: []string{"f5:nginx"}},
		{ID: "mirror", Name: "mirror", Kind: watch.KindGitHub, Repo: "Nginx/Nginx", CPEs: []string{"f5:nginx"}},
		{ID: "other", Name: "other", Kind: watch.KindGitHub, Repo: "a/b", CPEs: []string{"a:b"}},
	}}
	if _, err := s.SyncWatchlist(ctx, wl, time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"nginx", "mirror", "other"} {
		if err := s.SetNVDCPEs(ctx, id, []string{"f5:nginx"}); err != nil {
			t.Fatal(err)
		}
	}
	both := nvdAffected(t, s, "CVE-2026-1", nginx, php)
	only := nvdAffected(t, s, "CVE-2026-2", nginx)
	// Another source's record of the package is not NVD's to drop.
	ghsa, _, err := s.UpsertAdvisory(ctx, source.Advisory{Source: "ghsa", ID: "GHSA-x", Summary: "s",
		Affected: []source.Affected{{Package: nginx}}}, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}

	if err := s.ResetNVD(ctx, nginx); err != nil {
		t.Fatal(err)
	}
	if got := both(); !reflect.DeepEqual(got, []source.PackageRef{php}) {
		t.Errorf("CVE-2026-1 names %v, want php alone", got)
	}
	if got := only(); len(got) != 0 {
		t.Errorf("CVE-2026-2 names %v, want nothing", got)
	}
	if recs, _ := s.Records(ctx, ghsa); len(recs) != 1 || len(recs[0].Affected) != 1 {
		t.Errorf("ghsa record = %+v, want it untouched", recs)
	}
	ps, err := s.Products(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		if want := p.ID == "other"; (p.NVDCPEs != nil) != want {
			t.Errorf("%s marker = %v", p.ID, p.NVDCPEs)
		}
	}
}

// A changed repo forgets the full fetch and the old package loses its NVD entries; a case-only change keeps them.
func TestSyncWatchlist_packageChangeResetsNVD(t *testing.T) {
	ctx := t.Context()
	nginx := watch.Product{ID: "nginx", Name: "nginx", Kind: watch.KindGitHub, Repo: "nginx/nginx",
		CPEs: []string{"f5:nginx"}}
	sync := func(s *Store, p watch.Product) {
		t.Helper()
		if _, err := s.SyncWatchlist(ctx, watch.Watchlist{Products: []watch.Product{p}}, time.Unix(1, 0)); err != nil {
			t.Fatal(err)
		}
	}
	marker := func(s *Store) []string {
		t.Helper()
		ps, err := s.Products(ctx)
		if err != nil || len(ps) != 1 {
			t.Fatal(ps, err)
		}
		return ps[0].NVDCPEs
	}
	for _, tc := range []struct {
		name   string
		change func(p *watch.Product)
		reset  bool
	}{
		{"repo", func(p *watch.Product) { p.Repo = "f5/nginx" }, true},
		{"repo case only", func(p *watch.Product) { p.Repo = "NGINX/nginx" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := open(t)
			sync(s, nginx)
			if err := s.SetNVDCPEs(ctx, "nginx", nginx.CPEs); err != nil {
				t.Fatal(err)
			}
			affected := nvdAffected(t, s, "CVE-2026-1", source.PackageRef{Ecosystem: "GitHub", Name: "nginx/nginx"})
			p := nginx
			tc.change(&p)
			sync(s, p)
			if got := marker(s); (got == nil) != tc.reset {
				t.Errorf("marker = %v, want reset %v", got, tc.reset)
			}
			if got := affected(); (len(got) == 0) != tc.reset {
				t.Errorf("old package entries = %v, want dropped %v", got, tc.reset)
			}
		})
	}
}

// An image product is not the watchlist's: a sync that does not list it keeps it with its findings, mute and
// baseline, while a watchlist product taken off the list still goes.
func TestSyncWatchlist_keepsImageProducts(t *testing.T) {
	s := imageStore(t)
	ctx := t.Context()
	const pid = "trick77-radar-agent"
	if err := s.SetBaseline(ctx, pid, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.SetBundled(ctx, pid, "1.0", PartSBOM, []Bundled{{Component: "golang.org/x/net", Ecosystem: "Go",
		Name: "golang.org/x/net", Version: "0.1.0"}}); err != nil {
		t.Fatal(err)
	}
	vulnID, _ := upsert(t, s, source.Advisory{Source: "osv", ID: "GO-2026-1"}, t0)
	f := Finding{VulnID: vulnID, ProductID: pid, Component: "golang.org/x/net", Running: "1.0", Version: "0.1.0",
		Verdict: VerdictAffected, Level: LevelSoon, FirstSeen: t0, LastSeen: t0}
	if _, _, err := s.SaveFinding(ctx, &f); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMute(ctx, Mute{FindingID: f.ID, MutedAt: t0, Level: LevelSoon}); err != nil {
		t.Fatal(err)
	}

	if _, err := s.SyncWatchlist(ctx, load(t, hostsWatchlist), t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SyncWatchlist(ctx, watch.Watchlist{}, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	ps, err := s.Products(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(ps, func(p Product) string { return p.ID }); !reflect.DeepEqual(got, []string{pid}) {
		t.Fatalf("products = %v, want only the image product", got)
	}
	if p := ps[0]; p.Origin != OriginImage || p.BaselineAt == nil || !p.BaselineAt.Equal(t0) {
		t.Errorf("image product = %+v", p)
	}
	if _, ok, err := s.Mute(ctx, f.ID); err != nil || !ok {
		t.Errorf("mute = %v, %v", ok, err)
	}
	if got, ok, err := s.Finding(ctx, f.ID); err != nil || !ok || got.ResolvedAt != nil {
		t.Errorf("finding = %+v, %v, %v", got, ok, err)
	}
	if comps, cvs := bundledState(t, s, pid); len(comps) != 1 || len(cvs) != 1 {
		t.Errorf("bundled = %v %v", comps, cvs)
	}
}

// A watchlist product whose id an image product holds takes the row over: it is the watchlist's now.
func TestSyncWatchlist_takesOverImageProduct(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addImageProduct(t, s, "litellm", "ghcr.io/trick77/litellm")
	if err := s.SetBundled(ctx, "litellm", "1.0", PartSBOM, []Bundled{{Component: "deb:zlib", Ecosystem: "Debian",
		Name: "zlib", Version: "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetComponentBaseline(ctx, "litellm", "deb:zlib", t0); err != nil {
		t.Fatal(err)
	}
	if err := s.PutImageScan(ctx, ImageScan{ProductID: "litellm", Digest: "sha256:1", SBOMStatus: "ok"}); err != nil {
		t.Fatal(err)
	}
	ignored, err := s.SyncWatchlist(ctx, load(t, hostsWatchlist), t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if rv := running(t, s, "litellm"); len(rv) != 0 || !reflect.DeepEqual(ignored, []string{"litellm"}) {
		t.Errorf("running = %v, ignored = %v; want a known product not seeded", rv, ignored)
	}
	ps, err := s.Products(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(ps, func(p Product) string { return p.ID + ":" + p.Origin + ":" + p.Kind + ":" + p.Image }); !reflect.DeepEqual(got,
		[]string{"litellm:file:pypi:", "php:file:php:"}) {
		t.Errorf("products = %v", got)
	}
	if p := ps[0]; p.Position != 0 || !p.FirstSeen.Equal(t0) {
		t.Errorf("litellm = %+v, want position 0 and the first_seen of the image product", p)
	}
	if got, _ := componentView(t, s, "litellm"); !reflect.DeepEqual(got,
		[]pkgView{{"litellm", RoleSelf, []string{"PyPI:litellm"}}}) {
		t.Errorf("components = %v", got)
	}
	if n := count(t, s, `SELECT (SELECT count(*) FROM component_version WHERE product_id = 'litellm') +
		(SELECT count(*) FROM image_scan WHERE product_id = 'litellm') +
		(SELECT count(*) FROM component_baseline WHERE product_id = 'litellm')`); n != 0 {
		t.Errorf("%d image rows left", n)
	}
	if _, err := s.UpsertImageProduct(ctx, ImageProduct{ID: "litellm", Name: "litellm", Image: "ghcr.io/trick77/litellm"},
		t0); !errors.Is(err, ErrProductTaken) {
		t.Errorf("upsert after takeover = %v, want ErrProductTaken", err)
	}
}

// A version set in the UI survives every later sync of the file, which seeds only a product new to Radar.
func TestSyncWatchlist_keepsManualVersions(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	wl := load(t, hostsWatchlist)
	sync := func(at time.Time) []string {
		t.Helper()
		ignored, err := s.SyncWatchlist(ctx, wl, at)
		if err != nil {
			t.Fatal(err)
		}
		return ignored
	}
	if ignored := sync(t0); len(ignored) != 0 {
		t.Errorf("first sync ignored %v", ignored)
	}
	if rv := running(t, s, "litellm"); len(rv) != 1 || rv["1.0/manual"].Hosts != 0 ||
		!rv["1.0/manual"].Since.Equal(t0) || rv["1.0/manual"].JudgedAt != nil {
		t.Errorf("seeded = %+v, want 1.0 since t0, not judged", rv)
	}
	if ignored := sync(t0.Add(time.Hour)); len(ignored) != 0 {
		t.Errorf("sync of the same versions ignored %v", ignored)
	}

	t1 := t0.Add(2 * time.Hour)
	if _, err := s.SetManualRunning(ctx, "litellm", "1.0", "1.1", t1); err != nil {
		t.Fatal(err)
	}
	if ignored := sync(t1.Add(time.Hour)); !reflect.DeepEqual(ignored, []string{"litellm"}) {
		t.Errorf("ignored = %v, want litellm", ignored)
	}
	if rv := running(t, s, "litellm"); len(rv) != 1 || !rv["1.1/manual"].Since.Equal(t1) {
		t.Errorf("after replace and sync = %+v, want 1.1 since t1 alone", rv)
	}

	if _, err := s.SetManualRunning(ctx, "litellm", "1.1", "", t1); err != nil {
		t.Fatal(err)
	}
	if ignored := sync(t1.Add(2 * time.Hour)); !reflect.DeepEqual(ignored, []string{"litellm"}) {
		t.Errorf("ignored = %v, want litellm", ignored)
	}
	if rv := running(t, s, "litellm"); len(rv) != 0 {
		t.Errorf("after remove and sync = %+v, want none", rv)
	}

	// php names no running:, so its versions are never reported as ignored.
	if _, err := s.SetManualRunning(ctx, "php", "", "8.3.1", t1); err != nil {
		t.Fatal(err)
	}
	if ignored := sync(t1.Add(3 * time.Hour)); !reflect.DeepEqual(ignored, []string{"litellm"}) {
		t.Errorf("ignored = %v, want litellm alone", ignored)
	}
}

func TestSetManualRunning(t *testing.T) {
	s := imageStore(t)
	ctx := t.Context()
	t1, t2 := t0.Add(time.Hour), t0.Add(2*time.Hour)
	set := func(from, to string, at time.Time, wantFirst bool, want ...string) {
		t.Helper()
		isFirst, err := s.SetManualRunning(ctx, "php", from, to, at)
		if err != nil {
			t.Fatal(err)
		}
		if isFirst != wantFirst {
			t.Errorf("%q -> %q: first = %v, want %v", from, to, isFirst, wantFirst)
		}
		got := dump(t, s.DB(), `SELECT version, hosts, since, judged_at FROM running_version
			WHERE product_id = 'php' AND source = 'manual' ORDER BY version`)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q -> %q: rows = %v, want %v", from, to, got, want)
		}
	}
	row := func(version string, since time.Time, judged string) string {
		return version + "|0|" + itoa(since.Unix()) + "|" + judged
	}
	judged := itoa(t1.Unix())

	set("", "8.3", t0, true, row("8.3", t0, "NULL"))
	if err := s.MarkJudged(ctx, "php", []string{"8.3"}, t1); err != nil {
		t.Fatal(err)
	}
	set("", "8.3", t1, false, row("8.3", t0, judged))
	set("8.3", "8.3", t1, false, row("8.3", t0, judged))
	set("", "8.4", t1, false, row("8.3", t0, judged), row("8.4", t1, "NULL"))
	set("8.4", "8.3", t2, false, row("8.3", t0, judged))
	set("8.3", "8.5", t2, false, row("8.5", t2, "NULL"))

	for _, tc := range []struct {
		name, product, from, to string
		want                    error
	}{
		{"unknown product", "nope", "", "1.0", ErrNotFound},
		{"image product", "trick77-radar-agent", "", "1.0", ErrNotManual},
		{"from gone", "php", "8.3", "8.6", ErrConflict},
		{"remove gone", "php", "8.3", "", ErrConflict},
		{"nothing asked", "php", "", "", ErrConflict},
	} {
		if _, err := s.SetManualRunning(ctx, tc.product, tc.from, tc.to, t2); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
	if n := count(t, s, `SELECT count(*) FROM running_version`); n != 1 {
		t.Errorf("%d rows after refused calls, want 1", n)
	}
	set("8.5", "", t2, false)
	set("", "8.6", t2, true, row("8.6", t2, "NULL"))

	// A version only a host reports is no manual one, but the product is not without versions.
	if _, err := s.DB().ExecContext(ctx, `UPDATE running_version SET source = 'agent'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetManualRunning(ctx, "php", "8.6", "", t2); !errors.Is(err, ErrConflict) {
		t.Errorf("remove of an agent version: err = %v, want ErrConflict", err)
	}
	set("", "8.7", t2, false, row("8.7", t2, "NULL"))
}

func TestMarkJudged(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	wl := watch.Watchlist{Products: []watch.Product{
		{ID: "php", Name: "PHP", Kind: watch.KindPHP, Running: []string{"8.3", "8.4", "8.5"}},
		{ID: "php2", Name: "PHP 2", Kind: watch.KindPHP, Running: []string{"8.3"}},
	}}
	if _, err := s.SyncWatchlist(ctx, wl, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO running_version (product_id, version, source, hosts, since)
		VALUES ('php', '8.3', 'agent', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	t1, t2 := t0.Add(time.Hour), t0.Add(2*time.Hour)
	for _, step := range []struct {
		versions []string
		at       time.Time
	}{{nil, t0}, {[]string{"8.3"}, t1}, {[]string{"8.3", "8.4", "9.0"}, t2}} {
		if err := s.MarkJudged(ctx, "php", step.versions, step.at); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]*time.Time{}
	for _, id := range []string{"php", "php2"} {
		for k, v := range running(t, s, id) {
			got[id+"/"+k] = v.JudgedAt
		}
	}
	want := map[string]*time.Time{"php/8.3/manual": &t1, "php/8.3/agent": &t1, "php/8.4/manual": &t2,
		"php/8.5/manual": nil, "php2/8.3/manual": nil}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("judged = %v, want %v", got, want)
	}
}

// A judged mark speaks for the packages judged then: a sync that changes them clears it, for every source.
func TestSyncWatchlist_packageChangeClearsJudged(t *testing.T) {
	ctx := t.Context()
	app := watch.Product{ID: "app", Name: "App", Kind: watch.KindGitHub, Repo: "acme/app", Running: []string{"1.0"}}
	other := watch.Product{ID: "php", Name: "PHP", Kind: watch.KindPHP, Running: []string{"8.3"}}
	for _, tc := range []struct {
		name    string
		change  func(p *watch.Product)
		cleared bool
	}{
		{"other package", func(p *watch.Product) { p.Repo = "acme/fork" }, true},
		{"name only", func(p *watch.Product) { p.Name = "Renamed" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := open(t)
			sync := func(p watch.Product) {
				t.Helper()
				if _, err := s.SyncWatchlist(ctx, watch.Watchlist{Products: []watch.Product{p, other}}, t0); err != nil {
					t.Fatal(err)
				}
			}
			sync(app)
			if _, err := s.DB().ExecContext(ctx, `INSERT INTO running_version (product_id, version, source, hosts, since)
				VALUES ('app', '1.1', 'agent', 1, 1)`); err != nil {
				t.Fatal(err)
			}
			for id, vs := range map[string][]string{"app": {"1.0", "1.1"}, "php": {"8.3"}} {
				if err := s.MarkJudged(ctx, id, vs, t0); err != nil {
					t.Fatal(err)
				}
			}
			p := app
			tc.change(&p)
			sync(p)
			rv := running(t, s, "app")
			if len(rv) != 2 {
				t.Fatalf("running = %+v, want both versions kept", rv)
			}
			for k, v := range rv {
				if (v.JudgedAt == nil) != tc.cleared {
					t.Errorf("%s judged at %v, want cleared %v", k, v.JudgedAt, tc.cleared)
				}
			}
			if running(t, s, "php")["8.3/manual"].JudgedAt == nil {
				t.Error("the other product lost its mark")
			}
		})
	}
}

func TestSyncWatchlist_takeoverClearsJudged(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	addImageProduct(t, s, "litellm", "ghcr.io/trick77/litellm")
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO running_version (product_id, version, source, hosts, since, judged_at)
		VALUES ('litellm', '1.0', 'agent', 1, 1, 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SyncWatchlist(ctx, load(t, hostsWatchlist), t0); err != nil {
		t.Fatal(err)
	}
	if rv, ok := running(t, s, "litellm")["1.0/agent"]; !ok || rv.JudgedAt != nil {
		t.Errorf("running = %+v, %v; want 1.0 kept, not judged", rv, ok)
	}
}
