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
	if err := s.SyncWatchlist(ctx, wl, time.Unix(1, 0)); err != nil {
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
	if err := s.SyncWatchlist(ctx, wl, time.Unix(2, 0)); err != nil {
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
	if err := s.SyncWatchlist(ctx, wl, time.Unix(1, 0)); err != nil {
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
		if err := s.SyncWatchlist(ctx, watch.Watchlist{Products: []watch.Product{p}}, time.Unix(1, 0)); err != nil {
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

	if err := s.SyncWatchlist(ctx, load(t, hostsWatchlist), t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncWatchlist(ctx, watch.Watchlist{}, t0.Add(2*time.Hour)); err != nil {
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
	if err := s.SyncWatchlist(ctx, load(t, hostsWatchlist), t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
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
