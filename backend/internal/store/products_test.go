package store

import (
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
		{"go", watch.Product{ID: "traefik", Kind: watch.KindGo, Package: "github.com/traefik/traefik/v3"},
			[][2]string{{"Go", "github.com/traefik/traefik/v3"}}},
		{"github", watch.Product{ID: "sonarr", Kind: watch.KindGitHub, Repo: "Sonarr/Sonarr"},
			[][2]string{{"GitHub", "sonarr/sonarr"}}},
		{"jdk", watch.Product{ID: "java", Kind: watch.KindJDK, Major: 25, Distribution: "temurin"},
			[][2]string{{"JDK", "temurin-25"}}},
		{"wordpress without plugins", watch.Product{ID: "wp", Kind: watch.KindWordPress, Plugins: []string{"elementor"}},
			[][2]string{{"WordPress", "core"}}},
		{"maven-boot", watch.Product{ID: "boot", Kind: watch.KindMavenBoot, Components: watch.DefaultBootComponents()},
			[][2]string{
				{"Maven", "org.springframework.boot:spring-boot"},
				{"Maven", "org.springframework.boot:spring-boot-autoconfigure"},
				{"Maven", "org.springframework.boot:spring-boot-actuator"},
			}},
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

func TestSyncWatchlist_keepsEOL(t *testing.T) {
	s := open(t)
	p := watch.Product{ID: "traefik", Name: "Traefik", Kind: watch.KindGo, Package: "github.com/traefik/traefik/v3"}
	for _, eol := range []string{"traefik", ""} {
		p.EOL = eol
		if err := s.SyncWatchlist(t.Context(), watch.Watchlist{Products: []watch.Product{p}}, time.Unix(1, 0)); err != nil {
			t.Fatal(err)
		}
		ps, err := s.Products(t.Context())
		if err != nil || len(ps) != 1 || ps[0].EOL != eol {
			t.Fatalf("products = %+v, %v; want eol %q", ps, err, eol)
		}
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
	if !reflect.DeepEqual(p.CPEs, []string{"f5:nginx_open_source", "f5:nginx"}) {
		t.Errorf("caller's slice sorted in place: %v", p.CPEs)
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
	if err := s.SetNVDCPEs(ctx, "gone", want); err != nil {
		t.Errorf("unknown product: %v", err)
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

// A changed repo or kind forgets the full fetch; a github product's old package loses its NVD entries.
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
		{"kind", func(p *watch.Product) { p.Kind, p.CPEs, p.Package = watch.KindPyPI, nil, "nginx" }, true},
		{"name", func(p *watch.Product) { p.Name = "NGINX" }, false},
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
	// A round trip through another kind leaves no marker behind.
	s := open(t)
	sync(s, nginx)
	if err := s.SetNVDCPEs(ctx, "nginx", nginx.CPEs); err != nil {
		t.Fatal(err)
	}
	pypi := nginx
	pypi.Kind, pypi.CPEs, pypi.Package = watch.KindPyPI, nil, "nginx"
	sync(s, pypi)
	sync(s, nginx)
	if got := marker(s); got != nil {
		t.Errorf("after a kind round trip marker = %v", got)
	}
}

func TestClearComponentBaseline(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	p := watch.Product{ID: "nginx", Name: "nginx", Kind: watch.KindGitHub, Repo: "nginx/nginx"}
	if err := s.SyncWatchlist(ctx, watch.Watchlist{Products: []watch.Product{p}}, time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetBaseline(ctx, "nginx", time.Unix(2, 0)); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearComponentBaseline(ctx, "nginx", "nginx"); err != nil {
		t.Fatal(err)
	}
	if cb, err := s.ComponentBaselines(ctx, "nginx"); err != nil || len(cb) != 0 {
		t.Errorf("component baselines = %v, %v", cb, err)
	}
}

func TestSyncWatchlist_keepsCPEs(t *testing.T) {
	s := open(t)
	p := watch.Product{ID: "nginx", Name: "nginx", Kind: watch.KindGitHub, Repo: "nginx/nginx"}
	for _, cpes := range [][]string{{"f5:nginx", "f5:nginx_open_source"}, {"f5:nginx"}, nil} {
		p.CPEs = cpes
		if err := s.SyncWatchlist(t.Context(), watch.Watchlist{Products: []watch.Product{p}}, time.Unix(1, 0)); err != nil {
			t.Fatal(err)
		}
		ps, err := s.Products(t.Context())
		if err != nil || len(ps) != 1 || !reflect.DeepEqual(ps[0].CPEs, cpes) {
			t.Fatalf("products = %+v, %v; want cpes %v", ps, err, cpes)
		}
	}
}
