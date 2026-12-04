package store

import (
	"reflect"
	"testing"
	"time"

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
