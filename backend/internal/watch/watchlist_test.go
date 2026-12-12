package watch

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func write(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "watchlist.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoad_example(t *testing.T) {
	w, err := Load(filepath.Join("..", "..", "..", "watchlist.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, p := range w.Products {
		ids = append(ids, p.ID)
	}
	if want := []string{"litellm", "spring-boot", "java", "php", "moodle", "wordpress", "traefik", "sonarr",
		"nginx"}; !reflect.DeepEqual(ids, want) {
		t.Fatalf("ids = %v, want %v", ids, want)
	}
	if got := w.Products[1].Components; !reflect.DeepEqual(got, DefaultBootComponents()) {
		t.Errorf("spring-boot components = %v, want the defaults", got)
	}
	if p := w.Products[2]; p.Distribution != DefaultDistribution {
		t.Errorf("java = %+v, want the default distribution", p)
	}
}

func TestLoad_fileFaults(t *testing.T) {
	for _, tc := range []struct {
		name, path, want string
	}{
		{"missing", filepath.Join("testdata", "missing.yaml"), "no such file"},
		{"two documents", filepath.Join("testdata", "two-documents.yaml"), "more than one YAML document"},
		{"unknown key", write(t, "products:\n  - id: php\n    name: PHP\n    kind: php\n    colour: red\n"), "colour"},
		{"invalid", write(t, "products: []\n"), "no products"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(tc.path)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestValidate_faults(t *testing.T) {
	ok := func(mod func(*Product)) Watchlist {
		p := Product{ID: "x", Name: "X", Kind: KindPHP}
		mod(&p)
		return Watchlist{Products: []Product{p}}
	}
	boot := func(cs ...Component) Watchlist {
		return Watchlist{Products: []Product{{ID: "boot", Name: "Boot", Kind: KindMavenBoot, Components: cs}}}
	}
	for _, tc := range []struct {
		name string
		w    Watchlist
		want string
	}{
		{"no products", Watchlist{}, "no products"},
		{"bad id", ok(func(p *Product) { p.ID = "Bad_ID" }), "product Bad_ID: id"},
		{"duplicate id", Watchlist{Products: []Product{
			{ID: "a", Name: "A", Kind: KindPHP}, {ID: "a", Name: "A2", Kind: KindPHP},
		}}, "product a: duplicate id"},
		{"unknown kind", ok(func(p *Product) { p.Kind = "npm" }), `unknown kind "npm"`},
		{"duplicate running", ok(func(p *Product) { p.Running = []string{"1.0", "1.0"} }), `"1.0" listed twice`},
		{"kind needs a field", ok(func(p *Product) { p.Kind = KindPyPI }), "kind pypi needs package"},
		{"field foreign to kind", ok(func(p *Product) { p.Kind, p.Package, p.Major = KindGo, "github.com/a/b", 3 }),
			"major does not belong to kind go"},
		{"go package no module path", ok(func(p *Product) { p.Kind, p.Package = KindGo, "traefik/traefik" }),
			"kind go needs package as a module path"},
		{"bad eol slug", ok(func(p *Product) { p.Kind, p.Repo, p.EOL = KindGitHub, "a/b", "Nginx!" }),
			"eol: want an endoflife.date product slug"},
		{"bad cpe", ok(func(p *Product) { p.Kind, p.Repo, p.CPEs = KindGitHub, "a/b", []string{"nginx"} }),
			"cpes: want vendor:product"},
		{"bad version_env", ok(func(p *Product) { p.VersionEnv, p.Images = "PHP", []string{"**/php"} }),
			"version_env: want an image variable ending in _VERSION"},
		{"bad plugin slug", ok(func(p *Product) { p.Kind, p.Plugins = KindWordPress, []string{"Elementor Pro"} }),
			"wordpress.org slug"},
		{"component without packages", boot(Component{Name: "a"}), `component "a" has no packages`},
		{"package not group:artifact", boot(Component{Name: "a", Packages: []string{"ga"}}), `package "ga"`},
		{"bad registry", ok(func(p *Product) { p.Registry = "ghcr.io/org/app:1.0" }), "registry: "},
		{"image with tag", ok(func(p *Product) { p.Images = []string{"ghcr.io/org/app:1.0"} }), "tag or digest"},
		{"inner **", ok(func(p *Product) { p.Images = []string{"ghcr.io/**/app"} }), "** is only allowed"},
		{"image in two products", Watchlist{Products: []Product{
			{ID: "a", Name: "A", Kind: KindPHP, Images: []string{"**/app"}},
			{ID: "b", Name: "B", Kind: KindPHP, Images: []string{"**/app"}},
		}}, `product b: image pattern "**/app" is also listed by product a`},
		{"image in two products reading the same variable", Watchlist{Products: []Product{
			{ID: "a", Name: "A", Kind: KindWordPress, Images: []string{"**/wordpress"}},
			{ID: "b", Name: "B", Kind: KindPHP, VersionEnv: "PHP_VERSION", Images: []string{"**/wordpress"}},
			{ID: "c", Name: "C", Kind: KindPHP, VersionEnv: "PHP_VERSION", Images: []string{"**/wordpress"}},
		}}, `products b and c read the same variable`},
		{"short interval", Watchlist{Products: ok(func(*Product) {}).Products, Intervals: map[string]string{"osv": "30s"}},
			"shorter than 1m0s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.w.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestValidate_reportsEveryFault(t *testing.T) {
	w := Watchlist{Products: []Product{
		{ID: "a", Name: "", Kind: KindPHP},
		{ID: "b", Name: "B", Kind: KindPyPI},
	}}
	err := w.Validate()
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{"product a: name is empty", "product b: kind pypi needs package"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to mention %q", err, want)
		}
	}
}

// Every kind, image patterns shared where a rule allows it: JDKs of other majors, Go modules of other majors, and a
// product reading a variable beside the image's primary product.
func TestValidate_acceptsEveryKind(t *testing.T) {
	w := Watchlist{Products: []Product{
		{ID: "py", Name: "Py", Kind: KindPyPI, Package: "requests", Repo: "psf/requests", Running: []string{"2.0"},
			Images: []string{"**/requests"}},
		{ID: "boot", Name: "Boot", Kind: KindMavenBoot, Components: DefaultBootComponents()},
		{ID: "jdk", Name: "JDK", Kind: KindJDK, Major: 21, Distribution: "zulu", Images: []string{"**/azul/zulu-openjdk"}},
		{ID: "jdk25", Name: "JDK 25", Kind: KindJDK, Major: 25, Distribution: "zulu",
			Images: []string{"**/azul/zulu-openjdk"}},
		{ID: "php", Name: "PHP", Kind: KindPHP, Images: []string{"docker.io/library/php"}},
		{ID: "moodle", Name: "Moodle", Kind: KindPackagist, Package: "moodle/moodle", Images: []string{"**/moodle"}},
		{ID: "wp", Name: "WP", Kind: KindWordPress, Plugins: []string{"elementor", "akismet"},
			Images: []string{"**/wordpress"}},
		{ID: "traefik", Name: "Traefik", Kind: KindGo, Package: "github.com/traefik/traefik/v3", Repo: "traefik/traefik",
			EOL: "traefik", Images: []string{"**/traefik"}},
		{ID: "traefik2", Name: "Traefik 2", Kind: KindGo, Package: "github.com/traefik/traefik/v2",
			Images: []string{"**/traefik"}},
		{ID: "tailscale", Name: "Tailscale", Kind: KindGo, Package: "tailscale.com"},
		{ID: "nginx", Name: "nginx", Kind: KindGitHub, Repo: "nginx/nginx", EOL: "nginx", VersionEnv: "NGINX_VERSION",
			Images: []string{"**/nginx"}, CPEs: []string{"f5:nginx", "a.b-c:d_e"}},
		{ID: "php-env", Name: "PHP env", Kind: KindPHP, VersionEnv: "PHP_VERSION", Images: []string{"**/wordpress"}},
	}, Intervals: map[string]string{"osv": "1m"}}
	if err := w.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestGoModuleMajors(t *testing.T) {
	for module, want := range map[string][]int{
		"github.com/traefik/traefik/v3": {3},
		"github.com/traefik/traefik":    {0, 1},
		"gopkg.in/yaml.v3":              {3},
	} {
		if got := GoModuleMajors(module); !reflect.DeepEqual(got, want) {
			t.Errorf("GoModuleMajors(%q) = %v, want %v", module, got, want)
		}
	}
}

// Go and GitHub running versions lose a leading v, so they match the release lists; other kinds keep theirs.
func TestLoad_runningLosesTheV(t *testing.T) {
	w, err := Load(write(t, "products:\n  - id: traefik\n    name: Traefik\n    kind: go\n"+
		"    package: github.com/traefik/traefik/v3\n    running: [\"v3.8.0\", \"V3.7.0\"]\n"+
		"  - id: sonarr\n    name: Sonarr\n    kind: github\n    repo: Sonarr/Sonarr\n    running: [\"v4.0.1.2\"]\n"+
		"  - id: php\n    name: PHP\n    kind: php\n    running: [\"v8.3.0\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	var got [][]string
	for _, p := range w.Products {
		got = append(got, p.Running)
	}
	if want := [][]string{{"3.8.0", "3.7.0"}, {"4.0.1.2"}, {"v8.3.0"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("running = %v, want %v", got, want)
	}
}
