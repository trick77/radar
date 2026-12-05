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
	if p := w.Products[0]; p.Kind != KindPyPI || p.Package != "litellm" || p.Repo != "BerriAI/litellm" || p.Note != "proxy" ||
		!reflect.DeepEqual(p.Running, []string{"1.98.1"}) || p.Registry != "ghcr.io/berriai/litellm-non_root" {
		t.Errorf("litellm = %+v", p)
	}
	if got := w.Products[1].Components; !reflect.DeepEqual(got, DefaultBootComponents()) {
		t.Errorf("spring-boot components = %v, want the defaults", got)
	}
	if p := w.Products[2]; p.Name != "Java 25" || p.Major != 25 || p.Distribution != DefaultDistribution {
		t.Errorf("java = %+v", p)
	}
	if p := w.Products[4]; p.Kind != KindPackagist || p.Package != "moodle/moodle" {
		t.Errorf("moodle = %+v", p)
	}
	if p := w.Products[5]; !reflect.DeepEqual(p.Plugins, []string{"elementor"}) || p.Repo != "WordPress/wordpress-develop" {
		t.Errorf("wordpress = %+v", p)
	}
	if p := w.Products[6]; p.Kind != KindGo || p.Package != "github.com/traefik/traefik/v3" || p.Repo != "traefik/traefik" ||
		p.EOL != "traefik" {
		t.Errorf("traefik = %+v", p)
	}
	if p := w.Products[7]; p.Kind != KindGitHub || p.Repo != "Sonarr/Sonarr" || p.Package != "" ||
		!reflect.DeepEqual(p.Images, []string{"**/sonarr"}) {
		t.Errorf("sonarr = %+v", p)
	}
	if p := w.Products[8]; p.Kind != KindGitHub || p.Repo != "nginx/nginx" || p.VersionEnv != "NGINX_VERSION" ||
		!reflect.DeepEqual(p.CPEs, []string{"f5:nginx", "f5:nginx_open_source"}) ||
		!reflect.DeepEqual(p.Images, []string{"**/nginx"}) {
		t.Errorf("nginx = %+v", p)
	}
}

func TestLoad_keepsGivenValues(t *testing.T) {
	w, err := Load(filepath.Join("testdata", "full.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	boot := w.Products[0]
	if len(boot.Components) != 2 || boot.Components[1].Name != "jackson" {
		t.Errorf("given components replaced: %v", boot.Components)
	}
	if jdk := w.Products[1]; jdk.Distribution != "zulu" || jdk.Icon != "java" ||
		!reflect.DeepEqual(jdk.Images, []string{"**/eclipse-temurin", "docker.io/library/openjdk"}) {
		t.Errorf("jdk = %+v", jdk)
	}
	if g := w.Products[2]; g.Kind != KindGo || g.Package != "github.com/traefik/traefik/v3" || g.EOL != "traefik" ||
		!reflect.DeepEqual(g.Images, []string{"**/traefik"}) {
		t.Errorf("go = %+v", g)
	}
	if g := w.Products[3]; g.Kind != KindGitHub || g.Repo != "nginx/nginx" || g.EOL != "nginx" ||
		g.VersionEnv != "NGINX_VERSION" || !reflect.DeepEqual(g.CPEs, []string{"f5:nginx", "f5:nginx_open_source"}) ||
		!reflect.DeepEqual(g.Images, []string{"**/nginx"}) {
		t.Errorf("github = %+v", g)
	}
	if w.Intervals["osv"] != "30m" || w.Intervals["github"] != "1h" {
		t.Errorf("intervals = %v", w.Intervals)
	}
}

func TestLoad_fileFaults(t *testing.T) {
	for _, tc := range []struct {
		name, path, want string
	}{
		{"missing", filepath.Join("testdata", "missing.yaml"), "no such file"},
		{"two documents", filepath.Join("testdata", "two-documents.yaml"), "more than one YAML document"},
		{"empty", write(t, ""), "empty file"},
		{"unknown key", write(t, "products:\n  - id: php\n    name: PHP\n    kind: php\n    colour: red\n"), "colour"},
		{"bad yaml", write(t, "products: [\n"), "watchlist.yaml"},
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
		{"empty id", ok(func(p *Product) { p.ID = "" }), "product #1: id"},
		{"duplicate id", Watchlist{Products: []Product{
			{ID: "a", Name: "A", Kind: KindPHP}, {ID: "a", Name: "A2", Kind: KindPHP},
		}}, "product a: duplicate id"},
		{"empty name", ok(func(p *Product) { p.Name = " " }), "name is empty"},
		{"unknown kind", ok(func(p *Product) { p.Kind = "npm" }), `unknown kind "npm"`},
		{"bad repo", ok(func(p *Product) { p.Repo = "https://github.com/a/b" }), "repo"},
		{"empty running", ok(func(p *Product) { p.Running = []string{""} }), "running version is empty"},
		{"untrimmed running", ok(func(p *Product) { p.Running = []string{" 1.0"} }), "surrounding whitespace"},
		{"duplicate running", ok(func(p *Product) { p.Running = []string{"1.0", "1.0"} }), `"1.0" listed twice`},
		{"pypi without package", ok(func(p *Product) { p.Kind = KindPyPI }), "kind pypi needs package"},
		{"pypi with plugins", ok(func(p *Product) { p.Kind, p.Package, p.Plugins = KindPyPI, "x", []string{"y"} }),
			"plugins does not belong to kind pypi"},
		{"packagist without vendor", ok(func(p *Product) { p.Kind, p.Package = KindPackagist, "moodle" }),
			"kind packagist needs package as vendor/name"},
		{"go without package", ok(func(p *Product) { p.Kind = KindGo }), `kind go needs package as a module path, got ""`},
		{"go with a bare name", ok(func(p *Product) { p.Kind, p.Package = KindGo, "traefik" }),
			"kind go needs package as a module path"},
		{"go without a host", ok(func(p *Product) { p.Kind, p.Package = KindGo, "traefik/traefik" }),
			"kind go needs package as a module path"},
		{"go with a host alone", ok(func(p *Product) { p.Kind, p.Package = KindGo, "github.com/" }),
			"kind go needs package as a module path"},
		{"go with a space", ok(func(p *Product) { p.Kind, p.Package = KindGo, "github.com/traefik/traefik /v3" }),
			"kind go needs package as a module path"},
		{"go with a version", ok(func(p *Product) { p.Kind, p.Package = KindGo, "github.com/traefik/traefik@v3" }),
			"kind go needs package as a module path"},
		{"go with a trailing slash", ok(func(p *Product) { p.Kind, p.Package = KindGo, "github.com/traefik/traefik/" }),
			"kind go needs package as a module path"},
		{"go with major", ok(func(p *Product) { p.Kind, p.Package, p.Major = KindGo, "github.com/a/b", 3 }),
			"major does not belong to kind go"},
		{"go with plugins", ok(func(p *Product) { p.Kind, p.Package, p.Plugins = KindGo, "github.com/a/b", []string{"y"} }),
			"plugins does not belong to kind go"},
		{"go with a bad eol", ok(func(p *Product) { p.Kind, p.Package, p.EOL = KindGo, "github.com/a/b", "Traefik!" }),
			`eol: want an endoflife.date product slug, got "Traefik!"`},
		{"github without repo", ok(func(p *Product) { p.Kind = KindGitHub }), "kind github needs repo"},
		{"github with package", ok(func(p *Product) { p.Kind, p.Repo, p.Package = KindGitHub, "a/b", "x" }),
			"package does not belong to kind github"},
		{"github with major", ok(func(p *Product) { p.Kind, p.Repo, p.Major = KindGitHub, "a/b", 4 }),
			"major does not belong to kind github"},
		{"github with plugins", ok(func(p *Product) { p.Kind, p.Repo, p.Plugins = KindGitHub, "a/b", []string{"y"} }),
			"plugins does not belong to kind github"},
		{"github with a bad eol", ok(func(p *Product) { p.Kind, p.Repo, p.EOL = KindGitHub, "a/b", "Nginx!" }),
			`eol: want an endoflife.date product slug, got "Nginx!"`},
		{"image in two github products", Watchlist{Products: []Product{
			{ID: "a", Name: "A", Kind: KindGitHub, Repo: "Sonarr/Sonarr", Images: []string{"**/sonarr"}},
			{ID: "b", Name: "B", Kind: KindGitHub, Repo: "Sonarr/Sonarr", Images: []string{"**/sonarr"}},
		}}, `product b: image pattern "**/sonarr" is also listed by product a`},
		{"cpes on pypi", ok(func(p *Product) { p.Kind, p.Package, p.CPEs = KindPyPI, "x", []string{"a:b"} }),
			"cpes does not belong to kind pypi"},
		{"cpes in upper case", ok(func(p *Product) { p.Kind, p.Repo, p.CPEs = KindGitHub, "a/b", []string{"F5:nginx"} }),
			`cpes: want vendor:product, got "F5:nginx"`},
		{"cpes without vendor", ok(func(p *Product) { p.Kind, p.Repo, p.CPEs = KindGitHub, "a/b", []string{"nginx"} }),
			`cpes: want vendor:product, got "nginx"`},
		{"cpes with three parts", ok(func(p *Product) { p.Kind, p.Repo, p.CPEs = KindGitHub, "a/b", []string{"f5:nginx:1"} }),
			`cpes: want vendor:product, got "f5:nginx:1"`},
		{"five cpes", ok(func(p *Product) {
			p.Kind, p.Repo, p.CPEs = KindGitHub, "a/b", []string{"a:a", "a:b", "a:c", "a:d", "a:e"}
		}), "cpes: at most 4, got 5"},
		{"duplicate cpe", ok(func(p *Product) { p.Kind, p.Repo, p.CPEs = KindGitHub, "a/b", []string{"f5:nginx", "f5:nginx"} }),
			`cpes: "f5:nginx" listed twice`},
		{"version_env without images", ok(func(p *Product) { p.VersionEnv = "PHP_VERSION" }), "version_env: needs images"},
		{"version_env in lower case", ok(func(p *Product) { p.VersionEnv, p.Images = "php_version", []string{"**/php"} }),
			`version_env: want an image variable ending in _VERSION, got "php_version"`},
		{"version_env without the suffix", ok(func(p *Product) { p.VersionEnv, p.Images = "PHP", []string{"**/php"} }),
			`version_env: want an image variable ending in _VERSION, got "PHP"`},
		{"version_env too long", ok(func(p *Product) {
			p.VersionEnv, p.Images = strings.Repeat("A", 57)+"_VERSION", []string{"**/php"}
		}), "version_env: at most 64 characters"},
		{"version_env on maven-boot", Watchlist{Products: []Product{{ID: "boot", Name: "Boot", Kind: KindMavenBoot,
			Components: DefaultBootComponents(), VersionEnv: "BOOT_VERSION"}}},
			"version_env does not belong to kind maven-boot"},
		{"pypi with eol", ok(func(p *Product) { p.Kind, p.Package, p.EOL = KindPyPI, "x", "x" }),
			"eol does not belong to kind pypi"},
		{"jdk without major", ok(func(p *Product) { p.Kind = KindJDK }), "kind jdk needs a positive major"},
		{"jdk with package", ok(func(p *Product) { p.Kind, p.Major, p.Package = KindJDK, 21, "x" }),
			"package does not belong to kind jdk"},
		{"php with major", ok(func(p *Product) { p.Major = 8 }), "major does not belong to kind php"},
		{"php with distribution", ok(func(p *Product) { p.Distribution = "x" }), "distribution does not belong to kind php"},
		{"wordpress with components", ok(func(p *Product) {
			p.Kind, p.Components = KindWordPress, []Component{{Name: "a", Packages: []string{"g:a"}}}
		}), "components does not belong to kind wordpress"},
		{"bad plugin slug", ok(func(p *Product) { p.Kind, p.Plugins = KindWordPress, []string{"Elementor Pro"} }),
			"wordpress.org slug"},
		{"plugin named like product", ok(func(p *Product) { p.Kind, p.Plugins = KindWordPress, []string{"x"} }),
			"the product's own id"},
		{"duplicate plugin", ok(func(p *Product) { p.Kind, p.Plugins = KindWordPress, []string{"a", "a"} }),
			`plugin "a" listed twice`},
		{"empty component name", boot(Component{Packages: []string{"g:a"}}), "component name is empty"},
		{"duplicate component", boot(Component{Name: "a", Packages: []string{"g:a"}}, Component{Name: "a", Packages: []string{"g:b"}}),
			`component "a" listed twice`},
		{"component without packages", boot(Component{Name: "a"}), `component "a" has no packages`},
		{"package without colon", boot(Component{Name: "a", Packages: []string{"ga"}}), `package "ga" must be group:artifact`},
		{"package with two colons", boot(Component{Name: "a", Packages: []string{"g:a:1"}}), `package "g:a:1"`},
		{"package with empty group", boot(Component{Name: "a", Packages: []string{":a"}}), `package ":a"`},
		{"boot with images", Watchlist{Products: []Product{{ID: "boot", Name: "Boot", Kind: KindMavenBoot,
			Components: DefaultBootComponents(), Images: []string{"ghcr.io/org/app"}}}},
			"product boot: images: not supported for kind maven-boot"},
		{"boot with registry", Watchlist{Products: []Product{{ID: "boot", Name: "Boot", Kind: KindMavenBoot,
			Components: DefaultBootComponents(), Registry: "ghcr.io/org/app"}}},
			"product boot: registry: not supported for kind maven-boot"},
		{"registry glob", ok(func(p *Product) { p.Registry = "**/litellm" }), "registry: "},
		{"registry without host", ok(func(p *Product) { p.Registry = "/berriai/litellm" }), "registry: "},
		{"registry without path", ok(func(p *Product) { p.Registry = "ghcr.io" }), "registry: "},
		{"registry with tag", ok(func(p *Product) { p.Registry = "ghcr.io/org/app:1.0" }), "registry: "},
		{"empty image", ok(func(p *Product) { p.Images = []string{""} }), "image pattern is empty"},
		{"uppercase image", ok(func(p *Product) { p.Images = []string{"ghcr.io/Org/app"} }), "must be lowercase"},
		{"image with tag", ok(func(p *Product) { p.Images = []string{"ghcr.io/org/app:1.0"} }), "tag or digest"},
		{"image with digest", ok(func(p *Product) { p.Images = []string{"org/app@sha256"} }), "tag or digest"},
		{"inner **", ok(func(p *Product) { p.Images = []string{"ghcr.io/**/app"} }), "** is only allowed"},
		{"** inside a segment", ok(func(p *Product) { p.Images = []string{"**x/app"} }), "** is only allowed"},
		{"bad glob", ok(func(p *Product) { p.Images = []string{"ghcr.io/[a/app"} }), `bad segment "[a"`},
		{"image listed twice", ok(func(p *Product) { p.Images = []string{"**/app", "**/app"} }),
			`image pattern "**/app" listed twice`},
		{"image in two products", Watchlist{Products: []Product{
			{ID: "a", Name: "A", Kind: KindPHP, Images: []string{"**/app"}},
			{ID: "b", Name: "B", Kind: KindPHP, Images: []string{"**/app"}},
		}}, `product b: image pattern "**/app" is also listed by product a`},
		{"image in two jdk products of one major", Watchlist{Products: []Product{
			{ID: "a", Name: "A", Kind: KindJDK, Major: 21, Images: []string{"**/eclipse-temurin"}},
			{ID: "b", Name: "B", Kind: KindJDK, Major: 21, Images: []string{"**/eclipse-temurin"}},
		}}, `product b: image pattern "**/eclipse-temurin" is also listed by product a`},
		{"image in a jdk and another product", Watchlist{Products: []Product{
			{ID: "a", Name: "A", Kind: KindJDK, Major: 21, Images: []string{"**/eclipse-temurin"}},
			{ID: "b", Name: "B", Kind: KindJDK, Major: 25, Images: []string{"**/eclipse-temurin"}},
			{ID: "c", Name: "C", Kind: KindPHP, Images: []string{"**/eclipse-temurin"}},
		}}, `product c: image pattern "**/eclipse-temurin" is also listed by product a`},
		{"image in two go products of one major", Watchlist{Products: []Product{
			{ID: "a", Name: "A", Kind: KindGo, Package: "github.com/traefik/traefik/v3", Images: []string{"**/traefik"}},
			{ID: "b", Name: "B", Kind: KindGo, Package: "example.com/traefik/v3", Images: []string{"**/traefik"}},
		}}, `product b: image pattern "**/traefik" is also listed by product a`},
		{"image in two go products of majors 0 and 1", Watchlist{Products: []Product{
			{ID: "a", Name: "A", Kind: KindGo, Package: "example.com/a", Images: []string{"**/app"}},
			{ID: "b", Name: "B", Kind: KindGo, Package: "example.com/b", Images: []string{"**/app"}},
		}}, `product b: image pattern "**/app" is also listed by product a`},
		{"image twice in one jdk product", Watchlist{Products: []Product{
			{ID: "a", Name: "A", Kind: KindJDK, Major: 21, Images: []string{"**/eclipse-temurin"}},
			{ID: "b", Name: "B", Kind: KindJDK, Major: 25, Images: []string{"**/eclipse-temurin", "**/eclipse-temurin"}},
		}}, `product b: image pattern "**/eclipse-temurin" listed twice`},
		{"image in two products reading the same variable", Watchlist{Products: []Product{
			{ID: "a", Name: "A", Kind: KindWordPress, Images: []string{"**/wordpress"}},
			{ID: "b", Name: "B", Kind: KindPHP, VersionEnv: "PHP_VERSION", Images: []string{"**/wordpress"}},
			{ID: "c", Name: "C", Kind: KindPHP, VersionEnv: "PHP_VERSION", Images: []string{"**/wordpress"}},
		}}, `product c: image pattern "**/wordpress": products b and c read the same variable`},
		{"image in a variable product and two without", Watchlist{Products: []Product{
			{ID: "a", Name: "A", Kind: KindWordPress, Images: []string{"**/wordpress"}},
			{ID: "b", Name: "B", Kind: KindPHP, VersionEnv: "PHP_VERSION", Images: []string{"**/wordpress"}},
			{ID: "c", Name: "C", Kind: KindPHP, Images: []string{"**/wordpress"}},
		}}, `product c: image pattern "**/wordpress" is also listed by product a`},
		{"bad interval", Watchlist{Products: ok(func(*Product) {}).Products, Intervals: map[string]string{"osv": "soon"}},
			"interval osv"},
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
			Images: []string{"localhost:5000/wp?/[a-z]*"}},
		{ID: "traefik", Name: "Traefik", Kind: KindGo, Package: "github.com/traefik/traefik/v3", Repo: "traefik/traefik",
			EOL: "traefik", Images: []string{"**/traefik"}},
		{ID: "traefik2", Name: "Traefik 2", Kind: KindGo, Package: "github.com/traefik/traefik/v2",
			Images: []string{"**/traefik"}},
		{ID: "tailscale", Name: "Tailscale", Kind: KindGo, Package: "tailscale.com"},
		{ID: "sonarr", Name: "Sonarr", Kind: KindGitHub, Repo: "Sonarr/Sonarr", Images: []string{"**/sonarr"}},
		{ID: "nginx", Name: "nginx", Kind: KindGitHub, Repo: "nginx/nginx", EOL: "nginx", VersionEnv: "NGINX_VERSION",
			Images: []string{"**/nginx"}, CPEs: []string{"f5:nginx", "f5:nginx_open_source", "a.b-c:d_e", "x:y"}},
		{ID: "php-env", Name: "PHP env", Kind: KindPHP, VersionEnv: "PHP_VERSION", Images: []string{"**/php-fpm"}},
	}, Intervals: map[string]string{"osv": "1m"}}
	if err := w.Validate(); err != nil {
		t.Fatal(err)
	}
}

// A product reading a variable shares the pattern with the image's primary product, and with others reading another.
func TestValidate_sharedPatternByVariable(t *testing.T) {
	for name, ps := range map[string][]Product{
		"wordpress and php": {
			{ID: "wordpress", Name: "WordPress", Kind: KindWordPress, Images: []string{"**/wordpress"}},
			{ID: "php", Name: "PHP", Kind: KindPHP, VersionEnv: "PHP_VERSION", Images: []string{"**/wordpress", "**/php"}},
		},
		"primary and two variables": {
			{ID: "app", Name: "App", Kind: KindPHP, Images: []string{"**/app"}},
			{ID: "nginx", Name: "nginx", Kind: KindGitHub, Repo: "nginx/nginx", VersionEnv: "NGINX_VERSION",
				Images: []string{"**/app"}},
			{ID: "php", Name: "PHP", Kind: KindPHP, VersionEnv: "PHP_VERSION", Images: []string{"**/app"}},
		},
		"variable product first": {
			{ID: "php", Name: "PHP", Kind: KindPHP, VersionEnv: "PHP_VERSION", Images: []string{"**/wordpress"}},
			{ID: "wordpress", Name: "WordPress", Kind: KindWordPress, Images: []string{"**/wordpress"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := (Watchlist{Products: ps}).Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestGoModuleMajors(t *testing.T) {
	for module, want := range map[string][]int{
		"github.com/traefik/traefik/v3": {3},
		"github.com/traefik/traefik/v2": {2},
		"github.com/traefik/traefik":    {0, 1},
		"example.com/m/v1":              {0, 1},
		"tailscale.com":                 {0, 1},
		"gopkg.in/yaml.v3":              {3},
		"gopkg.in/yaml.v1":              {1},
	} {
		if got := GoModuleMajors(module); !reflect.DeepEqual(got, want) {
			t.Errorf("GoModuleMajors(%q) = %v, want %v", module, got, want)
		}
	}
	if got := (Product{Kind: KindPHP, Major: 8}).ImageMajors(); got != nil {
		t.Errorf("php majors = %v, want nil", got)
	}
	if got := (Product{Kind: KindGitHub, Repo: "Sonarr/Sonarr"}).ImageMajors(); got != nil {
		t.Errorf("github majors = %v, want nil", got)
	}
}

func TestLoad_goRunningLosesTheV(t *testing.T) {
	w, err := Load(write(t, "products:\n  - id: traefik\n    name: Traefik\n    kind: go\n"+
		"    package: github.com/traefik/traefik/v3\n    running: [\"v3.8.0\", \"V3.7.0\", \"3.6.0\"]\n"+
		"  - id: php\n    name: PHP\n    kind: php\n    running: [\"v8.3.0\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := w.Products[0].Running, []string{"3.8.0", "3.7.0", "3.6.0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("go running = %v, want %v", got, want)
	}
	if got := w.Products[1].Running; !reflect.DeepEqual(got, []string{"v8.3.0"}) {
		t.Errorf("php running = %v, want it untouched", got)
	}
	_, err = Load(write(t, "products:\n  - id: traefik\n    name: Traefik\n    kind: go\n"+
		"    package: github.com/traefik/traefik/v3\n    running: [\"v3.8.0\", \"3.8.0\"]\n"))
	if err == nil || !strings.Contains(err.Error(), `running version "3.8.0" listed twice`) {
		t.Errorf("err = %v, want the duplicate found", err)
	}
}

func TestLoad_githubRunningLosesTheV(t *testing.T) {
	w, err := Load(write(t, "products:\n  - id: sonarr\n    name: Sonarr\n    kind: github\n"+
		"    repo: Sonarr/Sonarr\n    running: [\"v4.0.1.2\", \"4.0.0.1\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := w.Products[0].Running, []string{"4.0.1.2", "4.0.0.1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("github running = %v, want %v", got, want)
	}
}

func TestDefaultBootComponents(t *testing.T) {
	cs := DefaultBootComponents()
	var names []string
	n := 0
	for _, c := range cs {
		names = append(names, c.Name)
		n += len(c.Packages)
	}
	want := []string{"spring-boot", "spring-framework", "spring-security", "tomcat", "jackson", "logback", "log4j",
		"snakeyaml", "netty", "hibernate"}
	if !reflect.DeepEqual(names, want) || n != 27 {
		t.Fatalf("names = %v (%d packages), want %v (27)", names, n, want)
	}
	cs[0].Name = "changed"
	if DefaultBootComponents()[0].Name != "spring-boot" {
		t.Error("callers share the default slice")
	}
}
