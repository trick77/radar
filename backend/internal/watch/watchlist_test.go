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
	if want := []string{"ghcr.io/trick77/*"}; !reflect.DeepEqual(w.OwnImages, want) {
		t.Errorf("own_images = %v, want %v", w.OwnImages, want)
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
	own := func(pats ...string) Watchlist { return Watchlist{OwnImages: pats} }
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
		{"own image empty", own(""), `own_images: pattern "" is empty`},
		{"own image uppercase", own("ghcr.io/Trick77/*"), "must be lowercase"},
		{"own image digest", own("ghcr.io/trick77/app@sha256:ab"), "must not have a tag or digest"},
		{"own image tag", own("ghcr.io/trick77/app:1.0"), "must not have a tag or digest"},
		{"own image host only", own("ghcr.io"), "needs a registry host and a path"},
		{"own image **", own("ghcr.io/**/app"), "must not contain **"},
		{"own image leading **", own("**/app"), "must not contain **"},
		{"own image glob host", own("*.io/trick77/*"), "literal registry host"},
		{"own image glob host ?", own("ghcr.i?/trick77/*"), "literal registry host"},
		{"own image no host", own("trick77/*"), `literal registry host, got "trick77"`},
		{"own image bad port", own("registry:abc/trick77/*"), "literal registry host"},
		{"own image empty segment", own("ghcr.io//app"), "has an empty segment"},
		{"own image bad segment", own("ghcr.io/trick77/[a"), `has a bad segment "[a"`},
		{"own image twice", own("ghcr.io/trick77/*", "ghcr.io/trick77/*"), "listed twice"},
		{"own image whitespace", own(" ghcr.io/trick77/*"), "surrounding whitespace"},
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

func TestLoad_ownImages(t *testing.T) {
	for name, body := range map[string]string{
		"only own images": "own_images: [\"ghcr.io/trick77/*\", \"localhost:5000/app\", \"localhost/a/b-*\"]\n",
		"with products":   "own_images: [\"ghcr.io/trick77/*\"]\nproducts:\n  - id: php\n    name: PHP\n    kind: php\n",
	} {
		t.Run(name, func(t *testing.T) {
			w, err := Load(write(t, body))
			if err != nil {
				t.Fatal(err)
			}
			if !w.OwnImage("ghcr.io/trick77/radar") {
				t.Errorf("OwnImages = %v, want ghcr.io/trick77/radar to match", w.OwnImages)
			}
		})
	}
}

func TestOwnImage(t *testing.T) {
	w := Watchlist{OwnImages: []string{"ghcr.io/trick77/*", "localhost:5000/team/app-?"}}
	for repo, want := range map[string]bool{
		"ghcr.io/trick77/radar":           true,
		"ghcr.io/trick77/radar-agent":     true,
		"ghcr.io/trick77/a/b":             false,
		"ghcr.io/other/radar":             false,
		"evil.example/trick77/radar":      false,
		"ghcr.io/trick77":                 false,
		"ghcr.io/Trick77/radar":           false,
		"ghcr.io/trick77/radar:1.0":       false,
		"ghcr.io/trick77/radar@sha256:ab": false,
		"localhost:5000/team/app-1":       true,
		"localhost:5001/team/app-1":       false,
		"":                                false,
	} {
		if got := w.OwnImage(repo); got != want {
			t.Errorf("OwnImage(%q) = %v, want %v", repo, got, want)
		}
	}
	if (Watchlist{}).OwnImage("ghcr.io/trick77/radar") {
		t.Error("no patterns: want no match")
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
