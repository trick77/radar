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
	if want := []string{"litellm", "spring-boot", "java", "php", "moodle", "wordpress"}; !reflect.DeepEqual(ids, want) {
		t.Fatalf("ids = %v, want %v", ids, want)
	}
	if p := w.Products[0]; p.Kind != KindPyPI || p.Package != "litellm" || p.Repo != "BerriAI/litellm" || p.Note != "proxy" ||
		!reflect.DeepEqual(p.Running, []string{"1.98.4"}) {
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
	if jdk := w.Products[1]; jdk.Distribution != "zulu" || jdk.Icon != "java" {
		t.Errorf("jdk = %+v", jdk)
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
		{ID: "py", Name: "Py", Kind: KindPyPI, Package: "requests", Repo: "psf/requests", Running: []string{"2.0"}},
		{ID: "boot", Name: "Boot", Kind: KindMavenBoot, Components: DefaultBootComponents()},
		{ID: "jdk", Name: "JDK", Kind: KindJDK, Major: 21, Distribution: "zulu"},
		{ID: "php", Name: "PHP", Kind: KindPHP},
		{ID: "moodle", Name: "Moodle", Kind: KindPackagist, Package: "moodle/moodle"},
		{ID: "wp", Name: "WP", Kind: KindWordPress, Plugins: []string{"elementor", "akismet"}},
	}, Intervals: map[string]string{"osv": "1m"}}
	if err := w.Validate(); err != nil {
		t.Fatal(err)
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
