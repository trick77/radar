package inventory

import (
	"slices"
	"strings"
	"testing"

	"github.com/trick77/radar/internal/vercmp"
	"github.com/trick77/radar/internal/watch"
)

const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestParseRef(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Ref
		ok   bool
	}{
		{"nginx", Ref{Registry: "docker.io", Path: "library/nginx"}, true},
		{"nginx:1.27", Ref{Registry: "docker.io", Path: "library/nginx", Tag: "1.27"}, true},
		{"user/app", Ref{Registry: "docker.io", Path: "user/app"}, true},
		{"docker.io/nginx", Ref{Registry: "docker.io", Path: "library/nginx"}, true},
		{"index.docker.io/user/app", Ref{Registry: "docker.io", Path: "user/app"}, true},
		{"host:5000/x:tag", Ref{Registry: "host:5000", Path: "x", Tag: "tag"}, true},
		{"localhost/a/b", Ref{Registry: "localhost", Path: "a/b"}, true},
		{"GHCR.io/BerriAI/LiteLLM:V1.0", Ref{Registry: "ghcr.io", Path: "berriai/litellm", Tag: "v1.0"}, true},
		{"repo@" + digest, Ref{Registry: "docker.io", Path: "library/repo", Digest: digest}, true},
		{"ghcr.io/o/repo:tag@" + digest, Ref{Registry: "ghcr.io", Path: "o/repo", Tag: "tag", Digest: digest}, true},
		{digest, Ref{}, false},
		{strings.TrimPrefix(digest, "sha256:"), Ref{}, false},
		{"", Ref{}, false},
		{"repo@@", Ref{}, false},
		{"repo:", Ref{}, false},
	} {
		t.Run(tc.in, func(t *testing.T) {
			got, ok := ParseRef(tc.in)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("ParseRef(%q) = %+v, %v, want %+v, %v", tc.in, got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestVersion(t *testing.T) {
	all := []vercmp.Scheme{vercmp.PEP440, vercmp.Dotted, vercmp.JDK, vercmp.Maven}
	for _, tc := range []struct {
		schemes          []vercmp.Scheme
		tag, label, want string
	}{
		{[]vercmp.Scheme{vercmp.PEP440}, "v1.105.1", "", "1.105.1"},
		{[]vercmp.Scheme{vercmp.PEP440}, "main-v1.98.4-stable", "", "1.98.4"},
		{[]vercmp.Scheme{vercmp.PEP440}, "1.98.4rc1", "", "1.98.4rc1"},
		{[]vercmp.Scheme{vercmp.Dotted}, "8.3.30-apache-bookworm", "", "8.3.30"},
		{[]vercmp.Scheme{vercmp.Dotted}, "8.3-apache", "", ""},
		{[]vercmp.Scheme{vercmp.JDK}, "25.0.4_7-jre", "", "25.0.4"},
		{[]vercmp.Scheme{vercmp.JDK}, "25-jre", "", ""},
		{all, "latest", "1.2.3", "1.2.3"},
		{all, "stable", "1.2.3", "1.2.3"},
		{all, "", "1.2.3", "1.2.3"},
		{all, "latest", "", ""},
	} {
		for _, sc := range tc.schemes {
			if got := Version(sc, tc.tag, tc.label); got != tc.want {
				t.Errorf("Version(%s, %q, %q) = %q, want %q", sc, tc.tag, tc.label, got, tc.want)
			}
		}
	}
}

func litellm(images ...string) watch.Product {
	return watch.Product{ID: "litellm", Name: "LiteLLM", Kind: watch.KindPyPI, Package: "litellm", Images: images}
}

func TestMapper_Image(t *testing.T) {
	m := NewMapper(watch.Watchlist{Products: []watch.Product{
		litellm("**/litellm", "**/litellm-non_root"),
		{ID: "php", Name: "PHP", Kind: watch.KindPHP, Images: []string{"docker.io/library/php", "ghcr.io/*"}},
		{ID: "wp", Name: "WP", Kind: watch.KindWordPress, Images: []string{"**/php", "**/wordpress"}},
		{ID: "java", Name: "Java", Kind: watch.KindJDK, Major: 25, Distribution: "temurin",
			Images: []string{"**/eclipse-temurin"}},
		{ID: "noself", Name: "No self", Kind: watch.KindMavenBoot,
			Components: []watch.Component{{Name: "jackson", Packages: []string{"g:a"}}}, Images: []string{"**/boot-app"}},
	}})
	for _, tc := range []struct {
		name, image string
		digests     []string
		label       string
		want        Assignment
	}{
		{"ghcr", "ghcr.io/berriai/litellm:v1.105.1", nil, "", Assignment{"litellm", "1.105.1", SourceTag}},
		{"own registry", "docker.litellm.ai/berriai/litellm-non_root:v1.105.1", nil, "",
			Assignment{"litellm", "1.105.1", SourceTag}},
		{"deep path", "harbor.example.com/a/b/litellm-non_root:v1.105.1", nil, "",
			Assignment{"litellm", "1.105.1", SourceTag}},
		{"other repo", "ghcr.io/berriai/litellm-database:v1", nil, "", Assignment{}},
		{"star does not cross slash", "ghcr.io/a/b:1.0.0", nil, "", Assignment{}},
		{"star in one segment", "ghcr.io/x:1.0.0", nil, "", Assignment{"php", "1.0.0", SourceTag}},
		{"first product wins", "php:8.3.30-apache", nil, "", Assignment{"php", "8.3.30", SourceTag}},
		{"second product", "wordpress:6.8.1", nil, "", Assignment{"wp", "6.8.1", SourceTag}},
		{"floating tag", "php:8.3", nil, "", Assignment{"php", "", ""}},
		{"label fallback", "php:latest", nil, "8.3.29", Assignment{"php", "8.3.29", SourceLabel}},
		{"jdk", "eclipse-temurin:25.0.4_7-jre", nil, "", Assignment{"java", "25.0.4", SourceTag}},
		{"no self package", "boot-app:3.4.0", nil, "", Assignment{"noself", "", ""}},
		{"bare id with digests", digest, []string{"garbage@@", "ghcr.io/berriai/litellm@" + digest}, "1.98.4",
			Assignment{"litellm", "1.98.4", SourceLabel}},
		{"bare id without digests", digest, nil, "1.98.4", Assignment{}},
		{"unmatched", "redis:7.4.1", nil, "", Assignment{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := m.Image(tc.image, tc.digests, tc.label, nil); got != tc.want {
				t.Fatalf("Image(%q) = %+v, want %+v", tc.image, got, tc.want)
			}
		})
	}
}

func TestMapper_ImageGo(t *testing.T) {
	m := NewMapper(watch.Watchlist{Products: []watch.Product{
		{ID: "traefik", Name: "Traefik", Kind: watch.KindGo, Package: "github.com/traefik/traefik/v3",
			Images: []string{"**/traefik"}},
		{ID: "authelia", Name: "Authelia", Kind: watch.KindGo, Package: "github.com/authelia/authelia/v4",
			Images: []string{"ghcr.io/authelia/authelia"}},
	}})
	for _, tc := range []struct {
		name, image, label string
		want               Assignment
	}{
		{"v tag", "docker.io/library/traefik:v3.8.0", "", Assignment{"traefik", "3.8.0", SourceTag}},
		{"major tag with label", "traefik:v3", "v3.8.0", Assignment{"traefik", "3.8.0", SourceLabel}},
		{"minor tag with label", "ghcr.io/authelia/authelia:4.39", "4.39.28", Assignment{"authelia", "4.39.28", SourceLabel}},
		{"latest without label", "traefik:latest", "", Assignment{"traefik", "", ""}},
		{"other major", "traefik:v2.11.5", "", Assignment{}},
		{"other major in the label", "traefik:latest", "v2.11.5", Assignment{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := m.Image(tc.image, nil, tc.label, nil); got != tc.want {
				t.Fatalf("Image(%q, label %q) = %+v, want %+v", tc.image, tc.label, got, tc.want)
			}
		})
	}
}

func TestMapper_ImageGitHub(t *testing.T) {
	m := NewMapper(watch.Watchlist{Products: []watch.Product{
		{ID: "sonarr", Name: "Sonarr", Kind: watch.KindGitHub, Repo: "Sonarr/Sonarr", Images: []string{"**/sonarr"}},
		{ID: "bazarr", Name: "Bazarr", Kind: watch.KindGitHub, Repo: "morpheus65535/bazarr",
			Images: []string{"**/bazarr"}},
	}})
	for _, tc := range []struct {
		name, image, label string
		want               Assignment
	}{
		{"linuxserver label", "lscr.io/linuxserver/sonarr:latest", "4.0.20.3014-ls7",
			Assignment{"sonarr", "4.0.20.3014", SourceLabel}},
		{"linuxserver v label", "lscr.io/linuxserver/bazarr:latest", "v1.6.2-ls375",
			Assignment{"bazarr", "1.6.2", SourceLabel}},
		{"any major", "lscr.io/linuxserver/sonarr:5.0.0.3041", "", Assignment{"sonarr", "5.0.0.3041", SourceTag}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := m.Image(tc.image, nil, tc.label, nil); got != tc.want {
				t.Fatalf("Image(%q, label %q) = %+v, want %+v", tc.image, tc.label, got, tc.want)
			}
		})
	}
}

func TestMapper_ImageVersionEnv(t *testing.T) {
	m := NewMapper(watch.Watchlist{Products: []watch.Product{
		{ID: "nginx", Name: "nginx", Kind: watch.KindGitHub, Repo: "nginx/nginx", VersionEnv: "NGINX_VERSION",
			Images: []string{"**/nginx"}},
		{ID: "php", Name: "PHP", Kind: watch.KindPHP, Images: []string{"**/php"}},
	}})
	env := map[string]string{"NGINX_VERSION": "1.31.10"}
	for _, tc := range []struct {
		name, image, label string
		env                map[string]string
		want               Assignment
	}{
		{"env only", "nginx:latest", "", env, Assignment{"nginx", "1.31.10", SourceEnv}},
		{"variable over tag", "nginx:1.31.9", "", env, Assignment{"nginx", "1.31.10", SourceEnv}},
		{"variable over label", "nginx:latest", "1.31.8", env, Assignment{"nginx", "1.31.10", SourceEnv}},
		{"variable over a date tag", "nginx:2026.12.01", "", env, Assignment{"nginx", "1.31.10", SourceEnv}},
		{"tag without a valid variable", "nginx:1.31.9", "", map[string]string{"NGINX_VERSION": "1.31"},
			Assignment{"nginx", "1.31.9", SourceTag}},
		{"label without the variable", "nginx:latest", "1.31.8", nil, Assignment{"nginx", "1.31.8", SourceLabel}},
		{"variable absent", "nginx:latest", "", map[string]string{"OTHER_VERSION": "1.2.3"}, Assignment{"nginx", "", ""}},
		{"no variables", "nginx:latest", "", nil, Assignment{"nginx", "", ""}},
		{"two fields", "nginx:latest", "", map[string]string{"NGINX_VERSION": "1.31"}, Assignment{"nginx", "", ""}},
		{"v prefix", "nginx:latest", "", map[string]string{"NGINX_VERSION": "v1.31.10"},
			Assignment{"nginx", "1.31.10", SourceEnv}},
		{"not a version", "nginx:latest", "", map[string]string{"NGINX_VERSION": "mainline"}, Assignment{"nginx", "", ""}},
		{"product without version_env", "php:latest", "", map[string]string{"PHP_VERSION": "8.3.30"},
			Assignment{"php", "", ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := m.Image(tc.image, nil, tc.label, tc.env); got != tc.want {
				t.Fatalf("Image(%q, label %q, env %v) = %+v, want %+v", tc.image, tc.label, tc.env, got, tc.want)
			}
		})
	}
}

// The major guard reads the product's version variable when tag and label name no major.
func TestMapper_ImageVersionEnvMajor(t *testing.T) {
	gomod := func(id, module string) watch.Product {
		return watch.Product{ID: id, Name: id, Kind: watch.KindGo, Package: module, VersionEnv: "TRAEFIK_VERSION",
			Images: []string{"**/traefik"}}
	}
	m := NewMapper(watch.Watchlist{Products: []watch.Product{
		gomod("traefik3", "github.com/traefik/traefik/v3"),
		gomod("traefik2", "github.com/traefik/traefik/v2"),
	}})
	for _, tc := range []struct {
		image, label string
		env          map[string]string
		want         Assignment
	}{
		{"traefik:latest", "", map[string]string{"TRAEFIK_VERSION": "v2.11.5"}, Assignment{"traefik2", "2.11.5", SourceEnv}},
		{"traefik:latest", "", map[string]string{"TRAEFIK_VERSION": "3.8.0"}, Assignment{"traefik3", "3.8.0", SourceEnv}},
		// The variable decides over the tag's major.
		{"traefik:v3", "", map[string]string{"TRAEFIK_VERSION": "2.11.5"}, Assignment{"traefik2", "2.11.5", SourceEnv}},
		{"traefik:v2.11.4", "", map[string]string{"TRAEFIK_VERSION": "3.8.0"}, Assignment{"traefik3", "3.8.0", SourceEnv}},
		{"traefik:latest", "v3.8.0", map[string]string{"TRAEFIK_VERSION": "2.11.5"},
			Assignment{"traefik2", "2.11.5", SourceEnv}},
	} {
		if got := m.Image(tc.image, nil, tc.label, tc.env); got != tc.want {
			t.Errorf("Image(%q, label %q, env %v) = %+v, want %+v", tc.image, tc.label, tc.env, got, tc.want)
		}
	}
	// A single product ignores a variable of another major: tag and label then decide, and a variable alone names
	// the image's major.
	only3 := NewMapper(watch.Watchlist{Products: []watch.Product{gomod("traefik3", "github.com/traefik/traefik/v3")}})
	for _, tc := range []struct {
		image, label string
		want         Assignment
	}{
		{"traefik:v3.8.0", "", Assignment{"traefik3", "3.8.0", SourceTag}},
		{"traefik:latest", "v3.8.0", Assignment{"traefik3", "3.8.0", SourceLabel}},
		{"traefik:latest", "", Assignment{}},
	} {
		if got := only3.Image(tc.image, nil, tc.label, map[string]string{"TRAEFIK_VERSION": "2.11.5"}); got != tc.want {
			t.Errorf("only3 Image(%q, label %q) = %+v, want %+v", tc.image, tc.label, got, tc.want)
		}
	}
}

func TestMapper_ImageGoMajor(t *testing.T) {
	gomod := func(id, module string) watch.Product {
		return watch.Product{ID: id, Name: id, Kind: watch.KindGo, Package: module, Images: []string{"**/traefik"}}
	}
	m := NewMapper(watch.Watchlist{Products: []watch.Product{
		gomod("traefik3", "github.com/traefik/traefik/v3"),
		gomod("traefik2", "github.com/traefik/traefik/v2"),
	}})
	for _, tc := range []struct {
		image, label string
		want         Assignment
	}{
		{"traefik:v2.11.5", "", Assignment{"traefik2", "2.11.5", SourceTag}},
		{"traefik:v3.8.0", "", Assignment{"traefik3", "3.8.0", SourceTag}},
		{"traefik:v3", "v3.8.0", Assignment{"traefik3", "3.8.0", SourceLabel}},
		{"traefik:latest", "", Assignment{"traefik3", "", ""}},
	} {
		if got := m.Image(tc.image, nil, tc.label, nil); got != tc.want {
			t.Errorf("Image(%q, label %q) = %+v, want %+v", tc.image, tc.label, got, tc.want)
		}
	}
	// Without a /vN suffix a module covers majors 0 and 1.
	m = NewMapper(watch.Watchlist{Products: []watch.Product{gomod("old", "github.com/traefik/traefik")}})
	for image, want := range map[string]Assignment{
		"traefik:v0.9.0":  {"old", "0.9.0", SourceTag},
		"traefik:v1.7.34": {"old", "1.7.34", SourceTag},
		"traefik:v2.11.5": {},
	} {
		if got := m.Image(image, nil, "", nil); got != want {
			t.Errorf("Image(%q) = %+v, want %+v", image, got, want)
		}
	}
}

func TestMapper_Package(t *testing.T) {
	m := NewMapper(watch.Watchlist{Products: []watch.Product{
		{ID: "lite", Name: "Lite", Kind: watch.KindPyPI, Package: "Lite_LLM.proxy"},
		{ID: "boot", Name: "Boot", Kind: watch.KindMavenBoot, Components: watch.DefaultBootComponents()},
		{ID: "traefik", Name: "Traefik", Kind: watch.KindGo, Package: "github.com/traefik/traefik/v3"},
	}})
	for _, tc := range []struct {
		eco, name, version string
		want               Assignment
	}{
		{"PyPI", "lite-llm-proxy", "1.98.4", Assignment{ProductID: "lite", Version: "1.98.4"}},
		{"PyPI", "LITE__llm-.proxy", "1.98.4", Assignment{ProductID: "lite", Version: "1.98.4"}},
		{"PyPI", "lite-llm-proxy", "not a version", Assignment{ProductID: "lite"}},
		{"PyPI", "litellm", "1.0", Assignment{}},
		{"Maven", "org.springframework.boot:spring-boot", "3.4.0", Assignment{ProductID: "boot", Version: "3.4.0"}},
		{"Maven", "org.springframework:spring-core", "6.2.0", Assignment{}},
		{"npm", "lite-llm-proxy", "1.0.0", Assignment{}},
		{"Go", "github.com/traefik/traefik/v3", "v3.8.0", Assignment{ProductID: "traefik", Version: "3.8.0"}},
		{"Go", "github.com/traefik/traefik/v3", "3.8.0", Assignment{ProductID: "traefik", Version: "3.8.0"}},
		{"Go", "github.com/Traefik/traefik/v3", "v3.8.0", Assignment{}},
	} {
		if got := m.Package(tc.eco, tc.name, tc.version); got != tc.want {
			t.Errorf("Package(%q, %q, %q) = %+v, want %+v", tc.eco, tc.name, tc.version, got, tc.want)
		}
	}
}

func TestMapper_ImageJDKMajor(t *testing.T) {
	temurin := func(id string, major int) watch.Product {
		return watch.Product{ID: id, Name: id, Kind: watch.KindJDK, Major: major, Distribution: "temurin",
			Images: []string{"**/eclipse-temurin"}}
	}
	both := NewMapper(watch.Watchlist{Products: []watch.Product{temurin("java21", 21), temurin("java25", 25)}})
	for _, tc := range []struct {
		image, label string
		want         Assignment
	}{
		{"eclipse-temurin:21.0.5_11-jre", "", Assignment{"java21", "21.0.5", SourceTag}},
		{"eclipse-temurin:25.0.1_8-jdk", "", Assignment{"java25", "25.0.1", SourceTag}},
		{"eclipse-temurin:21-jre", "", Assignment{"java21", "", ""}},
		{"eclipse-temurin:v25-jre", "", Assignment{"java25", "", ""}},
		{"eclipse-temurin:latest", "", Assignment{"java21", "", ""}},
		{"eclipse-temurin:latest", "25.0.1+8", Assignment{"java25", "25.0.1", SourceLabel}},
		{"eclipse-temurin:17.0.9_9-jre", "", Assignment{}},
	} {
		if got := both.Image(tc.image, nil, tc.label, nil); got != tc.want {
			t.Errorf("Image(%q, label %q) = %+v, want %+v", tc.image, tc.label, got, tc.want)
		}
	}
	// jdk-25 reads no variable and would be the image's own; JAVA_VERSION names a 21 image, so jdk-21 takes it.
	java21 := temurin("jdk-21", 21)
	java21.VersionEnv = "JAVA_VERSION"
	mixed := NewMapper(watch.Watchlist{Products: []watch.Product{temurin("jdk-25", 25), java21}})
	for _, tc := range []struct {
		image, label string
		env          map[string]string
		want         Assignment
	}{
		{"eclipse-temurin:latest", "", map[string]string{"JAVA_VERSION": "21.0.5+11"}, Assignment{"jdk-21", "21.0.5", SourceEnv}},
		{"eclipse-temurin:latest", "", map[string]string{"JAVA_VERSION": "jdk-21.0.5+11"},
			Assignment{"jdk-21", "21.0.5", SourceEnv}},
		{"eclipse-temurin:latest", "", map[string]string{"JAVA_VERSION": "25.0.1+8"}, Assignment{"jdk-25", "", ""}},
		{"eclipse-temurin:latest", "", nil, Assignment{"jdk-25", "", ""}},
		{"eclipse-temurin:25.0.1_8-jdk", "", map[string]string{"JAVA_VERSION": "25.0.1+8"},
			Assignment{"jdk-25", "25.0.1", SourceTag}},
		{"eclipse-temurin:21-jre", "", nil, Assignment{"jdk-21", "", ""}},
	} {
		if got := mixed.Image(tc.image, nil, tc.label, tc.env); got != tc.want {
			t.Errorf("mixed Image(%q, env %v) = %+v, want %+v", tc.image, tc.env, got, tc.want)
		}
	}
	only25 := NewMapper(watch.Watchlist{Products: []watch.Product{temurin("java25", 25)}})
	if got := only25.Image("eclipse-temurin:21.0.5_11-jre", nil, "", nil); got != (Assignment{}) {
		t.Errorf("a jdk-25 product took a 21 image: %+v", got)
	}
}

// Only a variable of a product of the same kind names the image's major: PHP 8 says nothing about a Go app's major.
func TestMapper_ImageMajorFromRelatedVariableOnly(t *testing.T) {
	m := NewMapper(watch.Watchlist{Products: []watch.Product{
		{ID: "myapp", Name: "myapp", Kind: watch.KindGo, Package: "example.com/myapp", Images: []string{"**/myapp"}},
		{ID: "php", Name: "PHP", Kind: watch.KindPHP, VersionEnv: "PHP_VERSION", Images: []string{"**/myapp"}},
	}})
	env := map[string]string{"PHP_VERSION": "8.3.30"}
	if got := m.Image("myapp:latest", nil, "", env); got != (Assignment{ProductID: "myapp"}) {
		t.Errorf("Image = %+v, want the go product primary", got)
	}
	if got := m.Also("myapp:latest", nil, "", env); !slices.Equal(got, []Assignment{{"php", "8.3.30", SourceEnv}}) {
		t.Errorf("Also = %+v, want php secondary", got)
	}
	// A tag still names the major for every kind.
	if got := m.Image("myapp:v2.0.0", nil, "", env); got != (Assignment{"php", "8.3.30", SourceEnv}) {
		t.Errorf("v2 image = %+v, want php: the go product takes majors 0 and 1 only", got)
	}
}

func TestMapper_ImageDigestTriesEveryRepoDigest(t *testing.T) {
	m := NewMapper(watch.Watchlist{Products: []watch.Product{litellm("**/litellm")}})
	mirror := "mirror.local/cache/app@" + digest
	upstream := "ghcr.io/org/litellm@" + digest
	a, i := m.ImageDigest(digest, []string{"garbage@@", mirror, upstream}, "1.98.4", nil)
	if a != (Assignment{"litellm", "1.98.4", SourceLabel}) || i != 2 {
		t.Errorf("ImageDigest = %+v, %d, want litellm from digest 2", a, i)
	}
	if a, i := m.ImageDigest(digest, []string{mirror, "registry.local/other@" + digest}, "1.98.4", nil); a != (Assignment{}) ||
		i != -1 {
		t.Errorf("no digest matches: %+v, %d", a, i)
	}
	if a, i := m.ImageDigest("ghcr.io/org/litellm:v1.98.4", []string{mirror, upstream}, "", nil); a.ProductID != "litellm" ||
		i != -1 {
		t.Errorf("normal reference: %+v, %d, want index -1", a, i)
	}
}

var alsoWatchlist = watch.Watchlist{Products: []watch.Product{
	{ID: "wordpress", Name: "WordPress", Kind: watch.KindWordPress, Images: []string{"**/wordpress"}},
	{ID: "php", Name: "PHP", Kind: watch.KindPHP, VersionEnv: "PHP_VERSION", Images: []string{"**/wordpress", "**/php"}},
	{ID: "nginx", Name: "nginx", Kind: watch.KindGitHub, Repo: "nginx/nginx", VersionEnv: "NGINX_VERSION",
		Images: []string{"**/nginx"}},
}}

func TestMapper_Also(t *testing.T) {
	m := NewMapper(alsoWatchlist)
	php := map[string]string{"PHP_VERSION": "8.3.37"}
	for _, tc := range []struct {
		name, image string
		env         map[string]string
		primary     Assignment
		also        []Assignment
	}{
		{"wordpress image carries php", "wordpress:7.1.5-php8.3-apache", php,
			Assignment{"wordpress", "7.1.5", SourceTag}, []Assignment{{"php", "8.3.37", SourceEnv}}},
		{"wordpress latest carries php", "wordpress:latest", php, Assignment{ProductID: "wordpress"},
			[]Assignment{{"php", "8.3.37", SourceEnv}}},
		{"variable missing", "wordpress:7.1.5", nil, Assignment{"wordpress", "7.1.5", SourceTag}, nil},
		{"two-field variable", "wordpress:7.1.5", map[string]string{"PHP_VERSION": "8.3"},
			Assignment{"wordpress", "7.1.5", SourceTag}, nil},
		{"single variable product", "nginx:latest", map[string]string{"NGINX_VERSION": "1.31.10"},
			Assignment{"nginx", "1.31.10", SourceEnv}, nil},
		{"php image alone", "php:8.3-fpm", php, Assignment{"php", "8.3.37", SourceEnv}, nil},
		{"unassigned", "redis:latest", php, Assignment{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := m.Image(tc.image, nil, "", tc.env); got != tc.primary {
				t.Errorf("Image = %+v, want %+v", got, tc.primary)
			}
			if got := m.Also(tc.image, nil, "", tc.env); !slices.Equal(got, tc.also) {
				t.Errorf("Also = %+v, want %+v", got, tc.also)
			}
		})
	}
}

func TestMapper_AlsoOfBareImageID(t *testing.T) {
	m := NewMapper(alsoWatchlist)
	got := m.Also(digest, []string{"wordpress@" + digest}, "", map[string]string{"PHP_VERSION": "8.3.37"})
	if !slices.Equal(got, []Assignment{{"php", "8.3.37", SourceEnv}}) {
		t.Errorf("Also = %+v", got)
	}
}
