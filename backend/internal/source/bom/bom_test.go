package bom

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/trick77/radar/internal/source"
)

func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "boot-dependencies-3.4.0.pom"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var want340 = map[string]string{
	"org.springframework:spring-core":                   "6.2.0",
	"org.springframework:spring-webmvc":                 "6.2.0",
	"org.apache.tomcat.embed:tomcat-embed-core":         "10.1.33",
	"org.yaml:snakeyaml":                                "2.3",
	"ch.qos.logback:logback-classic":                    "1.5.12",
	"com.fasterxml.jackson.core:jackson-databind":       "2.18.1",
	"org.springframework.boot:spring-boot-actuator":     "3.4.0",
	"org.springframework.security:spring-security-core": "6.4.1",
	"io.netty:netty-handler":                            "4.1.115.Final",
	"org.apache.logging.log4j:log4j-core":               "2.24.1",
	"org.hibernate.orm:hibernate-core":                  "6.6.2.Final",
}

func TestParse(t *testing.T) {
	managed, imports, err := Parse(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	for ga, want := range want340 {
		if got, ok := Version(managed, imports, ga); !ok || got != want {
			t.Errorf("%s = %q, %v; want %q", ga, got, ok, want)
		}
	}
	if imports["com.fasterxml.jackson:jackson-bom"] != "2.18.1" {
		t.Errorf("jackson-bom = %q", imports["com.fasterxml.jackson:jackson-bom"])
	}
	if len(imports) != 42 {
		t.Errorf("imports = %d, want 42", len(imports))
	}
	if _, direct := managed["org.springframework:spring-core"]; direct {
		t.Error("spring-core should come from spring-framework-bom, not a direct entry")
	}
	if _, direct := managed["io.netty:netty-bom"]; direct {
		t.Error("an import-scope BOM landed in managed")
	}
	for ga, v := range managed {
		if v == "" || containsPlaceholder(ga+v) {
			t.Fatalf("unresolved entry %s = %q", ga, v)
		}
	}
	for _, ga := range []string{"com.example:nothing", "org.springframework", "io.unknown:x"} {
		if v, ok := Version(managed, imports, ga); ok {
			t.Errorf("%s = %q, want not ok", ga, v)
		}
	}
}

func containsPlaceholder(s string) bool { return strings.Contains(s, "${") }

func TestParsePlaceholders(t *testing.T) {
	pom := []byte(`<project xmlns="http://maven.apache.org/POM/4.0.0">
  <version>9.9.9</version>
  <properties>
    <a.version>${b.version}</a.version>
    <b.version>${c.version}</b.version>
    <c.version>1.2.3</c.version>
    <loop.version>${loop.version}</loop.version>
    <g>org.example</g>
  </properties>
  <dependencyManagement><dependencies>
    <dependency><groupId>${g}</groupId><artifactId>nested</artifactId><version>${a.version}</version></dependency>
    <dependency><groupId>org.example</groupId><artifactId>self</artifactId><version>${project.version}</version></dependency>
    <dependency><groupId>org.example</groupId><artifactId>mixed</artifactId><version>${c.version}-${missing}</version></dependency>
    <dependency><groupId>org.example</groupId><artifactId>loop</artifactId><version>${loop.version}</version></dependency>
    <dependency><groupId>org.example</groupId><artifactId>open</artifactId><version>${c.version</version></dependency>
    <dependency><groupId>org.example</groupId><artifactId>nested</artifactId><version>0.0.1</version><classifier>x</classifier></dependency>
    <dependency><groupId>org.example</groupId><artifactId>x-bom</artifactId><version>4.5</version><scope>import</scope><type>pom</type></dependency>
  </dependencies></dependencyManagement>
</project>`)
	managed, imports, err := Parse(pom)
	if err != nil {
		t.Fatal(err)
	}
	want := Managed{"org.example:nested": "1.2.3", "org.example:self": "9.9.9"}
	if len(managed) != len(want) {
		t.Errorf("managed = %v", managed)
	}
	for k, v := range want {
		if managed[k] != v {
			t.Errorf("%s = %q, want %q", k, managed[k], v)
		}
	}
	if len(imports) != 1 || imports["org.example:x-bom"] != "4.5" {
		t.Errorf("imports = %v", imports)
	}
}

func TestParseErrors(t *testing.T) {
	for name, body := range map[string]string{
		"malformed": "<project><properties>",
		"not xml":   "{}",
		"no deps":   "<project><properties><a>1</a></properties></project>",
		"wrong doc": "<metadata><dependencyManagement/></metadata>",
	} {
		if _, _, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestFetch(t *testing.T) {
	pom := fixture(t)
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		switch r.URL.Path {
		case "/org/springframework/boot/spring-boot-dependencies/3.4.0/spring-boot-dependencies-3.4.0.pom":
			_, _ = w.Write(pom)
		case "/org/springframework/boot/spring-boot-dependencies/0.0.1/spring-boot-dependencies-0.0.1.pom":
			_, _ = w.Write([]byte("<project>"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	m, err := Fetch(context.Background(), source.NewClient(nil), srv.URL+"/", "3.4.0")
	if err != nil {
		t.Fatal(err)
	}
	for ga, want := range want340 {
		if got, ok := Version(m, m, ga); !ok || got != want {
			t.Errorf("%s = %q, %v; want %q", ga, got, ok, want)
		}
	}
	if m["io.netty:netty-bom"] != "4.1.115.Final" {
		t.Errorf("netty-bom = %q", m["io.netty:netty-bom"])
	}

	_, err = Fetch(context.Background(), nil, srv.URL, "9.9.9")
	if !errors.Is(err, ErrNoRelease) ||
		err.Error() != "boot 9.9.9: no Spring Boot BOM for this version on the Maven repository (check watchlist running:)" {
		t.Errorf("404: err = %v (path %s)", err, path)
	}
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(failing.Close)
	_, err = Fetch(context.Background(), nil, failing.URL, "3.4.0")
	var se *source.StatusError
	if !errors.As(err, &se) || se.Code != http.StatusInternalServerError || errors.Is(err, ErrNoRelease) ||
		!strings.HasPrefix(err.Error(), "bom: boot 3.4.0: source: ") {
		t.Errorf("500: err = %v", err)
	}
	if _, err := Fetch(context.Background(), nil, srv.URL, "0.0.1"); err == nil {
		t.Error("malformed: want error")
	}
	if _, err := Fetch(context.Background(), nil, srv.URL, ""); err == nil {
		t.Error("empty version: want error")
	}
}

func TestFetchDefaultBase(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// A cancelled context never reaches the network; the error names the public default host.
	_, err := Fetch(ctx, nil, "", "3.4.0")
	if err == nil || !strings.Contains(err.Error(), "repo1.maven.org") {
		t.Errorf("err = %v", err)
	}
}
