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
	"org.springframework:spring-core":               "6.2.0",
	"org.apache.tomcat.embed:tomcat-embed-core":     "10.1.33",
	"com.fasterxml.jackson.core:jackson-databind":   "2.18.1",
	"org.springframework.boot:spring-boot-actuator": "3.4.0",
	"io.netty:netty-handler":                        "4.1.115.Final",
	"org.hibernate.orm:hibernate-core":              "6.6.2.Final",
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
	if len(imports) != 42 || imports["com.fasterxml.jackson:jackson-bom"] != "2.18.1" {
		t.Errorf("imports = %d, jackson-bom %q", len(imports), imports["com.fasterxml.jackson:jackson-bom"])
	}
	if _, direct := managed["io.netty:netty-bom"]; direct {
		t.Error("an import-scope BOM landed in managed")
	}
	for ga, v := range managed {
		if v == "" || strings.Contains(ga+v, "${") {
			t.Fatalf("unresolved entry %s = %q", ga, v)
		}
	}
	if v, ok := Version(managed, imports, "io.unknown:x"); ok {
		t.Errorf("unknown = %q, want not ok", v)
	}
}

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
    <dependency><groupId>org.example</groupId><artifactId>nested</artifactId><version>0.0.1</version><classifier>x</classifier></dependency>
  </dependencies></dependencyManagement>
</project>`)
	managed, _, err := Parse(pom)
	if err != nil {
		t.Fatal(err)
	}
	if len(managed) != 2 || managed["org.example:nested"] != "1.2.3" || managed["org.example:self"] != "9.9.9" {
		t.Errorf("managed = %v", managed)
	}
	for _, body := range []string{"<project><properties>", "<project><properties><a>1</a></properties></project>"} {
		if _, _, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s: want error", body)
		}
	}
}

func TestFetch(t *testing.T) {
	pom := fixture(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/org/springframework/boot/spring-boot-dependencies/3.4.0/spring-boot-dependencies-3.4.0.pom":
			_, _ = w.Write(pom)
		case "/org/springframework/boot/spring-boot-dependencies/5.0.0/spring-boot-dependencies-5.0.0.pom":
			w.WriteHeader(http.StatusInternalServerError)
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
	// A missing BOM is the operator's wrong running: version; a failing server is not.
	if _, err = Fetch(context.Background(), nil, srv.URL, "9.9.9"); !errors.Is(err, ErrNoRelease) {
		t.Errorf("404: err = %v", err)
	}
	if _, err = Fetch(context.Background(), nil, srv.URL, "5.0.0"); err == nil || errors.Is(err, ErrNoRelease) {
		t.Errorf("500: err = %v", err)
	}
}
