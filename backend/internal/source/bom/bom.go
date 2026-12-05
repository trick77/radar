// Package bom reads the spring-boot-dependencies POM to tell which library versions a Spring Boot version ships.
package bom

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/trick77/radar/internal/source"
)

const (
	defaultMaven = "https://repo1.maven.org/maven2"
	maxBody      = 8 << 20
	// maxRounds bounds placeholder resolution; Boot nests at most one level, cycles must not spin.
	maxRounds = 5
)

// ErrNoRelease is a Boot version the Maven repository has no BOM for (404): a typo in the watchlist's running
// versions.
var ErrNoRelease = errors.New("no Spring Boot BOM for this version on the Maven repository (check watchlist running:)")

// Managed maps "group:artifact" to the version Spring Boot manages for it.
type Managed map[string]string

// Fetch reads {mavenBase}/org/springframework/boot/spring-boot-dependencies/{bootVersion}/spring-boot-dependencies-
// {bootVersion}.pom and resolves it with Parse. The result holds the managed entries plus the imported BOMs
// (a direct entry wins on a clash), so Version(m, m, groupArtifact) answers from it alone. mavenBase "" =
// https://repo1.maven.org/maven2; c nil = a fresh source.NewClient(nil). A POM Central answers 404 for is
// ErrNoRelease.
func Fetch(ctx context.Context, c *source.Client, mavenBase, bootVersion string) (Managed, error) {
	if bootVersion == "" {
		return nil, errors.New("bom: empty boot version")
	}
	if mavenBase == "" {
		mavenBase = defaultMaven
	}
	if c == nil {
		c = source.NewClient(nil)
	}
	v := url.PathEscape(bootVersion)
	u := strings.TrimRight(mavenBase, "/") + "/org/springframework/boot/spring-boot-dependencies/" + v +
		"/spring-boot-dependencies-" + v + ".pom"
	body, err := c.Get(ctx, u, maxBody)
	if se := (*source.StatusError)(nil); errors.As(err, &se) && se.Code == http.StatusNotFound {
		return nil, fmt.Errorf("boot %s: %w", bootVersion, ErrNoRelease)
	}
	if err != nil {
		return nil, fmt.Errorf("bom: boot %s: %w", bootVersion, err)
	}
	managed, imports, err := Parse(body)
	if err != nil {
		return nil, fmt.Errorf("bom: boot %s: %w", bootVersion, err)
	}
	for ga, v := range imports {
		if _, direct := managed[ga]; !direct {
			managed[ga] = v
		}
	}
	return managed, nil
}

type pomDep struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
}

type pomProp struct {
	XMLName xml.Name
	Value   string `xml:",chardata"`
}

// Parse resolves a spring-boot-dependencies POM: <properties> first, then every
// <dependencyManagement><dependencies><dependency>; ${name} placeholders are replaced from the properties (nested
// ones too, at most 5 rounds). Dependencies with <scope>import</scope> (imported BOMs such as jackson-bom,
// netty-bom, spring-framework-bom) land in imports as "group:artifact" → version; their members are not in the POM.
// An entry whose coordinates or version keep an unresolved placeholder is dropped; the first entry for a
// group:artifact wins (classifier variants repeat it).
func Parse(pom []byte) (managed, imports Managed, err error) {
	var doc struct {
		XMLName    xml.Name `xml:"project"`
		Version    string   `xml:"version"`
		Properties struct {
			Entries []pomProp `xml:",any"`
		} `xml:"properties"`
		Deps []pomDep `xml:"dependencyManagement>dependencies>dependency"`
	}
	if err := xml.Unmarshal(pom, &doc); err != nil {
		return nil, nil, fmt.Errorf("bom: parse pom: %w", err)
	}
	if len(doc.Deps) == 0 {
		return nil, nil, errors.New("bom: pom has no managed dependencies")
	}
	props := make(map[string]string, len(doc.Properties.Entries)+2)
	for _, p := range doc.Properties.Entries {
		props[p.XMLName.Local] = strings.TrimSpace(p.Value)
	}
	if v := strings.TrimSpace(doc.Version); v != "" {
		props["project.version"] = v
		props["version"] = v
	}
	for range maxRounds {
		changed := false
		for k, v := range props {
			if r := expand(v, props); r != v {
				props[k], changed = r, true
			}
		}
		if !changed {
			break
		}
	}
	managed, imports = Managed{}, Managed{}
	for _, d := range doc.Deps {
		g, a, v := resolve(d.GroupID, props), resolve(d.ArtifactID, props), resolve(d.Version, props)
		if g == "" || a == "" || v == "" || strings.Contains(g+a+v, "${") {
			continue
		}
		dst := managed
		if strings.TrimSpace(d.Scope) == "import" {
			dst = imports
		}
		if _, dup := dst[g+":"+a]; !dup {
			dst[g+":"+a] = v
		}
	}
	return managed, imports, nil
}

// resolve trims s and expands its placeholders, at most maxRounds times.
func resolve(s string, props map[string]string) string {
	s = strings.TrimSpace(s)
	for range maxRounds {
		r := expand(s, props)
		if r == s {
			break
		}
		s = r
	}
	return s
}

// expand replaces every ${name} in s whose name is in props, one pass.
func expand(s string, props map[string]string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, "${")
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		j := strings.IndexByte(s[i:], '}')
		if j < 0 {
			b.WriteString(s)
			return b.String()
		}
		name := s[i+2 : i+j]
		b.WriteString(s[:i])
		if v, ok := props[name]; ok {
			b.WriteString(v)
		} else {
			b.WriteString(s[i : i+j+1])
		}
		s = s[i+j+1:]
	}
}

// bomForGroup names the imported BOM that manages a group's artifacts, for groups Boot 3.4 does not list directly.
var bomForGroup = map[string]string{
	"org.springframework":              "org.springframework:spring-framework-bom",
	"org.springframework.security":     "org.springframework.security:spring-security-bom",
	"com.fasterxml.jackson.core":       "com.fasterxml.jackson:jackson-bom",
	"com.fasterxml.jackson.datatype":   "com.fasterxml.jackson:jackson-bom",
	"com.fasterxml.jackson.module":     "com.fasterxml.jackson:jackson-bom",
	"com.fasterxml.jackson.dataformat": "com.fasterxml.jackson:jackson-bom",
	"io.netty":                         "io.netty:netty-bom",
	"org.apache.logging.log4j":         "org.apache.logging.log4j:log4j-bom",
}

// Version answers which version of groupArtifact Boot ships: a direct entry of managed, else the version of the
// imported BOM that covers its group (Spring Framework, Spring Security, Jackson, Netty, Log4j). ok is false when
// neither applies.
func Version(managed, imports Managed, groupArtifact string) (v string, ok bool) {
	if v, ok := managed[groupArtifact]; ok {
		return v, true
	}
	group, _, found := strings.Cut(groupArtifact, ":")
	if !found {
		return "", false
	}
	b, known := bomForGroup[group]
	if !known {
		return "", false
	}
	v, ok = imports[b]
	return v, ok
}
