// Package sbom reads the packages of an SPDX 2.x JSON document (as syft writes it into a BuildKit attestation) by
// their purls: Go modules, the Go standard library and Debian packages.
package sbom

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Package is one component, keyed as OSV keys advisories: Go module path or "stdlib", Debian source package.
type Package struct{ Ecosystem, Name, Version string }

// Program is a Go binary in the image: its path and its main module, each "" when the SBOM does not tell.
type Program struct{ Path, Main string }

const spdxPredicate = "https://spdx.dev/Document"

type document struct {
	SPDXVersion   string     `json:"spdxVersion"`
	Packages      *[]element `json:"packages"`
	Relationships []struct {
		From string `json:"spdxElementId"`
		Type string `json:"relationshipType"`
	} `json:"relationships"`
}

type element struct {
	ID           string `json:"SPDXID"`
	Name         string `json:"name"`
	SourceInfo   string `json:"sourceInfo"`
	ExternalRefs []struct {
		ReferenceType    string `json:"referenceType"`
		ReferenceLocator string `json:"referenceLocator"`
	} `json:"externalRefs"`
}

// binary is the path of the Go binary syft read the package from, "" when it names none.
func (e element) binary() string {
	_, path, _ := strings.Cut(e.SourceInfo, "from go module information: ")
	return strings.TrimSpace(path)
}

// Parse reads an SPDX 2.x JSON document, bare or wrapped in an in-toto statement
// ({"predicateType":"https://spdx.dev/Document","predicate":{…}}), and returns its packages by purl, with the programs
// each Go package is compiled into: one per occurrence.
func Parse(data []byte) ([]Package, map[Package][]Program, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, nil, fmt.Errorf("sbom: %w", err)
	}
	raw := json.RawMessage(data)
	if pred, ok := top["predicate"]; ok {
		var pt string
		if p, ok := top["predicateType"]; ok {
			if err := json.Unmarshal(p, &pt); err != nil {
				return nil, nil, fmt.Errorf("sbom: predicateType: %w", err)
			}
		}
		if pt != spdxPredicate {
			return nil, nil, fmt.Errorf("sbom: in-toto predicate %q is not SPDX", pt)
		}
		raw = pred
	}
	var doc document
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, fmt.Errorf("sbom: %w", err)
	}
	if doc.SPDXVersion != "" && !strings.HasPrefix(doc.SPDXVersion, "SPDX-2.") {
		return nil, nil, fmt.Errorf("sbom: unsupported %q", doc.SPDXVersion)
	}
	if doc.Packages == nil {
		return nil, nil, errors.New("sbom: document has no packages")
	}
	mains := mainModules(doc)
	seen := map[Package]bool{}
	var out []Package
	programs := map[Package][]Program{}
	for _, p := range *doc.Packages {
		for _, ref := range p.ExternalRefs {
			if ref.ReferenceType != "purl" {
				continue
			}
			pkg, ok := fromPurl(ref.ReferenceLocator)
			if !ok {
				continue
			}
			if !seen[pkg] {
				seen[pkg] = true
				out = append(out, pkg)
			}
			if pkg.Ecosystem == "Go" {
				programs[pkg] = append(programs[pkg], Program{Path: p.binary(), Main: mains[p.binary()]})
			}
		}
	}
	slices.SortFunc(out, func(a, b Package) int {
		return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Version, b.Version))
	})
	return out, programs, nil
}

// mainModules is each Go binary's main module by the binary's path: the one module in it that is no dependency of
// another. A binary with none or several is left out.
func mainModules(doc document) map[string]string {
	dependency := map[string]bool{}
	for _, r := range doc.Relationships {
		if r.Type == "DEPENDENCY_OF" {
			dependency[r.From] = true
		}
	}
	found := map[string][]string{}
	for _, p := range *doc.Packages {
		if path := p.binary(); path != "" && p.Name != "stdlib" && !dependency[p.ID] {
			found[path] = append(found[path], p.Name)
		}
	}
	out := map[string]string{}
	for path, names := range found {
		if len(names) == 1 {
			out[path] = names[0]
		}
	}
	return out
}

// debianDistro is a distro qualifier with a numeric major: debian-12, debian-12.5.
var debianDistro = regexp.MustCompile(`^debian-([0-9]+)(\.[0-9]+)*$`)

// fromPurl maps a Go or Debian purl to a Package; ok is false for anything else or an unusable one.
func fromPurl(s string) (Package, bool) {
	p, err := parsePurl(s)
	if err != nil || p.version == "" {
		return Package{}, false
	}
	switch p.typ {
	case "golang":
		name := p.name
		if len(p.namespace) > 0 {
			name = strings.Join(p.namespace, "/") + "/" + p.name
		}
		v := p.version
		if name == "stdlib" {
			v = strings.TrimPrefix(v, "go")
		}
		if v == "" || v == "(devel)" {
			return Package{}, false
		}
		return Package{Ecosystem: "Go", Name: name, Version: v}, true
	case "deb":
		if len(p.namespace) != 1 || p.namespace[0] != "debian" {
			return Package{}, false
		}
		m := debianDistro.FindStringSubmatch(p.qualifiers["distro"])
		if m == nil {
			return Package{}, false
		}
		// OSV keys Debian by source package: upstream names it, with its version when that differs from the binary's.
		name, version := p.name, binNMU.ReplaceAllString(p.version, "")
		up, upVer, _ := strings.Cut(p.qualifiers["upstream"], "@")
		if up != "" {
			name = up
		}
		if upVer != "" {
			version = upVer
		}
		return Package{Ecosystem: "Debian:" + m[1], Name: name, Version: version}, true
	}
	return Package{}, false
}

// binNMU is the suffix of a binary-only rebuild, which only the binary package's version carries.
var binNMU = regexp.MustCompile(`\+b[0-9]+$`)

type purl struct {
	typ        string
	namespace  []string
	name       string
	version    string
	qualifiers map[string]string
}

// parsePurl splits pkg:type/namespace/name@version?qualifiers#subpath as the purl spec says (subpath dropped),
// percent-decoding every part.
func parsePurl(s string) (purl, error) {
	var p purl
	scheme, rest, ok := strings.Cut(s, ":")
	if !ok || !strings.EqualFold(scheme, "pkg") {
		return p, errors.New("not a purl")
	}
	if i := strings.LastIndex(rest, "#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "?"); i >= 0 {
		q := rest[i+1:]
		rest = rest[:i]
		p.qualifiers = map[string]string{}
		for kv := range strings.SplitSeq(q, "&") {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || k == "" {
				continue
			}
			dv, err := url.PathUnescape(v)
			if err != nil {
				return p, err
			}
			p.qualifiers[strings.ToLower(k)] = dv
		}
	}
	rest = strings.Trim(rest, "/")
	typ, rest, ok := strings.Cut(rest, "/")
	if !ok || typ == "" {
		return p, errors.New("purl has no type")
	}
	p.typ = strings.ToLower(typ)
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		v, err := url.PathUnescape(rest[i+1:])
		if err != nil {
			return p, err
		}
		p.version, rest = v, rest[:i]
	}
	rest = strings.TrimRight(rest, "/")
	segs := strings.Split(rest, "/")
	name, err := url.PathUnescape(segs[len(segs)-1])
	if err != nil || name == "" {
		return p, errors.New("purl has no name")
	}
	p.name = name
	for _, seg := range segs[:len(segs)-1] {
		if seg == "" {
			continue
		}
		d, err := url.PathUnescape(seg)
		if err != nil {
			return p, err
		}
		p.namespace = append(p.namespace, d)
	}
	return p, nil
}
