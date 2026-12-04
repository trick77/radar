// Package inventory maps what an agent observes on a host (container images, installed packages) to the watchlist
// products they are and the versions they run.
package inventory

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
	"github.com/trick77/radar/internal/watch"
)

// Ref is a parsed image reference, normalised to lowercase with Docker Hub spelled out.
type Ref struct{ Registry, Path, Tag, Digest string }

// Repository is registry/path, the part image patterns match.
func (r Ref) Repository() string { return r.Registry + "/" + r.Path }

const dockerHub = "docker.io"

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ParseRef splits an image reference; ok is false for a bare image id ("sha256:…" or 64 hex).
func ParseRef(image string) (Ref, bool) {
	s := strings.ToLower(strings.TrimSpace(image))
	if s == "" || strings.HasPrefix(s, "sha256:") || hex64.MatchString(s) {
		return Ref{}, false
	}
	var r Ref
	if name, digest, ok := strings.Cut(s, "@"); ok {
		algo, hash, _ := strings.Cut(digest, ":")
		if algo == "" || hash == "" || strings.ContainsAny(hash, ":@") {
			return Ref{}, false
		}
		s, r.Digest = name, digest
	}
	if i := strings.LastIndex(s, ":"); i > strings.LastIndex(s, "/") {
		s, r.Tag = s[:i], s[i+1:]
		if r.Tag == "" {
			return Ref{}, false
		}
	}
	if s == "" {
		return Ref{}, false
	}
	first, rest, hasSlash := strings.Cut(s, "/")
	if hasSlash && (strings.ContainsAny(first, ".:") || first == "localhost") {
		r.Registry, r.Path = first, rest
	} else {
		r.Registry, r.Path = dockerHub, s
	}
	if r.Registry == "index.docker.io" || r.Registry == "registry-1.docker.io" {
		r.Registry = dockerHub
	}
	if r.Registry == dockerHub && !strings.Contains(r.Path, "/") {
		r.Path = "library/" + r.Path
	}
	if r.Path == "" {
		return Ref{}, false
	}
	return r, true
}

// Where an image's version came from (Assignment.Source).
const (
	SourceTag   = "tag"
	SourceLabel = "label"
	SourceEnv   = "env"
)

// Assignment is where an observation belongs: ProductID "" = not assigned, Version "" = version unknown. Source is
// where an image's version came from (SourceTag, SourceLabel, SourceEnv), "" without a version and for packages.
type Assignment struct{ ProductID, Version, Source string }

type product struct {
	id       string
	patterns [][]string // each split on "/"
	scheme   vercmp.Scheme
	hasSch   bool
	self     [][2]string // ecosystem, name as the advisory names it
	// majors are the majors whose images a jdk or go product takes (watch.Product.ImageMajors); nil = any major.
	majors []int
	// versionEnv is the image variable read when tag and label give no version; "" = none.
	versionEnv string
}

// Mapper assigns observations to the products of one watchlist.
type Mapper struct{ products []product }

// NewMapper prepares wl's image patterns and self packages.
func NewMapper(wl watch.Watchlist) *Mapper {
	m := &Mapper{}
	for _, p := range wl.Products {
		mp := product{id: p.ID, self: store.SelfPackages(p), majors: p.ImageMajors(), versionEnv: p.VersionEnv}
		for _, pat := range p.Images {
			mp.patterns = append(mp.patterns, strings.Split(pat, "/"))
		}
		if len(mp.self) > 0 {
			mp.scheme, mp.hasSch = vercmp.ForEcosystem(mp.self[0][0])
		}
		m.products = append(m.products, mp)
	}
	return m
}

// Image assigns a container image. A bare image id takes its repository from the first parsable repo digest that
// matches a product, and then has no tag. The first product in watchlist order with a matching pattern wins; a jdk or
// go product matches only when the image's major (the tag's leading number, else the label's, else that of the
// product's version variable) is one of its own or unknown. env holds the image variables the agent reported; a
// product with a version_env reads its version there when tag and label give none.
func (m *Mapper) Image(image string, repoDigests []string, label string, env map[string]string) Assignment {
	a, _ := m.ImageDigest(image, repoDigests, label, env)
	return a
}

// ImageDigest is Image that also tells which repo digest gave a bare image id its product: its index, -1 when the
// image has a normal reference or nothing matched. A bare id tries every parsable repo digest in order, as the
// first may name a mirror or cache no pattern lists.
func (m *Mapper) ImageDigest(image string, repoDigests []string, label string, env map[string]string) (Assignment, int) {
	if ref, ok := ParseRef(image); ok {
		return m.assign(ref, label, env), -1
	}
	for i, d := range repoDigests {
		ref, ok := ParseRef(d)
		if !ok {
			continue
		}
		ref.Tag = ""
		if a := m.assign(ref, label, env); a.ProductID != "" {
			return a, i
		}
	}
	return Assignment{}, -1
}

// assign is the first product in watchlist order with a pattern matching ref; zero when none.
func (m *Mapper) assign(ref Ref, label string, env map[string]string) Assignment {
	repo := strings.Split(ref.Repository(), "/")
	refMajor, refHasMajor := leadingMajor(ref.Tag, label)
	for _, p := range m.products {
		major, hasMajor := refMajor, refHasMajor
		if !hasMajor && p.versionEnv != "" {
			major, hasMajor = leadingMajor(env[p.versionEnv], "")
		}
		if p.majors != nil && hasMajor && !slices.Contains(p.majors, major) {
			continue
		}
		for _, pat := range p.patterns {
			if !matchSegments(pat, repo) {
				continue
			}
			a := Assignment{ProductID: p.id}
			if p.hasSch {
				a.Version, a.Source = p.imageVersion(ref.Tag, label, env)
			}
			return a
		}
	}
	return Assignment{}
}

// imageVersion is an image's version and where it came from: the tag, else the label (as Version), else the
// product's version variable under the same rule; "", "" when none gives one.
func (p product) imageVersion(tag, label string, env map[string]string) (version, source string) {
	if v := versionFrom(p.scheme, tag); v != "" {
		return v, SourceTag
	}
	if v := versionFrom(p.scheme, label); v != "" {
		return v, SourceLabel
	}
	if p.versionEnv != "" {
		if v := versionFrom(p.scheme, env[p.versionEnv]); v != "" {
			return v, SourceEnv
		}
	}
	return "", ""
}

// matchSegments matches a pattern against a repository segment by segment; a leading "**" stands for any number of
// leading repository segments, none included.
func matchSegments(pat, repo []string) bool {
	if len(pat) > 0 && pat[0] == "**" {
		pat = pat[1:]
		if len(repo) < len(pat) {
			return false
		}
		repo = repo[len(repo)-len(pat):]
	}
	if len(pat) != len(repo) {
		return false
	}
	for i := range pat {
		if ok, err := path.Match(pat[i], repo[i]); err != nil || !ok {
			return false
		}
	}
	return true
}

// Package assigns an installed package to the product whose own component it is. A version that does not parse under
// the ecosystem's scheme is dropped, the assignment kept.
func (m *Mapper) Package(ecosystem, name, version string) Assignment {
	pypi := strings.EqualFold(ecosystem, "PyPI")
	if pypi {
		name = pep503(name)
	}
	if strings.EqualFold(ecosystem, "Go") {
		version = watch.TrimGoVersionPrefix(version) // releases are stored without the "v"
	}
	for _, p := range m.products {
		for _, sp := range p.self {
			if !strings.EqualFold(sp[0], ecosystem) {
				continue
			}
			if pypi && pep503(sp[1]) != name || !pypi && sp[1] != name {
				continue
			}
			a := Assignment{ProductID: p.id}
			if sc, ok := vercmp.ForEcosystem(ecosystem); ok && vercmp.Valid(sc, version) {
				a.Version = version
			}
			return a
		}
	}
	return Assignment{}
}

var pep503Sep = regexp.MustCompile(`[-_.]+`)

// pep503 is a PyPI project name normalised per PEP 503.
func pep503(name string) string { return pep503Sep.ReplaceAllString(strings.ToLower(name), "-") }

var (
	// wordPrefix is an alphabetic "word-" ahead of the version, as in "main-v1.98.4-stable".
	wordPrefix = regexp.MustCompile(`(?i)^[a-z]+-(v?\d)`)
	// releaseFields is the leading dotted number run, after an optional PEP 440 epoch.
	releaseFields = regexp.MustCompile(`^(?:\d+!)?(\d+(?:\.\d+)*)`)
)

// Version picks the running version from an image tag, falling back to the OCI version label; "" when
// neither gives one.
func Version(sc vercmp.Scheme, tag, label string) string {
	if v := versionFrom(sc, tag); v != "" {
		return v
	}
	return versionFrom(sc, label)
}

// leadingDigits is the number a tag or label starts with, after versionFrom's prefix stripping.
var leadingDigits = regexp.MustCompile(`^\d+`)

// leadingMajor is the leading integer of the tag, else of the label; false when neither starts with one.
func leadingMajor(tag, label string) (int, bool) {
	for _, s := range []string{tag, label} {
		s = strings.TrimSpace(s)
		s = wordPrefix.ReplaceAllString(s, "$1")
		s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
		if d := leadingDigits.FindString(s); d != "" {
			if n, err := strconv.Atoi(d); err == nil {
				return n, true
			}
		}
	}
	return 0, false
}

// versionFrom tries s, then s cut at its last "-" again and again, after dropping a "word-" prefix and a leading "v".
// A candidate counts only with at least three release fields, so a floating tag like "8.3" or "25" gives nothing.
func versionFrom(sc vercmp.Scheme, s string) string {
	s = strings.TrimSpace(s)
	s = wordPrefix.ReplaceAllString(s, "$1")
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if sc == vercmp.JDK {
		s = strings.Replace(s, "_", "+", 1)
	}
	for c := s; c != ""; {
		if vercmp.Valid(sc, c) && fieldCount(c) >= 3 {
			if sc == vercmp.JDK {
				if i := strings.IndexAny(c, "+-"); i >= 0 {
					c = c[:i]
				}
			}
			return c
		}
		i := strings.LastIndex(c, "-")
		if i < 0 {
			break
		}
		c = c[:i]
	}
	return ""
}

// fieldCount counts the numeric release fields a valid version starts with. Every scheme reads its release as the
// leading dot-separated digit run (JDK up to "+" or "-", Maven up to the first non-digit item), so the run's length
// is the field count.
func fieldCount(v string) int {
	m := releaseFields.FindStringSubmatch(v)
	if m == nil {
		return 0
	}
	return strings.Count(m[1], ".") + 1
}
