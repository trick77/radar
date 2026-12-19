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
	// SourceDigest is a registry tag carrying the image's repo digest (the Service sets it, never the Mapper).
	SourceDigest = "digest"
)

// Assignment is where an observation belongs: ProductID "" = not assigned, Version "" = version unknown. Source is
// where an image's version came from (SourceTag, SourceLabel, SourceEnv, SourceDigest), "" without a version and for
// packages.
type Assignment struct{ ProductID, Version, Source string }

type product struct {
	id       string
	kind     watch.Kind
	patterns [][]string // each split on "/"
	scheme   vercmp.Scheme
	hasSch   bool
	self     [][2]string // ecosystem, name as the advisory names it
	// majors are the majors whose images a jdk or go product takes (watch.Product.ImageMajors); nil = any major.
	majors []int
	// versionEnv is the image variable holding the version; when the image has it, it wins over tag and label.
	// "" = none.
	versionEnv string
}

// Mapper assigns observations to the products of one watchlist and to the image products of its own_images.
type Mapper struct {
	products []product
	own      watch.Watchlist // only OwnImages set
}

// NewMapper prepares wl's image patterns, self packages and own_images.
func NewMapper(wl watch.Watchlist) *Mapper {
	m := &Mapper{own: watch.Watchlist{OwnImages: wl.OwnImages}}
	for _, p := range wl.Products {
		mp := product{id: p.ID, kind: p.Kind, self: store.SelfPackages(p), majors: p.ImageMajors(), versionEnv: p.VersionEnv}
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
// matches a product, and then has no tag. A matching product that names no version variable wins over one that does
// (that one may still take a version from the image, see Also); among them the first in watchlist order wins; a jdk or
// go product matches only when the image's major (the tag's leading number, else the label's, else that of the
// version variable of a matching product of the same kind) is one of its own or unknown. env holds the image variables the agent reported; a
// product with a version_env takes its version from that variable first, then from tag and label; a variable whose
// major is not one of the product's gives no version.
func (m *Mapper) Image(image string, repoDigests []string, label string, env map[string]string) Assignment {
	a, _ := m.ImageDigest(image, repoDigests, label, env)
	return a
}

// ImageDigest is Image that also tells which repo digest gave a bare image id its product: its index, -1 when the
// image has a normal reference or nothing matched. A bare id tries every parsable repo digest in order, as the
// first may name a mirror or cache no pattern lists. An image no watchlist product matches goes to its own image
// product (OwnProduct) when own_images covers its repository; a bare id only after no repo digest matched a watchlist
// product.
func (m *Mapper) ImageDigest(image string, repoDigests []string, label string, env map[string]string) (Assignment, int) {
	if ref, ok := ParseRef(image); ok {
		if a := m.assign(ref, label, env); a.ProductID != "" {
			return a, -1
		}
		return m.ownAssign(ref, label), -1
	}
	refs := make([]*Ref, len(repoDigests))
	for i, d := range repoDigests {
		ref, ok := ParseRef(d)
		if !ok {
			continue
		}
		ref.Tag = ""
		refs[i] = &ref
		if a := m.assign(ref, label, env); a.ProductID != "" {
			return a, i
		}
	}
	for i, ref := range refs {
		if ref == nil {
			continue
		}
		if a := m.ownAssign(*ref, label); a.ProductID != "" {
			return a, i
		}
	}
	return Assignment{}, -1
}

// ownAssign is ref's image product when no watchlist product's pattern matches ref and own_images covers it, with
// its version from the label, else the tag (semver, three release fields at least); zero otherwise. The label comes
// first: our images carry the release version there, while a tag may float.
func (m *Mapper) ownAssign(ref Ref, label string) Assignment {
	repo := ref.Repository()
	if !m.ownRepository(repo) {
		return Assignment{}
	}
	a := Assignment{ProductID: OwnProduct(repo).ID}
	if v := versionFrom(vercmp.Semver, label); v != "" {
		a.Version, a.Source = v, SourceLabel
	} else if v := versionFrom(vercmp.Semver, ref.Tag); v != "" {
		a.Version, a.Source = v, SourceTag
	}
	return a
}

// ownRepository reports whether repository (registry/path) becomes an image product: own_images covers it and no
// watchlist product's pattern matches it (a watchlist product always wins).
func (m *Mapper) ownRepository(repository string) bool {
	if !m.own.OwnImage(repository) {
		return false
	}
	segs := strings.Split(repository, "/")
	for _, p := range m.products {
		if p.matches(segs) {
			return false
		}
	}
	return true
}

// ownOf is the image product a (ImageDigest's assignment of an image from repository) points to; false when a is a
// watchlist product's or none. The id may be taken (by a watchlist product or an image product of another image):
// the Service finds out when it creates the row, and then drops the assignment.
func (m *Mapper) ownOf(repository string, a Assignment) (store.ImageProduct, bool) {
	if a.ProductID == "" || !m.ownRepository(repository) {
		return store.ImageProduct{}, false
	}
	p := OwnProduct(repository)
	return p, p.ID == a.ProductID
}

// imageProduct reports whether productID is one of an image product: not a watchlist product's, while own_images is
// set. Stateless on purpose, so it holds across restarts; a stored image points to such an id only while the product
// row exists (host_image.product_id is ON DELETE SET NULL, and Remap drops uncovered ones).
func (m *Mapper) imageProduct(productID string) bool {
	if productID == "" || len(m.own.OwnImages) == 0 {
		return false
	}
	_, found := m.product(productID)
	return !found
}

// ownIDInvalid is what OwnProduct turns into "-" in an id.
var ownIDInvalid = regexp.MustCompile(`[^a-z0-9-]`)

// OwnProduct is the image product of an own image's repository (registry/path, lowercase): id = the path without
// the registry host, "/" and any character outside [a-z0-9-] turned into "-" ("ghcr.io/trick77/radar-agent" →
// "trick77-radar-agent"), name = the path's last segment, image = the repository.
func OwnProduct(repository string) store.ImageProduct {
	_, p, _ := strings.Cut(repository, "/")
	name := p
	if i := strings.LastIndex(p, "/"); i >= 0 {
		name = p[i+1:]
	}
	return store.ImageProduct{ID: ownIDInvalid.ReplaceAllString(strings.ToLower(p), "-"), Name: name,
		Image: repository}
}

// Also is the image's secondary assignments: every product other than the primary one (ImageDigest) whose pattern
// matches the image's repository and whose version variable the image reports with a version valid for it (the rule
// and major guard of a variable read as primary), each with Source SourceEnv, in watchlist order. A product whose
// variable is missing or gives no version yields nothing. nil when the image has no primary product.
func (m *Mapper) Also(image string, repoDigests []string, label string, env map[string]string) []Assignment {
	a, i := m.ImageDigest(image, repoDigests, label, env)
	if a.ProductID == "" {
		return nil
	}
	ref, ok := ParseRef(image)
	if !ok {
		if ref, ok = ParseRef(repoDigests[i]); !ok {
			return nil
		}
	}
	repo := strings.Split(ref.Repository(), "/")
	var out []Assignment
	for _, p := range m.products {
		if p.id == a.ProductID || p.versionEnv == "" || !p.matches(repo) {
			continue
		}
		if v, _, _ := p.envVersion(env); v != "" {
			out = append(out, Assignment{ProductID: p.id, Version: v, Source: SourceEnv})
		}
	}
	return out
}

// assign is the image's primary product: the first in watchlist order whose pattern matches ref and that reads no
// version variable, else the first whose variable gives a version, else the first matching one; zero when none.
func (m *Mapper) assign(ref Ref, label string, env map[string]string) Assignment {
	repo := strings.Split(ref.Repository(), "/")
	refMajor, refHasMajor := leadingMajor(ref.Tag, label)
	// A matching product without a version variable is the image's own: a product reading a variable shares its
	// pattern only to take a second version from the image (Also). One restricted to other majors than the image's
	// is not.
	for _, p := range m.products {
		if p.versionEnv != "" || !p.matches(repo) {
			continue
		}
		if major, ok := m.imageMajor(p.kind, refMajor, refHasMajor, repo, env); ok && !p.fits(major) {
			continue
		}
		a := Assignment{ProductID: p.id}
		if p.hasSch {
			a.Version, a.Source = p.imageVersion(ref.Tag, label)
		}
		return a
	}
	// Else the variable the operator named decides first: a product whose variable gives a version of one of its
	// majors takes the image whatever its tag or label say, wherever it stands in the watchlist.
	for _, p := range m.products {
		if envV, _, _ := p.envVersion(env); envV != "" && p.matches(repo) {
			return Assignment{ProductID: p.id, Version: envV, Source: SourceEnv}
		}
	}
	for _, p := range m.products {
		envV, envMajor, envHasMajor := p.envVersion(env)
		switch {
		case envV != "":
			// Its pattern did not match above.
			continue
		case refHasMajor && !p.fits(refMajor):
			continue
		case !refHasMajor && envHasMajor && !p.fits(envMajor):
			// A variable of another major gives no version, but still names the image's major.
			continue
		}
		if !p.matches(repo) {
			continue
		}
		a := Assignment{ProductID: p.id}
		if p.hasSch {
			a.Version, a.Source = p.imageVersion(ref.Tag, label)
		}
		return a
	}
	return Assignment{}
}

// imageMajor is the image's major as judged for a product of kind: the tag's, else the label's (refMajor), else that
// of the variable of a matching product of the same kind that reads a valid version from it (eclipse-temurin:latest
// with JAVA_VERSION=21.0.5+11 is a 21 image for a jdk product). Another kind's variable says nothing about it: PHP 8
// in a Go app's image is no Go major.
func (m *Mapper) imageMajor(kind watch.Kind, refMajor int, refHasMajor bool, repo []string,
	env map[string]string) (int, bool) {
	if refHasMajor {
		return refMajor, true
	}
	for _, q := range m.products {
		if q.kind != kind || !q.matches(repo) {
			continue
		}
		if v, major, ok := q.envVersion(env); v != "" && ok {
			return major, true
		}
	}
	return 0, false
}

// matches reports whether one of the product's patterns matches the repository segments.
func (p product) matches(repo []string) bool {
	for _, pat := range p.patterns {
		if matchSegments(pat, repo) {
			return true
		}
	}
	return false
}

// fits reports whether major is one the product's images may have (any for a product without majors).
func (p product) fits(major int) bool { return p.majors == nil || slices.Contains(p.majors, major) }

// envVersion reads the product's version variable from env under the scheme's rule (as versionFrom): the version,
// "" when the product names no variable, the image does not report it, its value gives no version, or that version's
// major is not one of the product's. major is the value's leading major, hasMajor false when there is none.
func (p product) envVersion(env map[string]string) (version string, major int, hasMajor bool) {
	if p.versionEnv == "" || env[p.versionEnv] == "" {
		return "", 0, false
	}
	raw := env[p.versionEnv]
	major, hasMajor = leadingMajor(raw, "")
	version = versionFrom(p.scheme, raw)
	if version != "" && hasMajor && !p.fits(major) {
		version = ""
	}
	return version, major, hasMajor
}

// imageVersion is an image's version from its tag, else its label (as Version), and where it came from; "", "" when
// neither gives one. The product's version variable comes before both (assign): the operator named it, and a date tag
// or a base image's inherited label would otherwise win.
func (p product) imageVersion(tag, label string) (version, source string) {
	if v := versionFrom(p.scheme, tag); v != "" {
		return v, SourceTag
	}
	if v := versionFrom(p.scheme, label); v != "" {
		return v, SourceLabel
	}
	return "", ""
}

// tagVersion is the version a tag gives the product under assign's rules: the scheme's rule of versionFrom (three
// release fields at least, normalised), and a leading major one of the product's own. "" when the tag gives none.
func (p product) tagVersion(tag string) string {
	if !p.hasSch {
		return ""
	}
	if major, ok := leadingMajor(tag, ""); ok && !p.fits(major) {
		return ""
	}
	v, _ := p.imageVersion(tag, "")
	return v
}

// product is the product of that id; false when the watchlist has none.
func (m *Mapper) product(id string) (product, bool) {
	for _, p := range m.products {
		if p.id == id {
			return p, true
		}
	}
	return product{}, false
}

// TagRule is the rule an image tag of productID is read with (as for a tag on the image itself) and the order of that
// product's versions: valid gives a tag's normalised version, less reports whether version a is older than b. ok is
// false for an unknown product or one without a version scheme. An image product's tags are read as semver.
func (m *Mapper) TagRule(productID string) (valid func(tag string) (string, bool), less func(a, b string) bool, ok bool) {
	p, found := m.product(productID)
	if !found && m.imageProduct(productID) {
		p, found = product{id: productID, scheme: vercmp.Semver, hasSch: true}, true
	}
	if !found || !p.hasSch {
		return nil, nil, false
	}
	valid = func(tag string) (string, bool) {
		v := p.tagVersion(tag)
		return v, v != ""
	}
	less = func(a, b string) bool {
		c, err := vercmp.Compare(p.scheme, a, b)
		return err == nil && c < 0
	}
	return valid, less, true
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
