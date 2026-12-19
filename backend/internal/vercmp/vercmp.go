// Package vercmp parses and compares version strings per ecosystem, tests them against affected ranges and names
// the release line a version belongs to.
package vercmp

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Scheme selects the parsing and ordering rules of an ecosystem.
type Scheme string

const (
	// PEP440 is the PyPI scheme.
	PEP440 Scheme = "pep440"
	// Maven is the Maven Central scheme (ComparableVersion ordering).
	Maven Scheme = "maven"
	// Dotted covers PHP, Packagist, WordPress, Go and GitHub: dotted numbers with an optional pre-release tail.
	Dotted Scheme = "dotted"
	// JDK is the OpenJDK scheme: up to five numeric fields, "+build" and "-suffix" ignored.
	JDK Scheme = "jdk"
	// Semver is SemVer 2.0 as Go modules (pseudo-versions included) and npm use it; "1.22" reads as 1.22.0.
	Semver Scheme = "semver"
	// Dpkg is the Debian package scheme, [epoch:]upstream[-revision].
	Dpkg Scheme = "dpkg"
)

// ErrInvalid is wrapped by every error about a version that does not parse under its scheme.
var ErrInvalid = errors.New("invalid version")

var ecosystems = map[string]Scheme{
	"pypi":             PEP440,
	"maven":            Maven,
	"packagist":        Dotted,
	"php":              Dotted,
	"wordpress":        Dotted,
	"wordpress-plugin": Dotted,
	"jdk":              JDK,
	"go":               Dotted,
	"github":           Dotted,
}

// ForEcosystem maps an ecosystem name (PyPI, Maven, Packagist, JDK, PHP, WordPress, WordPress-plugin, Go, GitHub) to
// its scheme; ok is false for an unknown name.
func ForEcosystem(ecosystem string) (s Scheme, ok bool) {
	s, ok = ecosystems[strings.ToLower(ecosystem)]
	return s, ok
}

// ForBundled maps the OSV ecosystem of a package bundled in one of our own images to its scheme: Go and npm to
// Semver, Debian and Debian:<release> to Dpkg; ok is false for anything else.
func ForBundled(ecosystem string) (s Scheme, ok bool) {
	e := strings.ToLower(ecosystem)
	switch {
	case e == "go", e == "npm":
		return Semver, true
	case e == "debian", strings.HasPrefix(e, "debian:"):
		return Dpkg, true
	}
	return "", false
}

// parsed is a version parsed under one scheme; cmp is only called with a value of the same scheme.
type parsed interface {
	cmp(other parsed) int
	prerelease() bool
	line() string
}

func parse(s Scheme, v string) (parsed, error) {
	var (
		p  parsed
		ok bool
	)
	switch s {
	case PEP440:
		p, ok = parsePEP440(v)
	case Maven:
		p, ok = parseMaven(v)
	case Dotted:
		p, ok = parseDotted(v)
	case JDK:
		p, ok = parseJDK(v)
	case Semver:
		p, ok = parseSemver(v)
	case Dpkg:
		p, ok = parseDpkg(v)
	default:
		return nil, fmt.Errorf("vercmp: unknown scheme %q", s)
	}
	if !ok {
		return nil, fmt.Errorf("vercmp: %s %q: %w", s, v, ErrInvalid)
	}
	return p, nil
}

// Compare returns -1, 0 or 1. An unparsable version is an error, never a guess.
func Compare(s Scheme, a, b string) (int, error) {
	pa, err := parse(s, a)
	if err != nil {
		return 0, err
	}
	pb, err := parse(s, b)
	if err != nil {
		return 0, err
	}
	return pa.cmp(pb), nil
}

// Valid reports whether v parses under s.
func Valid(s Scheme, v string) bool {
	_, err := parse(s, v)
	return err == nil
}

// Prerelease reports whether v is a pre-release (alpha, beta, rc, milestone, snapshot, dev, nightly). An unparsable
// version is not a pre-release.
func Prerelease(s Scheme, v string) bool {
	p, err := parse(s, v)
	return err == nil && p.prerelease()
}

// Line is the release line a version belongs to: "3.4" for Spring Boot 3.4.0, "8.3" for PHP 8.3.30, "25" for JDK
// 25.0.5.1, "1.98" for litellm 1.98.4. It is major.minor for every scheme except JDK, where it is the major alone,
// and Dpkg, where it is the leading digits of the first two upstream fields (best effort).
func Line(s Scheme, v string) (string, error) {
	p, err := parse(s, v)
	if err != nil {
		return "", err
	}
	return p.line(), nil
}

// Range is one affected interval as OSV and GHSA publish it. Introduced "" or "0" means from the first release.
// Exactly one of Fixed (exclusive) and LastAffected (inclusive) is normally set; both empty means every later version.
type Range struct {
	Introduced, Fixed, LastAffected string
	// IntroducedExclusive makes Introduced an exclusive lower bound (NVD's versionStartExcluding): Introduced itself
	// is not in the range.
	IntroducedExclusive bool `json:",omitempty"`
}

// OpenLower reports whether r has no lower bound: Introduced is "" or "0".
func (r Range) OpenLower() bool { return r.Introduced == "" || r.Introduced == "0" }

// Contains reports whether v lies in r. Fixed wins when both Fixed and LastAffected are set.
//
// An unparsable bound is an error, with one exception: a v at or past a readable upper bound lies outside r whatever
// Introduced says (Traefik's ">= v3.7.0-ea.1, <= v3.7.14" must not hold 3.8.0 just because of an unknown tag).
func (r Range) Contains(s Scheme, v string) (bool, error) {
	pv, err := parse(s, v)
	if err != nil {
		return false, err
	}
	above, upErr := r.aboveUpper(s, pv)
	if !r.OpenLower() {
		pi, err := parse(s, r.Introduced)
		if err != nil {
			if upErr == nil && above {
				return false, nil
			}
			return false, err
		}
		if c := pv.cmp(pi); c < 0 || c == 0 && r.IntroducedExclusive {
			return false, nil
		}
	}
	if upErr != nil {
		return false, upErr
	}
	return !above, nil
}

// aboveUpper reports whether pv lies past r's upper bound: at or above Fixed, else above LastAffected; false when r
// has neither.
func (r Range) aboveUpper(s Scheme, pv parsed) (bool, error) {
	switch {
	case r.Fixed != "":
		pf, err := parse(s, r.Fixed)
		if err != nil {
			return false, err
		}
		return pv.cmp(pf) >= 0, nil
	case r.LastAffected != "":
		pl, err := parse(s, r.LastAffected)
		if err != nil {
			return false, err
		}
		return pv.cmp(pl) > 0, nil
	default:
		return false, nil
	}
}

// Sort orders versions ascending under s; unparsable ones are returned separately, in input order. Equal versions
// keep their input order.
func Sort(s Scheme, vs []string) (sorted, invalid []string) {
	type entry struct {
		raw string
		p   parsed
	}
	var ok []entry
	for _, v := range vs {
		p, err := parse(s, v)
		if err != nil {
			invalid = append(invalid, v)
			continue
		}
		ok = append(ok, entry{v, p})
	}
	slices.SortStableFunc(ok, func(a, b entry) int { return a.p.cmp(b.p) })
	for _, e := range ok {
		sorted = append(sorted, e.raw)
	}
	return sorted, invalid
}

// normNum strips leading zeros from a string of ASCII digits; "" and "000" become "0".
func normNum(s string) string {
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

// cmpNum compares two normalised digit strings numerically, without overflow.
func cmpNum(a, b string) int {
	if c := len(a) - len(b); c != 0 {
		return sign(c)
	}
	return strings.Compare(a, b)
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// cmpFields compares numeric fields pairwise; a missing field counts as zero.
func cmpFields(a, b []string) int {
	for i := 0; i < max(len(a), len(b)); i++ {
		x, y := "0", "0"
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if c := cmpNum(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// field returns fs[i], or "0" when fs is shorter.
func field(fs []string, i int) string {
	if i < len(fs) {
		return fs[i]
	}
	return "0"
}
