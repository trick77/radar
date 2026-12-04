package vercmp

import (
	"regexp"
	"strings"
)

// dottedRe: optional "v", 1 to 4 numeric fields, optional pre-release or patch-level tail.
var dottedRe = regexp.MustCompile(`(?i)^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?` +
	`(?:[-.]?(dev|ea|alpha|a|beta|b|rc|pl|p)\.?(\d+)?)?$`)

// Dotted tail ranks in ascending order.
const (
	dottedDev = iota
	dottedEA
	dottedAlpha
	dottedBeta
	dottedRC
	dottedRelease
	dottedPatch
)

type dottedVersion struct {
	fields []string
	tail   int
	tailN  string
}

func parseDotted(v string) (parsed, bool) {
	m := dottedRe.FindStringSubmatch(v)
	if m == nil {
		return nil, false
	}
	d := &dottedVersion{tail: dottedRelease, tailN: normNum(m[6])}
	for _, f := range m[1:5] {
		if f != "" {
			d.fields = append(d.fields, normNum(f))
		}
	}
	switch strings.ToLower(m[5]) {
	case "":
	case "dev":
		d.tail = dottedDev
	case "ea":
		d.tail = dottedEA
	case "alpha", "a":
		d.tail = dottedAlpha
	case "beta", "b":
		d.tail = dottedBeta
	case "rc":
		d.tail = dottedRC
	default: // pl, p
		d.tail = dottedPatch
	}
	return d, true
}

func (d *dottedVersion) cmp(other parsed) int {
	o := other.(*dottedVersion)
	if c := cmpFields(d.fields, o.fields); c != 0 {
		return c
	}
	if c := sign(d.tail - o.tail); c != 0 {
		return c
	}
	return cmpNum(d.tailN, o.tailN)
}

func (d *dottedVersion) prerelease() bool { return d.tail < dottedRelease }

func (d *dottedVersion) line() string { return field(d.fields, 0) + "." + field(d.fields, 1) }

// jdkVersion is an OpenJDK version: everything from the first "+" or "-" is dropped for ordering.
type jdkVersion struct {
	fields []string
	pre    bool
}

func parseJDK(v string) (parsed, bool) {
	v = strings.TrimPrefix(v, "jdk-")
	suffix := ""
	if i := strings.IndexAny(v, "+-"); i >= 0 {
		v, suffix = v[:i], v[i:]
	}
	parts := strings.Split(v, ".")
	if len(parts) > 5 {
		return nil, false
	}
	j := &jdkVersion{pre: strings.HasPrefix(suffix, "-ea") || strings.HasPrefix(suffix, "-beta")}
	for _, p := range parts {
		if !isDigits(p) {
			return nil, false
		}
		j.fields = append(j.fields, normNum(p))
	}
	return j, true
}

func (j *jdkVersion) cmp(other parsed) int { return cmpFields(j.fields, other.(*jdkVersion).fields) }

func (j *jdkVersion) prerelease() bool { return j.pre }

func (j *jdkVersion) line() string { return j.fields[0] }
