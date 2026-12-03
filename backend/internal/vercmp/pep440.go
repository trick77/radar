package vercmp

import (
	"regexp"
	"strings"
)

// pep440Re is the PEP 440 public version pattern plus local label, case-insensitive.
var pep440Re = regexp.MustCompile(`(?i)^v?(?:(\d+)!)?(\d+(?:\.\d+)*)` +
	`(?:[-_.]?(alpha|beta|preview|pre|rc|a|b|c)[-_.]?(\d+)?)?` +
	`(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d+)?)?` +
	`(?:[-_.]?(dev)[-_.]?(\d+)?)?` +
	`(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$`)

// Pre-release phases in order; preDevOnly sorts a bare .devN before every pre-release of the same release.
const (
	preDevOnly = iota - 1
	preAlpha
	preBeta
	preRC
	preNone
)

type pep440Version struct {
	epoch   string
	release []string
	pre     int
	preN    string
	hasPost bool
	postN   string
	hasDev  bool
	devN    string
}

func parsePEP440(v string) (parsed, bool) {
	m := pep440Re.FindStringSubmatch(v)
	if m == nil {
		return nil, false
	}
	p := &pep440Version{epoch: normNum(m[1]), pre: preNone, preN: "0", postN: "0", devN: "0"}
	for _, f := range strings.Split(m[2], ".") {
		p.release = append(p.release, normNum(f))
	}
	switch strings.ToLower(m[3]) {
	case "":
	case "a", "alpha":
		p.pre = preAlpha
	case "b", "beta":
		p.pre = preBeta
	default: // rc, c, pre, preview
		p.pre = preRC
	}
	if m[3] != "" {
		p.preN = normNum(m[4])
	}
	if m[5] != "" || m[6] != "" {
		p.hasPost = true
		p.postN = normNum(m[5] + m[7])
	}
	if m[8] != "" {
		p.hasDev = true
		p.devN = normNum(m[9])
		if p.pre == preNone && !p.hasPost {
			p.pre = preDevOnly
		}
	}
	return p, true
}

func (p *pep440Version) cmp(other parsed) int {
	o := other.(*pep440Version)
	if c := cmpNum(p.epoch, o.epoch); c != 0 {
		return c
	}
	if c := cmpFields(p.release, o.release); c != 0 {
		return c
	}
	if c := sign(p.pre - o.pre); c != 0 {
		return c
	}
	if c := cmpNum(p.preN, o.preN); c != 0 {
		return c
	}
	if p.hasPost != o.hasPost {
		if p.hasPost {
			return 1
		}
		return -1
	}
	if c := cmpNum(p.postN, o.postN); c != 0 {
		return c
	}
	if p.hasDev != o.hasDev {
		if p.hasDev {
			return -1
		}
		return 1
	}
	return cmpNum(p.devN, o.devN)
}

func (p *pep440Version) prerelease() bool {
	return p.hasDev || (p.pre != preNone && p.pre != preDevOnly)
}

func (p *pep440Version) line() string {
	return field(p.release, 0) + "." + field(p.release, 1)
}
