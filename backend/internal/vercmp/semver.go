package vercmp

import "strings"

// semverVersion is a SemVer 2.0 version as Go modules and npm use it. Go pseudo-versions are ordinary prereleases.
type semverVersion struct {
	core [3]string
	pre  []string
}

func parseSemver(v string) (parsed, bool) {
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		if !validIdents(v[i+1:]) {
			return nil, false
		}
		v = v[:i]
	}
	s := &semverVersion{core: [3]string{"0", "0", "0"}}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		if !validIdents(v[i+1:]) {
			return nil, false
		}
		s.pre = strings.Split(v[i+1:], ".")
		v = v[:i]
	}
	fields := strings.Split(v, ".")
	if len(fields) > 3 {
		return nil, false
	}
	for i, f := range fields {
		if !isDigits(f) {
			return nil, false
		}
		s.core[i] = normNum(f)
	}
	return s, true
}

// validIdents reports whether s is a non-empty dot list of non-empty [0-9A-Za-z-] identifiers.
func validIdents(s string) bool {
	for _, id := range strings.Split(s, ".") {
		if id == "" {
			return false
		}
		for i := 0; i < len(id); i++ {
			c := id[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-') {
				return false
			}
		}
	}
	return true
}

func (s *semverVersion) cmp(other parsed) int {
	o := other.(*semverVersion)
	if c := cmpFields(s.core[:], o.core[:]); c != 0 {
		return c
	}
	switch {
	case len(s.pre) == 0 && len(o.pre) == 0:
		return 0
	case len(s.pre) == 0:
		return 1
	case len(o.pre) == 0:
		return -1
	}
	for i := 0; i < min(len(s.pre), len(o.pre)); i++ {
		if c := cmpIdent(s.pre[i], o.pre[i]); c != 0 {
			return c
		}
	}
	return sign(len(s.pre) - len(o.pre))
}

// cmpIdent orders prerelease identifiers: numeric ones numerically and below alphanumeric ones, those by byte.
func cmpIdent(a, b string) int {
	an, bn := isDigits(a), isDigits(b)
	switch {
	case an && bn:
		return cmpNum(normNum(a), normNum(b))
	case an:
		return -1
	case bn:
		return 1
	}
	return strings.Compare(a, b)
}

func (s *semverVersion) prerelease() bool { return len(s.pre) > 0 }

func (s *semverVersion) line() string { return s.core[0] + "." + s.core[1] }
