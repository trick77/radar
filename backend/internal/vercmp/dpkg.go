package vercmp

import "strings"

// dpkgVersion is a Debian package version, [epoch:]upstream[-revision], ordered as dpkg does.
type dpkgVersion struct {
	epoch, upstream, revision string
}

func parseDpkg(v string) (parsed, bool) {
	if v == "" || strings.ContainsAny(v, " \t\r\n\v\f") {
		return nil, false
	}
	d := &dpkgVersion{epoch: "0"}
	if i := strings.IndexByte(v, ':'); i >= 0 {
		if !isDigits(v[:i]) {
			return nil, false
		}
		d.epoch, v = normNum(v[:i]), v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		if i == len(v)-1 {
			return nil, false
		}
		v, d.revision = v[:i], v[i+1:]
	}
	if v == "" {
		return nil, false
	}
	d.upstream = v
	return d, true
}

func (d *dpkgVersion) cmp(other parsed) int {
	o := other.(*dpkgVersion)
	if c := cmpNum(d.epoch, o.epoch); c != 0 {
		return c
	}
	if c := verrevcmp(d.upstream, o.upstream); c != 0 {
		return c
	}
	return verrevcmp(d.revision, o.revision)
}

// dpkgOrder ranks a byte of a non-digit run: "~" before end of string, letters before everything else.
func dpkgOrder(c byte, end bool) int {
	switch {
	case end:
		return 0
	case c == '~':
		return -1
	case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		return int(c)
	}
	return int(c) + 256
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// verrevcmp is dpkg's comparison of an upstream version or revision: alternating non-digit and digit runs.
func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !isDigit(a[i]) || j < len(b) && !isDigit(b[j]) {
			ea := i >= len(a) || isDigit(a[i])
			eb := j >= len(b) || isDigit(b[j])
			var ca, cb byte
			if !ea {
				ca = a[i]
			}
			if !eb {
				cb = b[j]
			}
			if c := sign(dpkgOrder(ca, ea) - dpkgOrder(cb, eb)); c != 0 {
				return c
			}
			if !ea {
				i++
			}
			if !eb {
				j++
			}
		}
		si := i
		for i < len(a) && isDigit(a[i]) {
			i++
		}
		sj := j
		for j < len(b) && isDigit(b[j]) {
			j++
		}
		if c := cmpNum(normNum(a[si:i]), normNum(b[sj:j])); c != 0 {
			return c
		}
	}
	return 0
}

func (d *dpkgVersion) prerelease() bool {
	return strings.Contains(d.upstream, "~") || strings.Contains(d.revision, "~")
}

// line is best effort: the leading digits of the first two dot fields of upstream.
func (d *dpkgVersion) line() string {
	fields := strings.SplitN(d.upstream, ".", 3)
	first := leadingDigits(fields[0])
	if first == "" {
		return fields[0]
	}
	if len(fields) > 1 {
		if second := leadingDigits(fields[1]); second != "" {
			return first + "." + second
		}
	}
	return first
}

func leadingDigits(s string) string {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return s[:i]
}
