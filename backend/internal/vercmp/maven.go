package vercmp

import "strings"

// Maven ComparableVersion, restricted to the shapes found on Central: a version starts with a digit and holds only
// letters, digits, "." and "-", with no empty segment.

type mavenKind int

const (
	mavenInt mavenKind = iota
	mavenStr
	mavenList
)

type mavenItem struct {
	kind  mavenKind
	num   string // mavenInt: normalised digits
	qual  string // mavenStr: canonical qualifier ("" for a release)
	items []*mavenItem
}

// mavenQualifiers in ascending order; a release ("") sits between snapshot and sp, unknown ones sort after sp.
var mavenQualifiers = []string{"alpha", "beta", "milestone", "rc", "snapshot", "", "sp"}

var mavenAliases = map[string]string{"ga": "", "final": "", "release": "", "cr": "rc"}

const mavenReleaseRank = 5

func mavenRank(q string) int {
	for i, k := range mavenQualifiers {
		if k == q {
			return i
		}
	}
	return len(mavenQualifiers)
}

func cmpQual(a, b string) int {
	ra, rb := mavenRank(a), mavenRank(b)
	if ra != rb {
		return sign(ra - rb)
	}
	return strings.Compare(a, b)
}

func newMavenItem(digits bool, s string, followedByDigit bool) *mavenItem {
	if digits {
		return &mavenItem{kind: mavenInt, num: normNum(s)}
	}
	if followedByDigit && len(s) == 1 {
		switch s {
		case "a":
			s = "alpha"
		case "b":
			s = "beta"
		case "m":
			s = "milestone"
		}
	}
	if a, ok := mavenAliases[s]; ok {
		s = a
	}
	return &mavenItem{kind: mavenStr, qual: s}
}

func (it *mavenItem) isNull() bool {
	switch it.kind {
	case mavenInt:
		return it.num == "0"
	case mavenStr:
		return mavenRank(it.qual) == mavenReleaseRank
	default:
		return len(it.items) == 0
	}
}

// normalize drops trailing null items, stepping over nested lists.
func (it *mavenItem) normalize() {
	for i := len(it.items) - 1; i >= 0; i-- {
		last := it.items[i]
		if last.isNull() {
			it.items = append(it.items[:i], it.items[i+1:]...)
		} else if last.kind != mavenList {
			break
		}
	}
}

func validMaven(v string) bool {
	if v == "" || v[0] < '0' || v[0] > '9' {
		return false
	}
	prevSep := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '.' || c == '-':
			if prevSep {
				return false
			}
			prevSep = true
			continue
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z':
		default:
			return false
		}
		prevSep = false
	}
	return !prevSep
}

func parseMaven(v string) (parsed, bool) {
	v = strings.ToLower(v)
	if !validMaven(v) {
		return nil, false
	}
	root := &mavenItem{kind: mavenList}
	list := root
	stack := []*mavenItem{root}
	push := func() {
		sub := &mavenItem{kind: mavenList}
		list.items = append(list.items, sub)
		list = sub
		stack = append(stack, sub)
	}
	digits := false
	start := 0
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '.':
			list.items = append(list.items, newMavenItem(digits, v[start:i], false))
			start = i + 1
		case c == '-':
			list.items = append(list.items, newMavenItem(digits, v[start:i], false))
			start = i + 1
			push()
		case c >= '0' && c <= '9':
			if !digits && i > start {
				list.items = append(list.items, newMavenItem(false, v[start:i], true))
				start = i
				push()
			}
			digits = true
		default:
			if digits && i > start {
				list.items = append(list.items, newMavenItem(true, v[start:i], false))
				start = i
				push()
			}
			digits = false
		}
	}
	list.items = append(list.items, newMavenItem(digits, v[start:], false))
	for i := len(stack) - 1; i >= 0; i-- {
		stack[i].normalize()
	}
	return root, true
}

// cmpMaven compares two items; nil stands for a missing item.
func cmpMaven(a, b *mavenItem) int {
	if a == nil {
		if b == nil {
			return 0
		}
		return -cmpMaven(b, nil)
	}
	switch a.kind {
	case mavenInt:
		switch {
		case b == nil:
			if a.num == "0" {
				return 0
			}
			return 1
		case b.kind == mavenInt:
			return cmpNum(a.num, b.num)
		}
		return 1
	case mavenStr:
		switch {
		case b == nil:
			return cmpQual(a.qual, "")
		case b.kind == mavenStr:
			return cmpQual(a.qual, b.qual)
		}
		return -1
	}
	switch {
	case b == nil:
		if len(a.items) == 0 {
			return 0
		}
		return cmpMaven(a.items[0], nil)
	case b.kind == mavenInt:
		return -1
	case b.kind == mavenStr:
		return 1
	}
	for i := 0; i < max(len(a.items), len(b.items)); i++ {
		var l, r *mavenItem
		if i < len(a.items) {
			l = a.items[i]
		}
		if i < len(b.items) {
			r = b.items[i]
		}
		if c := cmpMaven(l, r); c != 0 {
			return c
		}
	}
	return 0
}

func (it *mavenItem) cmp(other parsed) int {
	return cmpMaven(it, other.(*mavenItem))
}

func (it *mavenItem) prerelease() bool {
	if it.kind == mavenStr {
		return mavenRank(it.qual) < mavenReleaseRank
	}
	for _, sub := range it.items {
		if sub.prerelease() {
			return true
		}
	}
	return false
}

func (it *mavenItem) line() string {
	num := func(i int) string {
		if i < len(it.items) && it.items[i].kind == mavenInt {
			return it.items[i].num
		}
		return "0"
	}
	return num(0) + "." + num(1)
}
