package composehook

import (
	"regexp"
	"strings"

	"github.com/trick77/radar/internal/vercmp"
)

// numericRe is a version's leading run of dot-separated numbers.
var numericRe = regexp.MustCompile(`^\d+(?:\.\d+)*`)

// variant splits the tag a container runs into the image variant (suffix) and the version it names (lead, without its
// "v"): "9-chromium" → "-chromium", "9". A tag without a leading version is all variant ("alpine" → "-alpine"); no tag
// and "latest" name neither. ok is false for a tag whose numbers are no version ("9..1").
func variant(tag string) (suffix, lead string, ok bool) {
	if tag == "" || tag == "latest" {
		return "", "", true
	}
	rest := trimV(tag)
	lead = numericRe.FindString(rest)
	if lead == "" {
		return "-" + tag, "", true
	}
	suffix = rest[len(lead):]
	if suffix == "." || strings.HasPrefix(suffix, "..") {
		return "", "", false
	}
	return suffix, lead, true
}

// trimV drops the "v" of a tag like v1.2.3; other words keep theirs.
func trimV(tag string) string {
	if len(tag) > 1 && tag[0] == 'v' && tag[1] >= '0' && tag[1] <= '9' {
		return tag[1:]
	}
	return tag
}

// leadFits reports whether a tag naming lead can be the running version: 9 fits 9.18.0, 9.1 does not. A tag that
// disagrees with it (a date tag, a container not recreated since) says nothing about the tag to wait for.
func leadFits(lead, running string) bool {
	return lead == "" || lead == running || strings.HasPrefix(running, lead+".")
}

// tagRule is the rule for the registry tags that carry the fix fixedIn in the variant suffix. valid takes a tag that
// is exactly a release at or above fixedIn, with or without "v", plus suffix, and gives that release; one naming fewer
// numbers than fixedIn floats (9.19-chromium) and does not count. tagOf is the tag valid saw for a version, the one
// without "v" when there are both.
func tagRule(sc vercmp.Scheme, suffix, fixedIn string) (valid func(tag string) (string, bool),
	tagOf func(version string) string) {
	fields := numericFields(trimV(fixedIn))
	seen := map[string]string{}
	valid = func(tag string) (string, bool) {
		base, ok := strings.CutSuffix(tag, suffix)
		if !ok {
			return "", false
		}
		v := trimV(base)
		// What is left behind a "-" is another variant, which some schemes would read as part of the version.
		if strings.Contains(v, "-") || numericFields(v) < max(fields, 1) || !vercmp.Valid(sc, v) ||
			vercmp.Prerelease(sc, v) {
			return "", false
		}
		if c, err := vercmp.Compare(sc, v, fixedIn); err != nil || c < 0 {
			return "", false
		}
		if _, dup := seen[v]; !dup || base == v {
			seen[v] = tag
		}
		return v, true
	}
	return valid, func(version string) string { return seen[version] }
}

// numericFields counts the dot-separated numbers v starts with.
func numericFields(v string) int {
	n := numericRe.FindString(v)
	if n == "" {
		return 0
	}
	return strings.Count(n, ".") + 1
}

// withoutDigest is the image ref as reported, without its "@sha256:…".
func withoutDigest(image string) string {
	ref, _, _ := strings.Cut(image, "@")
	return ref
}

// repoOf is the image ref as reported, without tag and digest; not normalised, as the receiver looks for it in a
// compose file.
func repoOf(image string) string {
	ref := withoutDigest(image)
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		return ref[:i]
	}
	return ref
}

// tagOfRef is the tag of the image ref as reported, "" without one. Tags are case-sensitive, inventory.ParseRef
// lowercases them.
func tagOfRef(image string) string {
	return strings.TrimPrefix(strings.TrimPrefix(withoutDigest(image), repoOf(image)), ":")
}
