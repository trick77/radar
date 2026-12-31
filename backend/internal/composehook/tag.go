package composehook

import (
	"cmp"
	"regexp"
	"strings"

	"github.com/trick77/radar/internal/vercmp"
)

var (
	// numericRe is a version's leading run of dot-separated numbers.
	numericRe = regexp.MustCompile(`^\d+(?:\.\d+)*`)
	// wordPrefixRe is an alphabetic "word-" ahead of the version, by the rule package inventory reads versions with.
	wordPrefixRe = regexp.MustCompile(`^([A-Za-z]+-)v?\d`)
)

// variant splits the tag a container runs into the image variant (prefix and suffix) and the version it names (lead,
// without its "v"): "9-chromium" → "", "9", "-chromium"; "main-v1.98.4-stable" → "main-", "1.98.4", "-stable". A tag
// without a version is all suffix ("alpine" → "-alpine"); no tag and "latest" name nothing. ok is false for a tag whose
// numbers are no version ("9..1").
func variant(tag string) (prefix, lead, suffix string, ok bool) {
	if tag == "" || tag == "latest" {
		return "", "", "", true
	}
	if m := wordPrefixRe.FindStringSubmatch(tag); m != nil {
		prefix = m[1]
	}
	rest := trimV(tag[len(prefix):])
	lead = numericRe.FindString(rest)
	if lead == "" {
		return "", "", "-" + tag, true
	}
	suffix = rest[len(lead):]
	if suffix == "." || strings.HasPrefix(suffix, "..") {
		return "", "", "", false
	}
	return prefix, lead, suffix, true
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
	return inLine(lead, running)
}

// lineOf is the release line a floating tag follows: its lead when that names fewer numbers than running (9, 8.3), ""
// for a tag that names the full version or none, which follows no line.
func lineOf(lead, running string) string {
	if numericFields(lead) < numericFields(trimV(running)) {
		return lead
	}
	return ""
}

// inLine reports whether version is of the release line: 8.3.31 is of 8.3, 8.4.0 is not. Every version is of line "".
func inLine(line, version string) bool {
	return line == "" || version == line || strings.HasPrefix(version, line+".")
}

// tagRule gives the release tag stands for when it answers q: it is exactly q's prefix, a release of q's line at or
// above its fixedIn, with or without "v", and q's suffix. One naming fewer numbers than fixedIn floats (9.19-chromium)
// and does not count.
func tagRule(q tagQuery, tag string) (version string, ok bool) {
	base, ok := strings.CutPrefix(tag, q.prefix)
	if !ok {
		return "", false
	}
	if base, ok = strings.CutSuffix(base, q.suffix); !ok {
		return "", false
	}
	v := trimV(base)
	// What is left behind a "-" is another variant, which some schemes would read as part of the version.
	if strings.Contains(v, "-") || numericFields(v) < max(numericFields(trimV(q.fixedIn)), 1) || !inLine(q.line, v) ||
		!vercmp.Valid(q.scheme, v) || vercmp.Prerelease(q.scheme, v) {
		return "", false
	}
	if c, err := vercmp.Compare(q.scheme, v, q.fixedIn); err != nil || c < 0 {
		return "", false
	}
	return v, true
}

// lowestTag is the one of tags with the lowest version answering q, "" when none does. Whatever the order of tags,
// versions that rank equal go by their text, and of one version's tags the one without "v" wins.
func lowestTag(q tagQuery, tags []string) string {
	var lowest, lowestVersion string
	for _, tag := range tags {
		v, ok := tagRule(q, tag)
		if !ok {
			continue
		}
		if lowest != "" {
			c, _ := vercmp.Compare(q.scheme, v, lowestVersion) // both passed tagRule
			if cmp.Or(c, cmp.Compare(v, lowestVersion), cmp.Compare(len(tag), len(lowest))) >= 0 {
				continue
			}
		}
		lowest, lowestVersion = tag, v
	}
	return lowest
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
