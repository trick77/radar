package ghsa

import (
	"fmt"
	"strings"

	"github.com/trick77/radar/internal/vercmp"
)

// ParseRange turns GitHub's vulnerable_version_range text into ranges.
//
// Grammar: alternatives separated by "||", each one of
//   - comma-separated comparisons ">= a", "> a", "< b", "<= b", "= a" in any order (">" counts as ">=");
//   - the dash form "a - b", inclusive at both ends;
//   - a bare version, meaning exactly that version.
//
// "<" gives Fixed, "<=" LastAffected, "=" and a bare version set Introduced and LastAffected to the same version.
// Versions are kept as written except that a leading "v" is dropped.
func ParseRange(s string) ([]vercmp.Range, error) {
	if strings.TrimSpace(s) == "" {
		return nil, fmt.Errorf("ghsa: empty version range")
	}
	var out []vercmp.Range
	for _, alt := range strings.Split(s, "||") {
		r, err := parseAlternative(strings.TrimSpace(alt))
		if err != nil {
			return nil, fmt.Errorf("ghsa: version range %q: %w", s, err)
		}
		out = append(out, r)
	}
	return out, nil
}

func parseAlternative(s string) (vercmp.Range, error) {
	if s == "" {
		return vercmp.Range{}, fmt.Errorf("empty alternative")
	}
	if lo, hi, ok := strings.Cut(s, " - "); ok {
		a, err := version(lo)
		if err != nil {
			return vercmp.Range{}, err
		}
		b, err := version(hi)
		if err != nil {
			return vercmp.Range{}, err
		}
		return vercmp.Range{Introduced: a, LastAffected: b}, nil
	}
	if !strings.ContainsAny(s, "<>=") {
		v, err := version(s)
		if err != nil {
			return vercmp.Range{}, err
		}
		return vercmp.Range{Introduced: v, LastAffected: v}, nil
	}
	var r vercmp.Range
	for _, part := range strings.Split(s, ",") {
		op, v, err := comparison(strings.TrimSpace(part))
		if err != nil {
			return vercmp.Range{}, err
		}
		switch op {
		case ">=", ">":
			if r.Introduced != "" {
				return vercmp.Range{}, fmt.Errorf("two lower bounds")
			}
			r.Introduced, r.IntroducedExclusive = v, op == ">"
		case "<":
			if r.Fixed != "" || r.LastAffected != "" {
				return vercmp.Range{}, fmt.Errorf("two upper bounds")
			}
			r.Fixed = v
		case "<=":
			if r.Fixed != "" || r.LastAffected != "" {
				return vercmp.Range{}, fmt.Errorf("two upper bounds")
			}
			r.LastAffected = v
		case "=":
			if r != (vercmp.Range{}) {
				return vercmp.Range{}, fmt.Errorf("exact version combined with bounds")
			}
			r = vercmp.Range{Introduced: v, LastAffected: v} // any further bound collides with these two
		}
	}
	return r, nil
}

// patchedList reads a patched_versions text holding one or more versions ("5.3.1", "5.2.4, 5.3.1", ">= 1.83.7-stable"),
// separated by commas or blanks, ">=" and a leading "v" dropped; tokens that are no version ("and") are skipped.
func patchedList(s string) []string {
	var out []string
	for _, tok := range strings.Fields(strings.ReplaceAll(s, ",", " ")) {
		tok = strings.TrimPrefix(tok, ">=")
		if tok == "" {
			continue
		}
		if v, err := version(tok); err == nil {
			out = append(out, v)
		}
	}
	return out
}

// comparison splits ">= 1.2" (space optional) into operator and version.
func comparison(s string) (op, v string, err error) {
	for _, o := range []string{">=", "<=", ">", "<", "="} {
		if rest, ok := strings.CutPrefix(s, o); ok {
			v, err := version(rest)
			return o, v, err
		}
	}
	return "", "", fmt.Errorf("no comparison operator in %q", s)
}

// stableSuffix is the release-channel tag LiteLLM appends to its versions ("1.83.7-stable"); the version itself is
// the part before it.
const stableSuffix = "-stable"

// version validates one version token: it starts with a digit (after an optional "v") and holds no blank, operator
// or separator. A trailing "-stable" (any case) is dropped.
func version(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	if n := len(s) - len(stableSuffix); n > 0 && strings.EqualFold(s[n:], stableSuffix) {
		s = s[:n]
	}
	if s == "" || s[0] < '0' || s[0] > '9' || strings.ContainsAny(s, " \t<>=,|") {
		return "", fmt.Errorf("bad version %q", s)
	}
	return s, nil
}
