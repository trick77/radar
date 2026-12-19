package source

import "github.com/trick77/radar/internal/vercmp"

// Verdict says whether a running version is hit by an advisory.
type Verdict int

const (
	// NotAffected means the version lies outside every affected range.
	NotAffected Verdict = iota
	// AffectedYes means the version lies in an affected range or is listed as affected.
	AffectedYes
	// AffectedUnknown means the advisory's data or the version cannot be evaluated.
	AffectedUnknown
)

// String returns "not-affected", "affected" or "unknown".
func (v Verdict) String() string {
	switch v {
	case NotAffected:
		return "not-affected"
	case AffectedYes:
		return "affected"
	default:
		return "unknown"
	}
}

// Match decides whether ver of pkg is affected by a, and which fixed version to move to.
// fixed is the lowest Fixed bound above ver in ver's own release line when there is one, else the lowest Fixed bound
// above ver; "" when none, and always "" for NotAffected.
//
// Every range is read on its own bounds and every listed version is compared. A range without a lower bound
// (Introduced "" or "0") is the one exception: sources publish backports as overlapping open ranges (< 1.106.9,
// < 1.108.6, < 1.109.1), and 1.106.9 is patched although it is below 1.108.6. Such a range holds ver only while no
// Fixed bound of ver's own release line is at or below ver. A range with a lower bound always holds what it
// contains: "introduced 0, fixed 2.4.1" plus "introduced 2.4.5, fixed 2.4.7" affects 2.4.6.
func Match(a Advisory, pkg PackageRef, ver string) (v Verdict, fixed string) {
	scheme, _ := vercmp.ForEcosystem(pkg.Ecosystem) // "" for an unknown ecosystem: MatchScheme says unknown
	return MatchScheme(a, pkg, ver, scheme)
}

// MatchScheme is Match with the version scheme given instead of taken from pkg's ecosystem (a package bundled in
// an own image: vercmp.ForBundled). scheme "" judges every version unknown.
func MatchScheme(a Advisory, pkg PackageRef, ver string, scheme vercmp.Scheme) (v Verdict, fixed string) {
	var entries []Affected
	for _, e := range a.Affected {
		if e.Package == pkg {
			entries = append(entries, e)
		}
	}
	if len(entries) == 0 {
		return NotAffected, ""
	}
	if scheme == "" || !vercmp.Valid(scheme, ver) {
		return AffectedUnknown, ""
	}
	line, _ := vercmp.Line(scheme, ver) // ver is valid
	lineFixed := fixedInLine(scheme, entries, line, ver)

	hit, skipped, empty := false, false, false
	for _, e := range entries {
		if len(e.Ranges) == 0 && len(e.Versions) == 0 {
			empty = true
		}
		for _, lv := range e.Versions {
			if lv == ver {
				hit = true
			} else if c, err := vercmp.Compare(scheme, lv, ver); err == nil && c == 0 {
				hit = true
			}
		}
		for _, r := range e.Ranges {
			if r.OpenLower() && lineFixed {
				continue // ver's own line is fixed: an open range of another backport line does not hold it
			}
			in, err := r.Contains(scheme, ver)
			if err != nil {
				skipped = true
				continue
			}
			if in {
				hit = true
			}
		}
	}
	switch {
	case hit:
		return AffectedYes, nextFixed(scheme, entries, line, ver)
	case lineFixed:
		return NotAffected, ""
	case skipped || empty:
		return AffectedUnknown, nextFixed(scheme, entries, line, ver)
	default:
		return NotAffected, ""
	}
}

// fixedInLine reports whether some Fixed bound shares ver's release line and ver has reached it.
func fixedInLine(scheme vercmp.Scheme, entries []Affected, line, ver string) bool {
	for _, e := range entries {
		for _, r := range e.Ranges {
			if r.Fixed == "" {
				continue
			}
			fl, err := vercmp.Line(scheme, r.Fixed)
			if err != nil || fl != line {
				continue
			}
			if c, err := vercmp.Compare(scheme, ver, r.Fixed); err == nil && c >= 0 {
				return true
			}
		}
	}
	return false
}

// nextFixed is the lowest Fixed bound above ver in ver's release line, else the lowest one above ver; "" when none.
func nextFixed(scheme vercmp.Scheme, entries []Affected, line, ver string) string {
	var sameLine, overall string
	lower := func(cur, cand string) string {
		if cur == "" {
			return cand
		}
		if c, err := vercmp.Compare(scheme, cand, cur); err == nil && c < 0 {
			return cand
		}
		return cur
	}
	for _, e := range entries {
		for _, r := range e.Ranges {
			if r.Fixed == "" {
				continue
			}
			if c, err := vercmp.Compare(scheme, r.Fixed, ver); err != nil || c <= 0 {
				continue
			}
			overall = lower(overall, r.Fixed)
			if fl, _ := vercmp.Line(scheme, r.Fixed); fl == line {
				sameLine = lower(sameLine, r.Fixed)
			}
		}
	}
	if sameLine != "" {
		return sameLine
	}
	return overall
}
