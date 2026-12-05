// Package source is the contract every data-source adapter speaks: normalised advisories, releases and support
// windows, one HTTP client, and the rule that decides whether a running version is affected.
package source

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/trick77/radar/internal/vercmp"
)

// Severity is a source's rating, ordered None < Low < Medium < High < Critical.
type Severity int

const (
	// SeverityNone means the source gives no rating.
	SeverityNone Severity = iota
	// SeverityLow is a low rating.
	SeverityLow
	// SeverityMedium is a medium (moderate) rating.
	SeverityMedium
	// SeverityHigh is a high (important) rating.
	SeverityHigh
	// SeverityCritical is a critical rating.
	SeverityCritical
)

// ParseSeverity maps a source's rating word, case-insensitive, to a Severity: "low", "medium"/"moderate"/"m",
// "high"/"important"/"h", "critical"/"c". Anything else is SeverityNone.
func ParseSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return SeverityLow
	case "medium", "moderate", "m":
		return SeverityMedium
	case "high", "important", "h":
		return SeverityHigh
	case "critical", "c":
		return SeverityCritical
	default:
		return SeverityNone
	}
}

// SeverityFromScore maps a CVSS base score to its band: >= 9 critical, >= 7 high, >= 4 medium, > 0 low, else none.
func SeverityFromScore(score float64) Severity {
	switch {
	case score >= 9:
		return SeverityCritical
	case score >= 7:
		return SeverityHigh
	case score >= 4:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	default:
		return SeverityNone
	}
}

// String returns "none", "low", "medium", "high" or "critical".
func (s Severity) String() string {
	switch s {
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "medium"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	default:
		return "none"
	}
}

// PackageRef names a tracked package: Ecosystem is one of PyPI, Maven, Packagist, JDK, PHP, WordPress,
// WordPress-plugin, Go, GitHub (the repo's owner/name, lower case).
type PackageRef struct{ Ecosystem, Name string }

// Affected is the part of an advisory about one tracked package.
type Affected struct {
	Package  PackageRef
	Ranges   []vercmp.Range
	Versions []string // versions listed one by one, when the source does that
}

// Advisory is one source's view of one vulnerability, already narrowed to tracked packages.
type Advisory struct {
	Source     string   // "osv", "ghsa", "nvd", "openjdk", "wpvuln"
	ID         string   // the source's own id
	Aliases    []string // other ids for the same vulnerability (CVE-…, GHSA-…), upper-case, without ID itself
	Summary    string
	Details    string
	URL        string
	Published  time.Time
	Modified   time.Time
	Severity   Severity
	CVSSScore  float64 // 0 when the source gives none
	CVSSVector string
	CWEs       []string
	Withdrawn  bool
	Affected   []Affected
	// Complete lists the packages for which Affected is the source's whole answer (possibly no entry at all): the
	// store replaces the record's stored entries for them instead of merging into them. Sources that ask one vuln
	// several times with partial answers (NVD: one CVE through several CPEs) leave it empty.
	Complete []PackageRef
	Raw      json.RawMessage // the source's record, stored verbatim
}

// Release is one published version of a package.
type Release struct {
	Version    string
	Published  time.Time // zero when unknown
	Prerelease bool
	Yanked     bool
	// NoImage marks a stable release the product's image repository has no tag for (watchlist registry); never
	// set by a release adapter.
	NoImage bool
}

// Cycle is one release line's support window (endoflife.date).
type Cycle struct {
	Line     string // "3.4", "8.3", "25"
	Released time.Time
	EOL      time.Time // zero = no date known
	EOLKnown bool      // false when the source says "not yet decided"
	Latest   string
	LTS      bool
}
