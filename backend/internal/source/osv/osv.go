// Package osv fetches advisories from the OSV API (osv.dev) and normalises them into source.Advisory values.
package osv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

const (
	defaultBaseURL = "https://api.osv.dev"
	maxPages       = 50
	maxBody        = 32 << 20
)

// ecosystems maps the lower-cased tracked ecosystem to the name OSV expects.
var ecosystems = map[string]string{
	"pypi":      "PyPI",
	"maven":     "Maven",
	"packagist": "Packagist",
	"go":        "Go",
}

// Client talks to the OSV API. BaseURL "" = https://api.osv.dev.
type Client struct {
	HTTP    *source.Client
	BaseURL string
}

type queryPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type query struct {
	Package   queryPackage `json:"package"`
	PageToken string       `json:"page_token,omitempty"`
}

type queryResponse struct {
	Vulns         []json.RawMessage `json:"vulns"`
	NextPageToken string            `json:"next_page_token"`
}

// Package returns every OSV record for pkg, all pages (POST {base}/v1/query with {"package":{"name","ecosystem"},
// "page_token"}; follow "next_page_token" until empty, at most 50 pages).
// Only ecosystems OSV knows are valid here: PyPI, Maven, Packagist, Go; anything else is an error.
func (c Client) Package(ctx context.Context, pkg source.PackageRef) ([]source.Advisory, error) {
	eco, ok := ecosystems[strings.ToLower(pkg.Ecosystem)]
	if !ok {
		return nil, fmt.Errorf("osv: ecosystem %q not supported", pkg.Ecosystem)
	}
	if c.HTTP == nil {
		return nil, errors.New("osv: no HTTP client")
	}
	base := c.BaseURL
	if base == "" {
		base = defaultBaseURL
	}
	endpoint := strings.TrimRight(base, "/") + "/v1/query"

	var out []source.Advisory
	q := query{Package: queryPackage{Name: pkg.Name, Ecosystem: eco}}
	for page := 0; ; page++ {
		if page == maxPages {
			return nil, fmt.Errorf("osv: %s %s: more than %d pages", eco, pkg.Name, maxPages)
		}
		body, err := c.HTTP.PostJSON(ctx, endpoint, q, maxBody)
		if err != nil {
			return nil, fmt.Errorf("osv: query %s %s: %w", eco, pkg.Name, err)
		}
		var resp queryResponse
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("osv: query %s %s: decode: %w", eco, pkg.Name, err)
		}
		for _, raw := range resp.Vulns {
			a, ok, err := Convert(raw, pkg)
			if err != nil {
				return nil, err
			}
			if ok {
				out = append(out, a)
			}
		}
		if resp.NextPageToken == "" {
			return out, nil
		}
		q.PageToken = resp.NextPageToken
	}
}

type record struct {
	ID               string     `json:"id"`
	Aliases          []string   `json:"aliases"`
	Summary          string     `json:"summary"`
	Details          string     `json:"details"`
	Published        string     `json:"published"`
	Modified         string     `json:"modified"`
	Withdrawn        *string    `json:"withdrawn"`
	Severity         []severity `json:"severity"`
	DatabaseSpecific struct {
		Severity string   `json:"severity"`
		CWEIDs   []string `json:"cwe_ids"`
	} `json:"database_specific"`
	Affected []affected `json:"affected"`
}

type severity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type affected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Ranges   []osvRange `json:"ranges"`
	Versions []string   `json:"versions"`
}

type osvRange struct {
	Type   string  `json:"type"`
	Events []event `json:"events"`
}

type event struct {
	Introduced   *string `json:"introduced"`
	Fixed        *string `json:"fixed"`
	LastAffected *string `json:"last_affected"`
}

// Convert turns one OSV record into an Advisory narrowed to pkg; ok is false when the record has no affected entry
// for pkg.
func Convert(raw json.RawMessage, pkg source.PackageRef) (a source.Advisory, ok bool, err error) {
	var r record
	if err := json.Unmarshal(raw, &r); err != nil {
		return source.Advisory{}, false, fmt.Errorf("osv: decode record: %w", err)
	}
	if r.ID == "" {
		return source.Advisory{}, false, errors.New("osv: record without id")
	}
	var affs []source.Affected
	for _, e := range r.Affected {
		if !samePackage(e.Package.Ecosystem, e.Package.Name, pkg) {
			continue
		}
		norm := func(v string) string { return v }
		if strings.EqualFold(pkg.Ecosystem, "go") {
			norm = goVersion
		}
		af := source.Affected{Package: pkg, Ranges: ranges(e.Ranges, norm)}
		for _, v := range e.Versions {
			af.Versions = append(af.Versions, norm(v))
		}
		if len(af.Ranges) == 0 && len(af.Versions) == 0 {
			continue
		}
		affs = append(affs, af)
	}
	if len(affs) == 0 {
		return source.Advisory{}, false, nil
	}
	published, err := parseTime(r.Published)
	if err != nil {
		return source.Advisory{}, false, fmt.Errorf("osv: %s: published: %w", r.ID, err)
	}
	modified, err := parseTime(r.Modified)
	if err != nil {
		return source.Advisory{}, false, fmt.Errorf("osv: %s: modified: %w", r.ID, err)
	}
	a = source.Advisory{
		Source:     "osv",
		ID:         r.ID,
		Aliases:    aliases(r.ID, r.Aliases),
		Summary:    r.Summary,
		Details:    r.Details,
		URL:        "https://osv.dev/vulnerability/" + r.ID,
		Published:  published,
		Modified:   modified,
		Severity:   source.ParseSeverity(r.DatabaseSpecific.Severity),
		CVSSVector: cvssVector(r.Severity),
		Withdrawn:  r.Withdrawn != nil,
		Affected:   affs,
		Raw:        append(json.RawMessage(nil), raw...),
	}
	// A record rated only by its vector (no database_specific.severity) gets the score's band.
	if score, ok := source.CVSS3Score(a.CVSSVector); ok {
		a.CVSSScore = score
		if strings.TrimSpace(r.DatabaseSpecific.Severity) == "" {
			a.Severity = source.SeverityFromScore(score)
		}
	}
	if len(r.DatabaseSpecific.CWEIDs) > 0 {
		a.CWEs = append([]string(nil), r.DatabaseSpecific.CWEIDs...)
	}
	return a, true, nil
}

// samePackage reports whether an OSV package (ecosystem, name) is the tracked pkg.
func samePackage(ecosystem, name string, pkg source.PackageRef) bool {
	if !strings.EqualFold(ecosystem, pkg.Ecosystem) {
		return false
	}
	switch strings.ToLower(pkg.Ecosystem) {
	case "pypi":
		return normPyPI(name) == normPyPI(pkg.Name)
	case "maven", "packagist":
		return strings.EqualFold(name, pkg.Name)
	default:
		return name == pkg.Name
	}
}

// normPyPI is the PEP 503 name normalisation: lower-case, runs of "-", "_" and "." become one "-".
func normPyPI(s string) string {
	var b strings.Builder
	sep := false
	for _, r := range strings.ToLower(s) {
		if r == '-' || r == '_' || r == '.' {
			sep = true
			continue
		}
		if sep {
			b.WriteByte('-')
			sep = false
		}
		b.WriteRune(r)
	}
	if sep {
		b.WriteByte('-')
	}
	return b.String()
}

// goVersion drops the "+incompatible" a Go version of major 2 or above carries on a module without a /vN path: the
// release adapter stores that version without it, and the version scheme cannot parse it.
func goVersion(v string) string { return strings.TrimSuffix(v, "+incompatible") }

// ranges walks the events of every ECOSYSTEM and SEMVER range, passing each version through norm; GIT ranges are
// ignored.
func ranges(rs []osvRange, norm func(string) string) []vercmp.Range {
	var out []vercmp.Range
	for _, r := range rs {
		if r.Type != "ECOSYSTEM" && r.Type != "SEMVER" {
			continue
		}
		var cur *vercmp.Range
		for _, ev := range r.Events {
			switch {
			case ev.Introduced != nil:
				if cur != nil {
					continue // still open: the earlier introduction stands
				}
				intro := norm(*ev.Introduced)
				if intro == "0" {
					intro = ""
				}
				cur = &vercmp.Range{Introduced: intro}
			case ev.Fixed != nil:
				if cur != nil {
					cur.Fixed = norm(*ev.Fixed)
					out = append(out, *cur)
					cur = nil
				}
			case ev.LastAffected != nil:
				if cur != nil {
					cur.LastAffected = norm(*ev.LastAffected)
					out = append(out, *cur)
					cur = nil
				}
			}
		}
		if cur != nil {
			out = append(out, *cur)
		}
	}
	return out
}

// aliases upper-cases and de-duplicates ids, dropping id itself.
func aliases(id string, in []string) []string {
	seen := map[string]bool{strings.ToUpper(id): true}
	var out []string
	for _, s := range in {
		u := strings.ToUpper(strings.TrimSpace(s))
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	return out
}

// cvssVector picks the CVSS_V3 vector, else the CVSS_V4 one.
func cvssVector(sev []severity) string {
	var v4 string
	for _, s := range sev {
		switch s.Type {
		case "CVSS_V3":
			return s.Score
		case "CVSS_V4":
			if v4 == "" {
				v4 = s.Score
			}
		}
	}
	return v4
}

// parseTime parses an RFC 3339 timestamp; "" is the zero time.
func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339Nano, s)
}
