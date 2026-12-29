// Package osv fetches advisories from the OSV API (osv.dev) and normalises them into source.Advisory values.
package osv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

const (
	defaultBaseURL = "https://api.osv.dev"
	maxPages       = 50
	maxBody        = 32 << 20
	// maxBatch is OSV's limit of queries per querybatch request.
	maxBatch = 1000
)

// ecosystems maps the lower-cased tracked ecosystem to the name OSV expects.
var ecosystems = map[string]string{
	"pypi":      "PyPI",
	"maven":     "Maven",
	"packagist": "Packagist",
	"go":        "Go",
	"npm":       "npm",
}

// osvEcosystem returns the OSV name of a tracked ecosystem. Debian needs its release ("Debian:12"); a bare "debian"
// is not supported.
func osvEcosystem(eco string) (string, bool) {
	if e, ok := ecosystems[strings.ToLower(eco)]; ok {
		return e, true
	}
	if rel, ok := debianRelease(eco); ok {
		return "Debian:" + rel, true
	}
	return "", false
}

// debianRelease returns the release of "Debian:<digits>" (any case).
func debianRelease(eco string) (string, bool) {
	name, rel, ok := strings.Cut(eco, ":")
	if !ok || !strings.EqualFold(name, "debian") || rel == "" {
		return "", false
	}
	for _, r := range rel {
		if r < '0' || r > '9' {
			return "", false
		}
	}
	return rel, true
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
// "page_token"}; follow "next_page_token" until empty, at most 50 pages). A record Convert finds no entry of pkg in
// comes without affected entries, Complete for pkg.
// Only ecosystems OSV knows are valid here: PyPI, Maven, Packagist, Go, npm, Debian:<release>; anything else is an
// error.
func (c Client) Package(ctx context.Context, pkg source.PackageRef) ([]source.Advisory, error) {
	eco, ok := osvEcosystem(pkg.Ecosystem)
	if !ok {
		return nil, fmt.Errorf("osv: ecosystem %q not supported", pkg.Ecosystem)
	}
	if c.HTTP == nil {
		return nil, errors.New("osv: no HTTP client")
	}
	endpoint := c.base() + "/v1/query"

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
			if !ok {
				// Named by the query, no entry left for pkg: an entry stored for it before goes.
				if a, err = Header(raw); err != nil {
					return nil, err
				}
				a.Complete = []source.PackageRef{pkg}
			}
			out = append(out, a)
		}
		if resp.NextPageToken == "" {
			return out, nil
		}
		q.PageToken = resp.NextPageToken
	}
}

func (c Client) base() string {
	base := c.BaseURL
	if base == "" {
		base = defaultBaseURL
	}
	return strings.TrimRight(base, "/")
}

// Query asks for the advisories affecting one version of a package.
type Query struct {
	Package source.PackageRef
	Version string
}

// Hit is one advisory a batch query names; the record itself comes from Vuln.
type Hit struct {
	ID       string
	Modified time.Time
}

type batchQuery struct {
	Package   queryPackage `json:"package"`
	Version   string       `json:"version"`
	PageToken string       `json:"page_token,omitempty"`
}

type batchRequest struct {
	Queries []batchQuery `json:"queries"`
}

type batchResponse struct {
	Results []struct {
		Vulns []struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

// QueryBatch asks OSV which advisories affect each (package, version). The result has one entry per query, same
// order. POST {base}/v1/querybatch, at most 1000 queries per request; a result with "next_page_token" is asked again
// with its token, at most 50 rounds.
func (c Client) QueryBatch(ctx context.Context, qs []Query) ([][]Hit, error) {
	if len(qs) == 0 {
		return nil, nil
	}
	pending := make([]batchQuery, len(qs))
	for i, q := range qs {
		eco, ok := osvEcosystem(q.Package.Ecosystem)
		if !ok {
			return nil, fmt.Errorf("osv: ecosystem %q not supported", q.Package.Ecosystem)
		}
		v := q.Version
		if eco == "Go" {
			v = goQueryVersion(q.Package.Name, v)
		}
		pending[i] = batchQuery{Package: queryPackage{Name: q.Package.Name, Ecosystem: eco}, Version: v}
	}
	if c.HTTP == nil {
		return nil, errors.New("osv: no HTTP client")
	}
	endpoint := c.base() + "/v1/querybatch"

	out := make([][]Hit, len(qs))
	idx := make([]int, len(qs)) // idx[j] = position in qs of pending[j]
	for i := range idx {
		idx[i] = i
	}
	for round := 0; len(pending) > 0; round++ {
		if round == maxPages {
			return nil, fmt.Errorf("osv: querybatch: more than %d pages", maxPages)
		}
		var nextQ []batchQuery
		var nextIdx []int
		for start := 0; start < len(pending); start += maxBatch {
			end := min(start+maxBatch, len(pending))
			chunk := pending[start:end]
			body, err := c.HTTP.PostJSON(ctx, endpoint, batchRequest{Queries: chunk}, maxBody)
			if err != nil {
				return nil, fmt.Errorf("osv: querybatch: %w", err)
			}
			var resp batchResponse
			if err := json.Unmarshal(body, &resp); err != nil {
				return nil, fmt.Errorf("osv: querybatch: decode: %w", err)
			}
			if len(resp.Results) != len(chunk) {
				return nil, fmt.Errorf("osv: querybatch: %d results for %d queries", len(resp.Results), len(chunk))
			}
			for j, res := range resp.Results {
				i := idx[start+j]
				for _, v := range res.Vulns {
					if v.ID == "" {
						return nil, errors.New("osv: querybatch: result without id")
					}
					mod, err := parseTime(v.Modified)
					if err != nil {
						return nil, fmt.Errorf("osv: querybatch: %s: modified: %w", v.ID, err)
					}
					out[i] = append(out[i], Hit{ID: v.ID, Modified: mod})
				}
				if res.NextPageToken != "" {
					q := chunk[j]
					q.PageToken = res.NextPageToken
					nextQ = append(nextQ, q)
					nextIdx = append(nextIdx, i)
				}
			}
		}
		pending, idx = nextQ, nextIdx
	}
	return out, nil
}

// goQueryVersion spells a Go version as OSV's Go ecosystem has it: no leading "v" (stdlib: no "go" either), no
// "+incompatible".
func goQueryVersion(name, v string) string {
	if name == "stdlib" || name == "toolchain" {
		v = strings.TrimPrefix(v, "go")
	}
	return goVersion(strings.TrimPrefix(v, "v"))
}

// Vuln fetches one record; pass the result to Convert.
func (c Client) Vuln(ctx context.Context, id string) (json.RawMessage, error) {
	if id == "" || strings.ContainsAny(id, "/\\") || strings.IndexFunc(id, unicode.IsSpace) >= 0 {
		return nil, fmt.Errorf("osv: bad vulnerability id %q", id)
	}
	if c.HTTP == nil {
		return nil, errors.New("osv: no HTTP client")
	}
	body, err := c.HTTP.Get(ctx, c.base()+"/v1/vulns/"+url.PathEscape(id), maxBody)
	if err != nil {
		return nil, fmt.Errorf("osv: vuln %s: %w", id, err)
	}
	if !json.Valid(body) {
		return nil, fmt.Errorf("osv: vuln %s: invalid JSON", id)
	}
	return json.RawMessage(body), nil
}

type record struct {
	ID      string   `json:"id"`
	Aliases []string `json:"aliases"`
	// Upstream names the ids a record derives from: Debian's records (DEBIAN-CVE-…, DSA-…, DLA-…) name their CVEs
	// here, not in aliases.
	Upstream         []string   `json:"upstream"`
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
	Ranges            []osvRange `json:"ranges"`
	Versions          []string   `json:"versions"`
	EcosystemSpecific struct {
		Urgency string `json:"urgency"`
	} `json:"ecosystem_specific"`
}

// unimportant reports whether Debian rates e as no issue for its package: the security tracker's urgency
// "unimportant" marks a CVE that does not affect the Debian binary packages (code not built, another libc, no
// security impact), yet the record lists every version as affected and never gets a fix.
func (e affected) unimportant() bool {
	_, debian := debianRelease(e.Package.Ecosystem)
	return debian && strings.EqualFold(strings.TrimSpace(e.EcosystemSpecific.Urgency), "unimportant")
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
// for pkg, an entry Debian rates unimportant not counted.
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
		if !samePackage(e.Package.Ecosystem, e.Package.Name, pkg) || e.unimportant() {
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
	a, err = advisory(r, raw)
	if err != nil {
		return source.Advisory{}, false, err
	}
	a.Affected = affs
	return a, true, nil
}

// Header is one OSV record as an Advisory without any affected entry: what a record that no longer names a package
// is stored as for it.
func Header(raw json.RawMessage) (source.Advisory, error) {
	var r record
	if err := json.Unmarshal(raw, &r); err != nil {
		return source.Advisory{}, fmt.Errorf("osv: decode record: %w", err)
	}
	if r.ID == "" {
		return source.Advisory{}, errors.New("osv: record without id")
	}
	return advisory(r, raw)
}

// advisory is r's fields as an Advisory, Affected left empty.
func advisory(r record, raw json.RawMessage) (source.Advisory, error) {
	published, err := parseTime(r.Published)
	if err != nil {
		return source.Advisory{}, fmt.Errorf("osv: %s: published: %w", r.ID, err)
	}
	modified, err := parseTime(r.Modified)
	if err != nil {
		return source.Advisory{}, fmt.Errorf("osv: %s: modified: %w", r.ID, err)
	}
	a := source.Advisory{
		Source:     "osv",
		ID:         r.ID,
		Aliases:    aliases(r.ID, append(append([]string(nil), r.Aliases...), r.Upstream...)),
		Summary:    r.Summary,
		Details:    r.Details,
		URL:        "https://osv.dev/vulnerability/" + r.ID,
		Published:  published,
		Modified:   modified,
		Severity:   source.ParseSeverity(r.DatabaseSpecific.Severity),
		CVSSVector: cvssVector(r.Severity),
		Withdrawn:  r.Withdrawn != nil,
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
	return a, nil
}

// samePackage reports whether an OSV package (ecosystem, name) is the tracked pkg. A Debian ecosystem carries its
// release ("Debian:12"), so another release never matches; Go, npm and Debian names compare exactly.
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
