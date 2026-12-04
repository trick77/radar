// Package ghsa fetches the security advisories a GitHub repository publishes and normalises them into
// source.Advisory values.
package ghsa

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

const (
	defaultBaseURL = "https://api.github.com"
	perPage        = 100
	maxPages       = 20
	maxBody        = 32 << 20
)

// Client talks to the GitHub REST API. BaseURL "" = https://api.github.com. Token "" = unauthenticated.
type Client struct {
	HTTP           *source.Client
	BaseURL, Token string
}

// Repo returns the published advisories of a repository ("owner/name"), all pages, every entry attributed to pkg
// whatever package name the advisory itself uses (repos name their packages freely: `php`/`sapi-fpm`,
// `other`/`WordPress`). The one exception is an entry naming another major of pkg's Go module, which is skipped.
// GET {base}/repos/{repo}/security-advisories?per_page=100&state=published. The endpoint ignores &page=N: it is
// cursor-paged, so the pages follow the Link header's rel="next" (an after= cursor) until there is none, at most
// 20 pages.
func (c Client) Repo(ctx context.Context, repo string, pkg source.PackageRef) ([]source.Advisory, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return nil, fmt.Errorf("ghsa: repo %q is not owner/name", repo)
	}
	if c.HTTP == nil {
		return nil, errors.New("ghsa: no HTTP client")
	}
	base := c.BaseURL
	if base == "" {
		base = defaultBaseURL
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/security-advisories?per_page=%d&state=published",
		strings.TrimRight(base, "/"), url.PathEscape(owner), url.PathEscape(name), perPage)
	header := []string{"Accept", "application/vnd.github+json", "X-GitHub-Api-Version", "2022-11-28"}
	if c.Token != "" {
		header = append(header, "Authorization", "Bearer "+c.Token)
	}

	var out []source.Advisory
	next := endpoint
	for page := 1; next != ""; page++ {
		if page > maxPages {
			return nil, fmt.Errorf("ghsa: %s: more than %d pages", repo, maxPages)
		}
		body, h, err := c.HTTP.GetWithHeader(ctx, next, maxBody, header...)
		if err != nil {
			return nil, fmt.Errorf("ghsa: %s: %w", repo, err)
		}
		if next, err = nextLink(h.Values("Link"), endpoint); err != nil {
			return nil, fmt.Errorf("ghsa: %s page %d: %w", repo, page, err)
		}
		var items []json.RawMessage
		if err := json.Unmarshal(body, &items); err != nil {
			return nil, fmt.Errorf("ghsa: %s page %d: decode: %w", repo, page, err)
		}
		for _, raw := range items {
			a, err := convert(raw, pkg)
			if err != nil {
				return nil, fmt.Errorf("ghsa: %s: %w", repo, err)
			}
			out = append(out, a)
		}
	}
	return out, nil
}

// nextLink is the rel="next" URL of a Link header, "" when there is none. It must point at the same scheme and
// host as endpoint: the token travels with the request.
func nextLink(links []string, endpoint string) (string, error) {
	for _, l := range links {
		for part := range strings.SplitSeq(l, ",") {
			target, params, ok := strings.Cut(strings.TrimSpace(part), ";")
			if !ok || !strings.HasPrefix(target, "<") || !strings.HasSuffix(target, ">") {
				continue
			}
			isNext := false
			for p := range strings.SplitSeq(params, ";") {
				k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
				if strings.EqualFold(k, "rel") && slices.Contains(strings.Fields(strings.Trim(v, `"`)), "next") {
					isNext = true
				}
			}
			if !isNext {
				continue
			}
			raw := target[1 : len(target)-1]
			u, err := url.Parse(raw)
			base, berr := url.Parse(endpoint)
			if err != nil || berr != nil || u.Scheme != base.Scheme || u.Host != base.Host {
				return "", errors.New("next page link points elsewhere")
			}
			return raw, nil
		}
	}
	return "", nil
}

type cvss struct {
	VectorString *string  `json:"vector_string"`
	Score        *float64 `json:"score"`
}

type advisory struct {
	GHSAID      string  `json:"ghsa_id"`
	CVEID       *string `json:"cve_id"`
	HTMLURL     string  `json:"html_url"`
	Summary     string  `json:"summary"`
	Description string  `json:"description"`
	Severity    string  `json:"severity"`
	Identifiers []struct {
		Value string `json:"value"`
	} `json:"identifiers"`
	PublishedAt     *string `json:"published_at"`
	UpdatedAt       *string `json:"updated_at"`
	WithdrawnAt     *string `json:"withdrawn_at"`
	Vulnerabilities []struct {
		Package *struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		VulnerableVersionRange string  `json:"vulnerable_version_range"`
		PatchedVersions        *string `json:"patched_versions"`
	} `json:"vulnerabilities"`
	CVSS           *cvss `json:"cvss"`
	CVSSSeverities struct {
		V3 *cvss `json:"cvss_v3"`
	} `json:"cvss_severities"`
	CWEIDs []string `json:"cwe_ids"`
}

// convert maps one repository advisory onto pkg.
func convert(raw json.RawMessage, pkg source.PackageRef) (source.Advisory, error) {
	var g advisory
	if err := json.Unmarshal(raw, &g); err != nil {
		return source.Advisory{}, fmt.Errorf("decode advisory: %w", err)
	}
	if g.GHSAID == "" {
		return source.Advisory{}, errors.New("advisory without ghsa_id")
	}
	published, err := parseTime(g.PublishedAt)
	if err != nil {
		return source.Advisory{}, fmt.Errorf("%s: published_at: %w", g.GHSAID, err)
	}
	modified, err := parseTime(g.UpdatedAt)
	if err != nil {
		return source.Advisory{}, fmt.Errorf("%s: updated_at: %w", g.GHSAID, err)
	}

	ids := make([]string, 0, len(g.Identifiers)+1)
	if g.CVEID != nil {
		ids = append(ids, *g.CVEID)
	}
	for _, id := range g.Identifiers {
		ids = append(ids, id.Value)
	}

	a := source.Advisory{
		Source:    "ghsa",
		ID:        g.GHSAID,
		Aliases:   aliases(g.GHSAID, ids),
		Summary:   g.Summary,
		Details:   g.Description,
		URL:       g.HTMLURL,
		Published: published,
		Modified:  modified,
		Severity:  source.ParseSeverity(g.Severity),
		Withdrawn: g.WithdrawnAt != nil,
		// One fetch returns the advisory whole: for pkg it replaces what an earlier fetch stored.
		Complete: []source.PackageRef{pkg},
		Raw:      append(json.RawMessage(nil), raw...),
	}
	// An advisory whose every entry names another major of pkg's module carries nothing for pkg: no Affected entry,
	// so it matches nothing (an entry without ranges would read as "unknown").
	if ranges, ok := affectedRanges(g, pkg); ok {
		a.Affected = []source.Affected{{Package: pkg, Ranges: ranges}}
	}
	score := g.CVSS
	if scored(g.CVSSSeverities.V3) {
		score = g.CVSSSeverities.V3
	}
	if score != nil {
		if score.Score != nil {
			a.CVSSScore = *score.Score
		}
		if score.VectorString != nil {
			a.CVSSVector = *score.VectorString
		}
	}
	if len(g.CWEIDs) > 0 {
		a.CWEs = append([]string(nil), g.CWEIDs...)
	}
	return a, nil
}

// affectedRanges parses every vulnerable_version_range of g. A range without an exclusive upper bound takes
// patched_versions as Fixed when that is a single version above the range. A free-text range that does not parse
// ("5.0.7, 5.1.3, 5.2.4, and 5.3.0") falls back to one open range per patched version (Fixed only), which
// source.Match reads per release line; with no patched version either the text is skipped.
//
// An entry naming another major of pkg's Go module (see otherMajor) is skipped: a repository advisory may list
// "/v7", "/v8" and "/v9" side by side, and the open "/v7" range would otherwise hold every "/v9" release. ok is false
// when every entry was skipped that way; an advisory without entries stays ok, as before.
func affectedRanges(g advisory, pkg source.PackageRef) (out []vercmp.Range, ok bool) {
	scheme, known := vercmp.ForEcosystem(pkg.Ecosystem)
	skipped := 0
	for _, v := range g.Vulnerabilities {
		if v.Package != nil && otherMajor(pkg, v.Package.Ecosystem, v.Package.Name) {
			skipped++
			continue
		}
		rs, err := ParseRange(v.VulnerableVersionRange)
		if err != nil {
			if v.PatchedVersions != nil {
				for _, p := range patchedList(*v.PatchedVersions) {
					out = append(out, vercmp.Range{Fixed: p})
				}
			}
			continue
		}
		patched := ""
		if v.PatchedVersions != nil {
			if p, err := version(*v.PatchedVersions); err == nil {
				patched = p
			}
		}
		for _, r := range rs {
			if r.Fixed == "" && patched != "" && known && patchedAbove(scheme, r, patched) {
				r.Fixed = patched
			}
			out = append(out, r)
		}
	}
	return out, skipped == 0 || skipped < len(g.Vulnerabilities)
}

// otherMajor reports whether an advisory entry's package (ecosystem, name) is a different major of pkg's Go module:
// pkg and the entry are both Go, and the entry's name (a module or a package below it) carries an explicit major
// element right after pkg's family path ("/vN", gopkg.in ".vN") that differs from pkg's major. A name without such
// an element is kept: maintainers write the unsuffixed path for vN releases too (gotenberg `<= 8.30.1`, argo-cd
// `<=2.8.4`), and its ranges hold only their own major anyway. So is a blank or free-text name ("traefik").
func otherMajor(pkg source.PackageRef, ecosystem, name string) bool {
	if !strings.EqualFold(pkg.Ecosystem, "go") || !strings.EqualFold(strings.TrimSpace(ecosystem), "go") {
		return false
	}
	base, major := modulePath(pkg.Name)
	if base == "" {
		return false
	}
	n, explicit := explicitMajor(base, strings.TrimSpace(name))
	return explicit && n != major
}

// explicitMajor finds the major element directly after the family path base in name: "/vN" (N >= 2) or, for
// gopkg.in, ".vN", followed by the end of name or "/". ok is false when name is not below base or has no such element.
func explicitMajor(base, name string) (major int, ok bool) {
	if len(name) <= len(base) || !strings.EqualFold(name[:len(base)], base) {
		return 0, false
	}
	rest := name[len(base):]
	sep, minimum := "/v", 2
	if strings.HasPrefix(base, "gopkg.in/") {
		sep, minimum = ".v", 0
	}
	rest, found := strings.CutPrefix(rest, sep)
	if !found {
		return 0, false
	}
	digits, _, _ := strings.Cut(rest, "/")
	n, valid := majorNumber(digits)
	if !valid || n < minimum {
		return 0, false
	}
	return n, true
}

// modulePath splits a product's Go module path into its family path and major: "/vN" (N >= 2) and gopkg.in's ".vN"
// are stripped and give N; a path without a suffix is major 1 (0 and 1 need none).
func modulePath(path string) (base string, major int) {
	path = strings.TrimSpace(path)
	if strings.HasPrefix(path, "gopkg.in/") {
		if i := strings.LastIndex(path, ".v"); i > 0 {
			if n, ok := majorNumber(path[i+2:]); ok {
				return path[:i], n
			}
		}
		return path, 1
	}
	if i := strings.LastIndex(path, "/v"); i > 0 {
		if n, ok := majorNumber(path[i+2:]); ok && n >= 2 {
			return path[:i], n
		}
	}
	return path, 1
}

// majorNumber parses a major version's digits.
func majorNumber(s string) (int, bool) {
	if s == "" || len(s) > 6 {
		return 0, false
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// patchedAbove reports whether patched can close r: r is not a single exact version, and patched lies above
// LastAffected (or above Introduced when r has no upper bound at all).
func patchedAbove(scheme vercmp.Scheme, r vercmp.Range, patched string) bool {
	bound := r.LastAffected
	if bound == "" {
		bound = r.Introduced
	} else if r.Introduced == r.LastAffected {
		return false
	}
	if bound == "" {
		return true
	}
	c, err := vercmp.Compare(scheme, patched, bound)
	return err == nil && c > 0
}

// scored reports whether a CVSS block carries both a vector and a non-zero score.
func scored(c *cvss) bool {
	return c != nil && c.VectorString != nil && *c.VectorString != "" && c.Score != nil && *c.Score > 0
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

// parseTime parses an RFC 3339 timestamp; nil or "" is the zero time.
func parseTime(s *string) (time.Time, error) {
	if s == nil || *s == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339Nano, *s)
}
