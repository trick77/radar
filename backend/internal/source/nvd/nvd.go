// Package nvd reads CVE records from the NVD 2.0 API, narrowed to one CPE product.
package nvd

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

const (
	defaultBaseURL = "https://services.nvd.nist.gov"
	pageSize       = 2000
	maxWindow      = 120 * 24 * time.Hour
	maxBody        = 64 << 20
	dateLayout     = "2006-01-02T15:04:05.000Z"
)

// Client talks to the NVD 2.0 API. BaseURL "" = https://services.nvd.nist.gov. APIKey "" = anonymous (5 requests per
// 30 s; the caller paces).
type Client struct {
	HTTP    *source.Client
	BaseURL string
	APIKey  string
	// Wait is called before every request and may block to pace them; an error ends the fetch. nil = no pacing.
	Wait func(ctx context.Context) error
}

// Modified returns the CVEs matching cpe (a "cpe:2.3:a:vendor:product" prefix, sent as virtualMatchString) whose
// lastModified lies in [from, to], all pages, attributed to pkg. The span is asked in windows of at most 120 days,
// the most NVD accepts; a CVE seen in two windows is returned once.
func (c Client) Modified(ctx context.Context, cpe string, pkg source.PackageRef, from, to time.Time) ([]source.Advisory, error) {
	from, to = from.UTC(), to.UTC()
	if to.Before(from) {
		return nil, fmt.Errorf("nvd: window end %s before start %s", to.Format(dateLayout), from.Format(dateLayout))
	}
	var out []source.Advisory
	seen := map[string]int{}
	for start := from; ; {
		end := start.Add(maxWindow)
		if end.After(to) {
			end = to
		}
		q := url.Values{}
		q.Set("virtualMatchString", cpe)
		q.Set("lastModStartDate", start.Format(dateLayout))
		q.Set("lastModEndDate", end.Format(dateLayout))
		advs, err := c.pages(ctx, q, cpe, pkg)
		if err != nil {
			return nil, err
		}
		for _, a := range advs {
			if i, ok := seen[a.ID]; ok {
				out[i] = a
				continue
			}
			seen[a.ID] = len(out)
			out = append(out, a)
		}
		if !end.Before(to) {
			return out, nil
		}
		start = end
	}
}

// All returns every CVE matching cpe whatever its age, all pages, attributed to pkg: the backfill of a product
// whose CPE NVD may be the only advisory source for. No lastMod window, so no 120-day limit applies.
func (c Client) All(ctx context.Context, cpe string, pkg source.PackageRef) ([]source.Advisory, error) {
	q := url.Values{}
	q.Set("virtualMatchString", cpe)
	return c.pages(ctx, q, cpe, pkg)
}

// CVE fetches one CVE by id; ok is false when NVD does not know it.
func (c Client) CVE(ctx context.Context, id, cpe string, pkg source.PackageRef) (a source.Advisory, ok bool, err error) {
	q := url.Values{}
	q.Set("cveId", id)
	advs, err := c.pages(ctx, q, cpe, pkg)
	if err != nil {
		var se *source.StatusError
		if errors.As(err, &se) && se.Code == http.StatusNotFound {
			return source.Advisory{}, false, nil
		}
		return source.Advisory{}, false, err
	}
	for _, a := range advs {
		if strings.EqualFold(a.ID, id) {
			return a, true, nil
		}
	}
	return source.Advisory{}, false, nil
}

// pages fetches every page of one query.
func (c Client) pages(ctx context.Context, q url.Values, cpe string, pkg source.PackageRef) ([]source.Advisory, error) {
	base := c.BaseURL
	if base == "" {
		base = defaultBaseURL
	}
	base = strings.TrimRight(base, "/") + "/rest/json/cves/2.0"
	var header []string
	if c.APIKey != "" {
		header = []string{"apiKey", c.APIKey}
	}
	var out []source.Advisory
	for start := 0; ; {
		q.Set("resultsPerPage", strconv.Itoa(pageSize))
		q.Set("startIndex", strconv.Itoa(start))
		if c.Wait != nil {
			if err := c.Wait(ctx); err != nil {
				return nil, fmt.Errorf("nvd: %w", err)
			}
		}
		body, err := c.HTTP.Get(ctx, base+"?"+q.Encode(), maxBody, header...)
		if err != nil {
			return nil, fmt.Errorf("nvd: %w", err)
		}
		var page response
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("nvd: decode page at %d: %w", start, err)
		}
		for _, v := range page.Vulnerabilities {
			a, err := convert(v.CVE, cpe, pkg)
			if err != nil {
				return nil, err
			}
			// NVD is a second opinion: a record that names nothing usable for pkg is left out, never "unknown".
			// A withdrawn one still goes through so a stored record learns it was rejected.
			if len(a.Affected) == 0 && !a.Withdrawn {
				continue
			}
			out = append(out, a)
		}
		start += len(page.Vulnerabilities)
		if len(page.Vulnerabilities) == 0 || start >= page.TotalResults {
			return out, nil
		}
	}
}

type response struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE json.RawMessage `json:"cve"`
	} `json:"vulnerabilities"`
}

type langValue struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type metric struct {
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
}

type cpeMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
}

type record struct {
	ID           string      `json:"id"`
	Published    string      `json:"published"`
	LastModified string      `json:"lastModified"`
	VulnStatus   string      `json:"vulnStatus"`
	Descriptions []langValue `json:"descriptions"`
	Metrics      struct {
		V31 []metric `json:"cvssMetricV31"`
		V30 []metric `json:"cvssMetricV30"`
		V40 []metric `json:"cvssMetricV40"`
	} `json:"metrics"`
	Weaknesses []struct {
		Description []langValue `json:"description"`
	} `json:"weaknesses"`
	Configurations []struct {
		Nodes []struct {
			CPEMatch []cpeMatch `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
}

// convert maps one NVD cve object to an Advisory attributed to pkg.
func convert(raw json.RawMessage, cpe string, pkg source.PackageRef) (source.Advisory, error) {
	var r record
	if err := json.Unmarshal(raw, &r); err != nil {
		return source.Advisory{}, fmt.Errorf("nvd: decode cve: %w", err)
	}
	if r.ID == "" {
		return source.Advisory{}, errors.New("nvd: cve without id")
	}
	a := source.Advisory{
		Source:    "nvd",
		ID:        r.ID,
		URL:       "https://nvd.nist.gov/vuln/detail/" + r.ID,
		Published: parseTime(r.Published),
		Modified:  parseTime(r.LastModified),
		Withdrawn: r.VulnStatus == "Rejected",
		Raw:       raw,
	}
	for _, d := range r.Descriptions {
		if d.Lang == "en" {
			a.Summary = strings.TrimSpace(d.Value)
			break
		}
	}
	var best *metric
	for _, list := range [][]metric{r.Metrics.V31, r.Metrics.V30, r.Metrics.V40} {
		for i := range list {
			if best == nil || list[i].CVSSData.BaseScore > best.CVSSData.BaseScore {
				best = &list[i]
			}
		}
	}
	if best != nil {
		a.CVSSScore = best.CVSSData.BaseScore
		a.CVSSVector = best.CVSSData.VectorString
		a.Severity = source.ParseSeverity(best.CVSSData.BaseSeverity)
		if a.Severity == source.SeverityNone {
			a.Severity = source.SeverityFromScore(a.CVSSScore)
		}
	}
	seen := map[string]bool{}
	for _, w := range r.Weaknesses {
		for _, d := range w.Description {
			if strings.HasPrefix(d.Value, "CWE-") && !seen[d.Value] {
				seen[d.Value] = true
				a.CWEs = append(a.CWEs, d.Value)
			}
		}
	}
	if aff, ok := affected(r, cpe, pkg); ok {
		if aff = narrow(aff); len(aff.Ranges) > 0 || len(aff.Versions) > 0 {
			a.Affected = []source.Affected{aff}
		}
	}
	return a, nil
}

// narrow keeps the ranges and versions of aff that its package's scheme reads (every bound of a range must parse)
// and, for a JDK package "<dist>-<major>", that belong to that major: a range by its Introduced bound, else by its
// Fixed or LastAffected bound. Oracle's CPE lists every Java line ever affected ("1.4.2_37", "1.6.0", "21.0.13.0.3")
// and Match would read the unparsable ones as unknown.
func narrow(aff source.Affected) source.Affected {
	out := source.Affected{Package: aff.Package}
	scheme, ok := vercmp.ForEcosystem(aff.Package.Ecosystem)
	if !ok {
		return out
	}
	major := ""
	if strings.EqualFold(aff.Package.Ecosystem, "JDK") {
		if i := strings.LastIndex(aff.Package.Name, "-"); i >= 0 {
			major = aff.Package.Name[i+1:]
		}
	}
	inMajor := func(v string) bool {
		if major == "" {
			return true
		}
		l, err := vercmp.Line(scheme, v)
		return err == nil && l == major
	}
	for _, r := range aff.Ranges {
		valid := true
		for _, b := range []string{r.Introduced, r.Fixed, r.LastAffected} {
			if b != "" && !vercmp.Valid(scheme, b) {
				valid = false
			}
		}
		if !valid {
			continue
		}
		owner := r.Introduced
		if owner == "" || owner == "0" {
			owner = cmp.Or(r.Fixed, r.LastAffected)
		}
		if owner != "" && !inMajor(owner) {
			continue
		}
		out.Ranges = append(out.Ranges, r)
	}
	for _, v := range aff.Versions {
		if vercmp.Valid(scheme, v) && inMajor(v) {
			out.Versions = append(out.Versions, v)
		}
	}
	return out
}

// affected collects the vulnerable cpeMatch entries for cpe; ok is false when the configurations never name cpe
// (a record without any configuration yields an empty entry, which narrow then drops).
func affected(r record, cpe string, pkg source.PackageRef) (source.Affected, bool) {
	aff := source.Affected{Package: pkg}
	if len(r.Configurations) == 0 {
		return aff, true
	}
	prefix := cpe + ":"
	found := false
	seen := map[string]bool{}
	for _, cfg := range r.Configurations {
		for _, n := range cfg.Nodes {
			for _, m := range n.CPEMatch {
				if !m.Vulnerable || !strings.HasPrefix(m.Criteria, prefix) {
					continue
				}
				found = true
				if m.VersionStartIncluding != "" || m.VersionStartExcluding != "" || m.VersionEndExcluding != "" ||
					m.VersionEndIncluding != "" {
					r := vercmp.Range{
						Introduced:   m.VersionStartIncluding,
						Fixed:        m.VersionEndExcluding,
						LastAffected: m.VersionEndIncluding,
					}
					if m.VersionStartIncluding == "" && m.VersionStartExcluding != "" {
						r.Introduced, r.IntroducedExclusive = m.VersionStartExcluding, true
					}
					aff.Ranges = append(aff.Ranges, r)
					continue
				}
				fields := strings.Split(m.Criteria, ":")
				if len(fields) < 6 {
					continue
				}
				v := fields[5]
				if v == "*" || v == "-" || v == "" || seen[v] {
					continue
				}
				seen[v] = true
				aff.Versions = append(aff.Versions, v)
			}
		}
	}
	return aff, found
}

// parseTime reads an NVD timestamp; one without zone suffix is UTC. Unparsable = zero.
func parseTime(s string) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC()
	}
	if t, err := time.ParseInLocation("2006-01-02T15:04:05", s, time.UTC); err == nil {
		return t
	}
	return time.Time{}
}
