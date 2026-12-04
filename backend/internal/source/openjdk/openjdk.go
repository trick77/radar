// Package openjdk reads the OpenJDK Vulnerability Group's advisory pages: the index of advisory dates and the
// OpenJDK risk matrix of one advisory.
package openjdk

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

const (
	defaultBaseURL = "https://openjdk.org"
	advisoryPath   = "/groups/vulnerability/advisories/"
	maxBody        = 4 << 20
	dateLayout     = "2006-01-02"
)

// Client reads https://openjdk.org/groups/vulnerability/advisories/. BaseURL "" = https://openjdk.org.
type Client struct {
	HTTP    *source.Client
	BaseURL string
}

var (
	reIndexDate = regexp.MustCompile(`href="(?:[^"]*/)?(\d{4}-\d{2}-\d{2})/?"`)
	reIntro     = regexp.MustCompile(`(?is)affected\s+versions\s+are\s+(.*?)\s*,?\s+and\s+earlier`)
	reMatrix    = regexp.MustCompile(`(?is)<h2[^>]*>\s*OpenJDK\s+Risk\s+matrix\s*</h2>\s*<table[^>]*>(.*?)</table>`)
	reRow       = regexp.MustCompile(`(?is)<tr[^>]*>(.*?)</tr>`)
	reCell      = regexp.MustCompile(`(?is)<t([hd])[^>]*>(.*?)</t[hd]>`)
	reBr        = regexp.MustCompile(`(?i)<br\s*/?>`)
	reTag       = regexp.MustCompile(`<[^>]*>`)
	reCVE       = regexp.MustCompile(`CVE-\d{4}-\d+`)
	reSpace     = regexp.MustCompile(`\s+`)
	reMajor     = regexp.MustCompile(`^\d+$`)
)

func (c Client) base() string {
	b := c.BaseURL
	if b == "" {
		b = defaultBaseURL
	}
	return strings.TrimRight(b, "/")
}

// Index lists the advisory dates found on the index page, newest first ("2026-11-17").
func (c Client) Index(ctx context.Context) ([]string, error) {
	body, err := c.HTTP.Get(ctx, c.base()+advisoryPath, maxBody)
	if err != nil {
		return nil, fmt.Errorf("openjdk: index: %w", err)
	}
	var dates []string
	for _, m := range reIndexDate.FindAllStringSubmatch(string(body), -1) {
		if _, err := time.Parse(dateLayout, m[1]); err != nil {
			continue
		}
		if !slices.Contains(dates, m[1]) {
			dates = append(dates, m[1])
		}
	}
	slices.SortFunc(dates, func(a, b string) int { return strings.Compare(b, a) })
	return dates, nil
}

// FormatError is an advisory page that cannot be read as one: a bad date, or a page fetched fine that does not parse
// (pages from before the risk-matrix format never do). Any other error of Advisory is a fetch failure.
type FormatError struct{ Err error }

// Error is the wrapped error's text.
func (e *FormatError) Error() string { return e.Err.Error() }

// Unwrap returns the wrapped error.
func (e *FormatError) Unwrap() error { return e.Err }

// Advisory reads one advisory page and returns one Advisory per CVE row of the "OpenJDK" risk matrix (the OpenJFX
// matrix is skipped). A page that cannot be read as an advisory is a *FormatError.
func (c Client) Advisory(ctx context.Context, date string) ([]source.Advisory, error) {
	if _, err := time.Parse(dateLayout, date); err != nil {
		return nil, &FormatError{Err: fmt.Errorf("openjdk: advisory date %q is not YYYY-MM-DD", date)}
	}
	u := c.base() + advisoryPath + date
	body, err := c.HTTP.Get(ctx, u, maxBody)
	if err != nil {
		return nil, fmt.Errorf("openjdk: advisory %s: %w", date, err)
	}
	as, err := Parse(body, date, u)
	if err != nil {
		return nil, &FormatError{Err: err}
	}
	return as, nil
}

// rawRow is the Raw record stored with each advisory.
type rawRow struct {
	Date         string            `json:"date"`
	CVE          string            `json:"cve"`
	Component    string            `json:"component"`
	Score        float64           `json:"score"`
	Vector       string            `json:"vector"`
	Majors       []string          `json:"majors"`
	LastAffected map[string]string `json:"last_affected"`
}

// Parse does the work of Advisory on a page body.
func Parse(page []byte, date, url string) ([]source.Advisory, error) {
	day, err := time.ParseInLocation(dateLayout, date, time.UTC)
	if err != nil {
		return nil, fmt.Errorf("openjdk: advisory date %q is not YYYY-MM-DD", date)
	}
	body := string(page)
	im := reIntro.FindStringSubmatch(body)
	if im == nil {
		return nil, fmt.Errorf("openjdk: %s: affected-versions sentence not found", date)
	}
	last := lastAffected(im[1])
	if len(last) == 0 {
		return nil, fmt.Errorf("openjdk: %s: affected-versions sentence lists no versions", date)
	}
	mm := reMatrix.FindStringSubmatch(body)
	if mm == nil {
		return nil, fmt.Errorf("openjdk: %s: OpenJDK risk matrix not found", date)
	}

	var majors []string
	var out []source.Advisory
	for _, row := range reRow.FindAllStringSubmatch(mm[1], -1) {
		cells := reCell.FindAllStringSubmatch(row[1], -1)
		if len(cells) == 0 {
			continue
		}
		if cells[0][1] == "h" || cells[0][1] == "H" {
			if hm := headerMajors(cells); len(hm) > 0 {
				majors = hm
			}
			continue
		}
		if majors == nil {
			return nil, fmt.Errorf("openjdk: %s: risk matrix has no version header", date)
		}
		a, err := parseRow(cells, majors, last, day, date, url)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("openjdk: %s: risk matrix has no CVE rows", date)
	}
	return out, nil
}

// lastAffected maps each major to its last affected version from the intro list
// ("27.0.1.0.3, 25.0.5.0.3, 11.0.33, 8u512").
func lastAffected(list string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(reSpace.ReplaceAllString(list, " "), ",") {
		v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(part), "and "))
		if v == "" {
			continue
		}
		major := v
		if i := strings.IndexAny(major, ".u"); i >= 0 {
			major = major[:i]
		}
		if reMajor.MatchString(major) {
			out[major] = v
		}
	}
	return out
}

// headerMajors returns the numeric header cells after the first three columns; nil when there are none.
func headerMajors(cells [][]string) []string {
	if len(cells) <= 3 {
		return nil
	}
	var ms []string
	for _, c := range cells[3:] {
		t := text(c[2])
		if !reMajor.MatchString(t) {
			return nil
		}
		ms = append(ms, t)
	}
	return ms
}

func parseRow(cells [][]string, majors []string, last map[string]string, day time.Time, date, url string) (source.Advisory, error) {
	if len(cells) != 3+len(majors) {
		return source.Advisory{}, fmt.Errorf("openjdk: %s: risk matrix row has %d cells, want %d", date, len(cells), 3+len(majors))
	}
	id := reCVE.FindString(cells[0][2])
	if id == "" {
		return source.Advisory{}, fmt.Errorf("openjdk: %s: risk matrix row without CVE id", date)
	}
	component := text(reBr.ReplaceAllString(cells[1][2], ""))
	parts := reBr.Split(cells[2][2], 2)
	score, err := strconv.ParseFloat(text(parts[0]), 64)
	if err != nil {
		return source.Advisory{}, fmt.Errorf("openjdk: %s: %s: bad CVSS score %q", date, id, text(parts[0]))
	}
	short := ""
	if len(parts) == 2 {
		short = text(parts[1])
	}
	a := source.Advisory{
		Source:     "openjdk",
		ID:         id,
		Summary:    "OpenJDK " + component,
		URL:        url,
		Published:  day,
		Modified:   day,
		CVSSScore:  score,
		Severity:   source.SeverityFromScore(score),
		CVSSVector: expandVector(short),
	}
	raw := rawRow{Date: date, CVE: id, Component: component, Score: score, Vector: short, Majors: []string{}, LastAffected: map[string]string{}}
	for i, major := range majors {
		if !strings.Contains(html.UnescapeString(cells[3+i][2]), "•") {
			continue
		}
		raw.Majors = append(raw.Majors, major)
		aff := source.Affected{Package: source.PackageRef{Ecosystem: "JDK", Name: "temurin-" + major}}
		if la, ok := last[major]; ok {
			raw.LastAffected[major] = la
			aff.Ranges = []vercmp.Range{{Introduced: major, LastAffected: la}}
		}
		a.Affected = append(a.Affected, aff)
	}
	a.Raw, _ = json.Marshal(raw) // strings, a float and a string map: cannot fail
	return a, nil
}

// expandVector turns the matrix shorthand "NHNNUHHH" into "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"; anything
// that is not eight letters gives "".
func expandVector(short string) string {
	keys := []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
	if len(short) != len(keys) {
		return ""
	}
	var b strings.Builder
	b.WriteString("CVSS:3.1")
	for i, k := range keys {
		ch := short[i]
		if ch < 'A' || ch > 'Z' {
			return ""
		}
		b.WriteString("/" + k + ":" + string(ch))
	}
	return b.String()
}

// text strips tags, unescapes entities and collapses white space.
func text(s string) string {
	s = html.UnescapeString(reTag.ReplaceAllString(s, ""))
	return strings.TrimSpace(reSpace.ReplaceAllString(s, " "))
}
