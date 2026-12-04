// Package wpvuln reads WordPress core and plugin vulnerabilities from the WPVulnerability API.
package wpvuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

const (
	defaultBaseURL = "https://www.wpvulnerability.net"
	maxBody        = 16 << 20
)

// Client talks to WPVulnerability. BaseURL "" = https://www.wpvulnerability.net.
type Client struct {
	HTTP    *source.Client
	BaseURL string
}

// Core returns the known vulnerabilities of one WordPress core version (GET {base}/core/{version}/), each attributed
// to {WordPress, core} with Versions = [version]. The core answer repeats the release's uuid on every entry, so the
// first source id is the ID here.
func (c Client) Core(ctx context.Context, version string) ([]source.Advisory, error) {
	entries, err := c.fetch(ctx, "core", version)
	if err != nil {
		return nil, err
	}
	pkg := source.PackageRef{Ecosystem: "WordPress", Name: "core"}
	out := make([]source.Advisory, 0, len(entries))
	for _, raw := range entries {
		a, _, err := convert(raw, false)
		if err != nil {
			return nil, err
		}
		a.Affected = []source.Affected{{Package: pkg, Versions: []string{version}}}
		out = append(out, a)
	}
	return out, nil
}

// Plugin returns every known vulnerability of a plugin (GET {base}/plugin/{slug}/), attributed to
// {WordPress-plugin, slug}.
func (c Client) Plugin(ctx context.Context, slug string) ([]source.Advisory, error) {
	entries, err := c.fetch(ctx, "plugin", slug)
	if err != nil {
		return nil, err
	}
	pkg := source.PackageRef{Ecosystem: "WordPress-plugin", Name: slug}
	out := make([]source.Advisory, 0, len(entries))
	for _, raw := range entries {
		a, e, err := convert(raw, true)
		if err != nil {
			return nil, err
		}
		aff := source.Affected{Package: pkg}
		if r, ok := pluginRange(e.Operator); ok {
			aff.Ranges = []vercmp.Range{r}
		}
		a.Affected = []source.Affected{aff}
		out = append(out, a)
	}
	return out, nil
}

func (c Client) fetch(ctx context.Context, kind, name string) ([]json.RawMessage, error) {
	if name == "" {
		return nil, fmt.Errorf("wpvuln: empty %s name", kind)
	}
	base := c.BaseURL
	if base == "" {
		base = defaultBaseURL
	}
	u := strings.TrimRight(base, "/") + "/" + kind + "/" + url.PathEscape(name) + "/"
	body, err := c.HTTP.Get(ctx, u, maxBody)
	if err != nil {
		return nil, fmt.Errorf("wpvuln: %s %s: %w", kind, name, err)
	}
	var resp struct {
		Error flex `json:"error"`
		Data  *struct {
			Vulnerability []json.RawMessage `json:"vulnerability"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("wpvuln: %s %s: decode: %w", kind, name, err)
	}
	if e := string(resp.Error); e != "" && e != "0" && e != "false" {
		return nil, fmt.Errorf("wpvuln: %s %s: api error %s", kind, name, e)
	}
	if resp.Data == nil {
		return nil, nil
	}
	return resp.Data.Vulnerability, nil
}

// flex is a JSON scalar read as text: a string, a number or a bool; null stays "".
type flex string

// UnmarshalJSON accepts any JSON scalar.
func (f *flex) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case bytes.Equal(b, []byte("null")):
		*f = ""
	case len(b) > 0 && b[0] == '"':
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = flex(s)
	default:
		*f = flex(b)
	}
	return nil
}

type operator struct {
	MinVersion  flex `json:"min_version"`
	MinOperator flex `json:"min_operator"`
	MaxVersion  flex `json:"max_version"`
	MaxOperator flex `json:"max_operator"`
	Unfixed     flex `json:"unfixed"`
}

type cvss struct {
	Vector   flex `json:"vector"`
	Score    flex `json:"score"`
	Severity flex `json:"severity"`
}

// impact is an object, or [] when WPVulnerability has nothing.
type impact struct {
	CVSS3 *cvss `json:"cvss3"`
	CVSS  *cvss `json:"cvss"`
	CWE   []struct {
		CWE flex `json:"cwe"`
	} `json:"cwe"`
}

// UnmarshalJSON tolerates the empty-array form.
func (im *impact) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || b[0] != '{' {
		*im = impact{}
		return nil
	}
	type plain impact
	return json.Unmarshal(b, (*plain)(im))
}

type entry struct {
	UUID     flex      `json:"uuid"`
	Name     flex      `json:"name"`
	Operator *operator `json:"operator"`
	Source   []struct {
		ID          flex `json:"id"`
		Name        flex `json:"name"`
		Link        flex `json:"link"`
		Description flex `json:"description"`
		Date        flex `json:"date"`
	} `json:"source"`
	Impact impact `json:"impact"`
}

var reID = regexp.MustCompile(`(?i)^(CVE-\d{4}-\d+|GHSA(-[0-9a-z]{4}){3})$`)

// convert maps one entry; useUUID picks the uuid as ID when the entry has one.
func convert(raw json.RawMessage, useUUID bool) (source.Advisory, entry, error) {
	var e entry
	if err := json.Unmarshal(raw, &e); err != nil {
		return source.Advisory{}, e, fmt.Errorf("wpvuln: decode entry: %w", err)
	}
	a := source.Advisory{Source: "wpvuln", Raw: raw}
	if useUUID {
		a.ID = string(e.UUID)
	}
	if a.ID == "" && len(e.Source) > 0 {
		a.ID = string(e.Source[0].ID)
	}
	if a.ID == "" {
		a.ID = string(e.UUID)
	}
	if a.ID == "" {
		return source.Advisory{}, e, fmt.Errorf("wpvuln: entry %q without uuid or source id", e.Name)
	}

	seen := map[string]bool{strings.ToUpper(a.ID): true}
	for _, s := range e.Source {
		id := strings.TrimSpace(string(s.ID))
		if reID.MatchString(id) {
			up := strings.ToUpper(id)
			if !seen[up] {
				seen[up] = true
				a.Aliases = append(a.Aliases, up)
			}
		}
		if a.Summary == "" {
			name := strings.TrimSpace(string(s.Name))
			if name != "" && name != id && !reID.MatchString(name) {
				a.Summary = html.UnescapeString(name)
				a.Details = html.UnescapeString(strings.TrimSpace(string(s.Description)))
			}
		}
		if a.URL == "" {
			a.URL = string(s.Link)
		}
		if d := parseDate(string(s.Date)); !d.IsZero() {
			if a.Published.IsZero() || d.Before(a.Published) {
				a.Published = d
			}
			if d.After(a.Modified) {
				a.Modified = d
			}
		}
	}
	if a.Summary == "" {
		a.Summary = html.UnescapeString(strings.TrimSpace(string(e.Name)))
	}

	cv := e.Impact.CVSS3
	if cv == nil {
		cv = e.Impact.CVSS
	}
	if cv != nil {
		a.CVSSVector = string(cv.Vector)
		a.CVSSScore, _ = strconv.ParseFloat(strings.TrimSpace(string(cv.Score)), 64)
		a.Severity = source.ParseSeverity(string(cv.Severity))
		if a.Severity == source.SeverityNone {
			a.Severity = source.SeverityFromScore(a.CVSSScore)
		}
	}
	for _, w := range e.Impact.CWE {
		if c := strings.TrimSpace(string(w.CWE)); c != "" && !slices.Contains(a.CWEs, c) {
			a.CWEs = append(a.CWEs, c)
		}
	}
	return a, e, nil
}

// pluginRange reads the operator block: min with gt/ge → Introduced; max with lt → Fixed, le → LastAffected;
// unfixed "1" drops the upper bound. ok is false when the block says nothing usable.
func pluginRange(op *operator) (vercmp.Range, bool) {
	if op == nil {
		return vercmp.Range{}, false
	}
	var r vercmp.Range
	if v := string(op.MinVersion); v != "" {
		switch string(op.MinOperator) {
		case "gt", "ge":
			r.Introduced, r.IntroducedExclusive = v, string(op.MinOperator) == "gt"
		}
	}
	if string(op.Unfixed) == "1" {
		return r, true
	}
	if v := string(op.MaxVersion); v != "" {
		switch string(op.MaxOperator) {
		case "lt":
			r.Fixed = v
		case "le":
			r.LastAffected = v
		}
	}
	return r, r.Fixed != "" || r.LastAffected != ""
}

// parseDate reads "2006-01-02" or a longer timestamp starting with it; anything else is zero.
func parseDate(s string) time.Time {
	s = strings.TrimSpace(s)
	if len(s) < 10 {
		return time.Time{}
	}
	t, err := time.ParseInLocation("2006-01-02", s[:10], time.UTC)
	if err != nil {
		return time.Time{}
	}
	return t
}
