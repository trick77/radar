package release

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"time"

	"github.com/trick77/radar/internal/source"
)

// Cycles lists a product's release lines from {EOL}/api/{product}.json, in the source's order (newest first).
// "eol" is a date, false (no end date yet: EOLKnown, zero EOL) or true (already ended: EOL = Released); "lts" may
// be a bool or a date (→ true); "latest" is cut at "+" ("27.0.1.1+4" → "27.0.1.1").
func (s Sources) Cycles(ctx context.Context, product string) ([]source.Cycle, error) {
	u := base(s.EOLURL, defaultEOL) + "/api/" + url.PathEscape(product) + ".json"
	body, err := s.get(ctx, u)
	if err != nil {
		return nil, wrap("endoflife", product, err)
	}
	var doc []struct {
		Cycle       json.RawMessage `json:"cycle"`
		ReleaseDate string          `json:"releaseDate"`
		EOL         json.RawMessage `json:"eol"`
		Latest      json.RawMessage `json:"latest"`
		LTS         json.RawMessage `json:"lts"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, wrap("endoflife", product, err)
	}
	out := make([]source.Cycle, 0, len(doc))
	for _, d := range doc {
		c := source.Cycle{Line: scalar(d.Cycle), Latest: cutBuild(scalar(d.Latest))}
		if c.Line == "" {
			continue
		}
		c.Released, _ = time.Parse(time.DateOnly, d.ReleaseDate)
		switch eol := bytes.TrimSpace(d.EOL); string(eol) {
		case "true":
			c.EOLKnown, c.EOL = true, c.Released
		case "false":
			c.EOLKnown = true
		default:
			if t, err := time.Parse(time.DateOnly, scalar(eol)); err == nil {
				c.EOLKnown, c.EOL = true, t
			}
		}
		switch lts := bytes.TrimSpace(d.LTS); string(lts) {
		case "", "null", "false":
		case "true":
			c.LTS = true
		default:
			c.LTS = scalar(lts) != ""
		}
		out = append(out, c)
	}
	return out, nil
}

// scalar renders a JSON string or number as text; anything else is "".
func scalar(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		return n.String()
	}
	return ""
}
