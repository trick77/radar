package signal

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	epssBatch = 100
	epssMax   = 4 << 20
)

// EPSSScore is a probability and its percentile, both 0..1.
type EPSSScore struct {
	Score, Percentile float64
	Date              time.Time
}

// EPSS returns scores for the given CVE ids, asked in batches of 100 (`?cve=a,b,c`); ids FIRST does not know are
// absent from the map.
func (f Feeds) EPSS(ctx context.Context, cves []string) (map[string]EPSSScore, error) {
	var ids []string
	seen := map[string]bool{}
	for _, c := range cves {
		if id := normCVE(c); id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	base := or(f.EPSSURL, defaultEPSSURL)
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	out := make(map[string]EPSSScore, len(ids))
	for start := 0; start < len(ids); start += epssBatch {
		batch := ids[start:min(start+epssBatch, len(ids))]
		esc := make([]string, len(batch))
		for i, id := range batch {
			esc[i] = url.QueryEscape(id)
		}
		u := base + sep + "cve=" + strings.Join(esc, ",") + "&limit=" + strconv.Itoa(epssBatch)
		body, err := f.HTTP.Get(ctx, u, epssMax)
		if err != nil {
			return nil, fmt.Errorf("signal: epss: %w", err)
		}
		var doc struct {
			Data []struct {
				CVE        string `json:"cve"`
				EPSS       string `json:"epss"`
				Percentile string `json:"percentile"`
				Date       string `json:"date"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, fmt.Errorf("signal: epss: decode: %w", err)
		}
		for _, d := range doc.Data {
			score, err1 := strconv.ParseFloat(d.EPSS, 64)
			pct, err2 := strconv.ParseFloat(d.Percentile, 64)
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf("signal: epss: %s: bad score %q / percentile %q", d.CVE, d.EPSS, d.Percentile)
			}
			out[normCVE(d.CVE)] = EPSSScore{Score: score, Percentile: pct, Date: day(d.Date)}
		}
	}
	return out, nil
}
