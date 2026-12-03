package signal

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// KEVEntry is one catalogue line.
type KEVEntry struct {
	CVE        string
	Added      time.Time
	Due        time.Time
	Ransomware bool
	Name       string
}

// KEV returns the whole catalogue keyed by CVE id (body up to 16 MiB).
func (f Feeds) KEV(ctx context.Context) (map[string]KEVEntry, error) {
	body, err := f.HTTP.Get(ctx, or(f.KEVURL, defaultKEVURL), feedMax)
	if err != nil {
		return nil, fmt.Errorf("signal: kev: %w", err)
	}
	var doc struct {
		Vulnerabilities []struct {
			CVEID      string `json:"cveID"`
			DateAdded  string `json:"dateAdded"`
			DueDate    string `json:"dueDate"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
			Name       string `json:"vulnerabilityName"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("signal: kev: decode: %w", err)
	}
	out := make(map[string]KEVEntry, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		id := normCVE(v.CVEID)
		if id == "" {
			continue
		}
		out[id] = KEVEntry{
			CVE:        id,
			Added:      day(v.DateAdded),
			Due:        day(v.DueDate),
			Ransomware: v.Ransomware == "Known",
			Name:       v.Name,
		}
	}
	return out, nil
}

// day parses "2006-01-02" as UTC midnight; anything else is zero.
func day(s string) time.Time {
	t, err := time.ParseInLocation("2006-01-02", s, time.UTC)
	if err != nil {
		return time.Time{}
	}
	return t
}
