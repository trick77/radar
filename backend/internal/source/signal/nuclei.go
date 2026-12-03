package signal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// Nuclei returns the set of CVE ids that have a public nuclei template, with the template's path (the feed is JSON
// Lines: one `{"ID":…,"file_path":…}` object per line; body up to 16 MiB; a line that does not parse is skipped).
func (f Feeds) Nuclei(ctx context.Context) (map[string]string, error) {
	body, err := f.HTTP.Get(ctx, or(f.NucleiURL, defaultNucleiURL), feedMax)
	if err != nil {
		return nil, fmt.Errorf("signal: nuclei: %w", err)
	}
	out := map[string]string{}
	for _, line := range bytes.Split(body, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var t struct {
			ID       string `json:"ID"`
			FilePath string `json:"file_path"`
		}
		if json.Unmarshal(line, &t) != nil {
			continue
		}
		if id := normCVE(t.ID); strings.HasPrefix(id, "CVE-") {
			out[id] = t.FilePath
		}
	}
	return out, nil
}
