package signal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/trick77/radar/internal/source"
)

const redHatMax = 4 << 20

var reCVE = regexp.MustCompile(`^CVE-\d{4}-\d+$`)

// RedHatRating is Red Hat's own rating of a CVE.
type RedHatRating struct {
	Severity source.Severity
	Score    float64
	Vector   string
}

// RedHat fetches {RedHatURL}/{cve}.json; ok is false on 404.
func (f Feeds) RedHat(ctx context.Context, cve string) (r RedHatRating, ok bool, err error) {
	id := normCVE(cve)
	if !reCVE.MatchString(id) {
		return RedHatRating{}, false, fmt.Errorf("signal: redhat: %q is not a CVE id", cve)
	}
	u := strings.TrimRight(or(f.RedHatURL, defaultRedHatURL), "/") + "/" + id + ".json"
	body, err := f.HTTP.Get(ctx, u, redHatMax)
	if err != nil {
		var se *source.StatusError
		if errors.As(err, &se) && se.Code == http.StatusNotFound {
			return RedHatRating{}, false, nil
		}
		return RedHatRating{}, false, fmt.Errorf("signal: redhat: %w", err)
	}
	var doc struct {
		ThreatSeverity string `json:"threat_severity"`
		CVSS3          struct {
			Score  string `json:"cvss3_base_score"`
			Vector string `json:"cvss3_scoring_vector"`
		} `json:"cvss3"`
	}
	if b := bytes.TrimSpace(body); len(b) > 0 && b[0] == '"' {
		// Some answers carry the document wrapped in a JSON string.
		var inner string
		if err := json.Unmarshal(b, &inner); err != nil {
			return RedHatRating{}, false, fmt.Errorf("signal: redhat: %s: decode: %w", id, err)
		}
		body = []byte(inner)
		if b := bytes.TrimSpace(body); len(b) == 0 || b[0] != '{' {
			return RedHatRating{}, false, nil
		}
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return RedHatRating{}, false, fmt.Errorf("signal: redhat: %s: decode: %w", id, err)
	}
	r = RedHatRating{Severity: source.ParseSeverity(doc.ThreatSeverity), Vector: doc.CVSS3.Vector}
	if s := strings.TrimSpace(doc.CVSS3.Score); s != "" {
		if r.Score, err = strconv.ParseFloat(s, 64); err != nil {
			return RedHatRating{}, false, fmt.Errorf("signal: redhat: %s: bad cvss3 score %q", id, s)
		}
	}
	return r, true, nil
}
