package release

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

// JDK lists the GA Temurin releases of one JDK major from the Adoptium API (newest 50). Version is openjdk_version
// cut at the first "+": "25.0.5.1+2-LTS" → "25.0.5.1", "25+36-LTS" → "25". The API gives no dates.
func (s Sources) JDK(ctx context.Context, major int) ([]source.Release, error) {
	subject := strconv.Itoa(major)
	if major <= 0 {
		return nil, wrap("adoptium", subject, errors.New("major must be positive"))
	}
	q := url.Values{
		"version":      {"[" + subject + "," + strconv.Itoa(major+1) + ")"},
		"release_type": {"ga"},
		"page_size":    {"50"},
		"sort_order":   {"DESC"},
	}
	body, err := s.get(ctx, base(s.AdoptiumURL, defaultAdoptium)+"/v3/info/release_versions?"+q.Encode())
	if err != nil {
		return nil, wrap("adoptium", subject, err)
	}
	var doc struct {
		Versions []struct {
			OpenJDK string `json:"openjdk_version"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, wrap("adoptium", subject, err)
	}
	rs := make([]source.Release, 0, len(doc.Versions))
	for _, v := range doc.Versions {
		if ver := cutBuild(v.OpenJDK); ver != "" {
			rs = append(rs, source.Release{Version: ver})
		}
	}
	return finish(vercmp.JDK, rs), nil
}

// cutBuild drops everything from the first "+" on.
func cutBuild(v string) string {
	v, _, _ = strings.Cut(strings.TrimSpace(v), "+")
	return v
}
