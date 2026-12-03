package release

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

// WordPressCore lists the core versions the update API offers ({WordPress}/core/version-check/1.7/), de-duplicated.
// The API gives no dates.
func (s Sources) WordPressCore(ctx context.Context) ([]source.Release, error) {
	body, err := s.get(ctx, base(s.WordPressURL, defaultWordPress)+"/core/version-check/1.7/")
	if err != nil {
		return nil, wrap("wordpress", "core", err)
	}
	var doc struct {
		Offers []struct {
			Version string `json:"version"`
		} `json:"offers"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, wrap("wordpress", "core", err)
	}
	rs := make([]source.Release, 0, len(doc.Offers))
	for _, o := range doc.Offers {
		if o.Version != "" {
			rs = append(rs, source.Release{Version: o.Version})
		}
	}
	return finish(vercmp.Dotted, rs), nil
}

// WordPressPlugin returns the current release of a plugin from the plugins API, Published from "last_updated"
// ("2026-11-24 2:05pm GMT"). A body with an "error" key is an error.
func (s Sources) WordPressPlugin(ctx context.Context, slug string) ([]source.Release, error) {
	q := url.Values{"action": {"plugin_information"}, "slug": {slug}}
	body, err := s.get(ctx, base(s.WordPressURL, defaultWordPress)+"/plugins/info/1.2/?"+q.Encode())
	if err != nil {
		return nil, wrap("wordpress-plugin", slug, err)
	}
	var doc struct {
		Version     string          `json:"version"`
		LastUpdated string          `json:"last_updated"`
		Error       json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, wrap("wordpress-plugin", slug, err)
	}
	if doc.Error != nil {
		return nil, wrap("wordpress-plugin", slug, fmt.Errorf("api error %s", doc.Error))
	}
	if doc.Version == "" {
		return nil, wrap("wordpress-plugin", slug, errors.New("no version in response"))
	}
	r := source.Release{Version: doc.Version}
	if t, err := time.Parse("2006-01-02 3:04pm", strings.TrimSuffix(doc.LastUpdated, " GMT")); err == nil {
		r.Published = t
	}
	return finish(vercmp.Dotted, []source.Release{r}), nil
}
