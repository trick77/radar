package release

import (
	"context"
	"encoding/json"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

// PHP lists the current release of every active PHP line from {PHP}/releases/active.php, one Release per line.
func (s Sources) PHP(ctx context.Context) ([]source.Release, error) {
	body, err := s.get(ctx, base(s.PHPURL, defaultPHP)+"/releases/active.php")
	if err != nil {
		return nil, wrap("php", "", err)
	}
	var doc map[string]map[string]struct {
		Version string `json:"version"`
		Date    string `json:"date"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, wrap("php", "", err)
	}
	var rs []source.Release
	for _, lines := range doc {
		for _, l := range lines {
			if l.Version == "" {
				continue
			}
			r := source.Release{Version: l.Version}
			if t, err := time.Parse("2 Jan 2006", l.Date); err == nil {
				r.Published = t
			}
			rs = append(rs, r)
		}
	}
	return finish(vercmp.Dotted, rs), nil
}
