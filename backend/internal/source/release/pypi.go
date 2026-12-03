package release

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

type pypiFile struct {
	Uploaded time.Time `json:"upload_time_iso_8601"`
	Yanked   bool      `json:"yanked"`
}

// PyPI lists the releases of a PyPI project from {PyPI}/pypi/{name}/json. A version is a key of "releases" with at
// least one file; Published is its earliest upload, Yanked holds when every file is yanked.
func (s Sources) PyPI(ctx context.Context, name string) ([]source.Release, error) {
	u := base(s.PyPIURL, defaultPyPI) + "/pypi/" + url.PathEscape(name) + "/json"
	body, err := s.get(ctx, u)
	if err != nil {
		return nil, wrap("pypi", name, err)
	}
	var doc struct {
		Releases map[string][]pypiFile `json:"releases"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, wrap("pypi", name, err)
	}
	if doc.Releases == nil {
		return nil, wrap("pypi", name, errors.New("no releases in response"))
	}
	rs := make([]source.Release, 0, len(doc.Releases))
	for v, files := range doc.Releases {
		if len(files) == 0 {
			continue
		}
		r := source.Release{Version: v, Yanked: true}
		for _, f := range files {
			if !f.Yanked {
				r.Yanked = false
			}
			if !f.Uploaded.IsZero() && (r.Published.IsZero() || f.Uploaded.Before(r.Published)) {
				r.Published = f.Uploaded
			}
		}
		rs = append(rs, r)
	}
	return finish(vercmp.PEP440, rs), nil
}
