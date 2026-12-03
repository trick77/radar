package release

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

// unset is the composer/2.0 minifier's marker for a key the previous entry had and this one drops.
const unset = "__unset"

// Packagist lists the tagged releases of "vendor/name" from {Packagist}/p2/{vendor/name}.json. A leading "v" is
// stripped from the version; Published is the entry's "time".
func (s Sources) Packagist(ctx context.Context, name string) ([]source.Release, error) {
	vendor, pkg, ok := strings.Cut(name, "/")
	if !ok || vendor == "" || pkg == "" || strings.Contains(pkg, "/") {
		return nil, wrap("packagist", name, errors.New("want vendor/name"))
	}
	u := base(s.PackagistURL, defaultPackagist) + "/p2/" + url.PathEscape(vendor) + "/" + url.PathEscape(pkg) + ".json"
	body, err := s.get(ctx, u)
	if err != nil {
		return nil, wrap("packagist", name, err)
	}
	var doc struct {
		Minified string                                  `json:"minified"`
		Packages map[string][]map[string]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, wrap("packagist", name, err)
	}
	entries, ok := doc.Packages[name]
	if !ok {
		return nil, wrap("packagist", name, errors.New("package missing from response"))
	}
	if doc.Minified != "" {
		entries = expand(entries)
	}
	rs := make([]source.Release, 0, len(entries))
	for _, e := range entries {
		var v, ts string
		_ = json.Unmarshal(e["version"], &v)
		_ = json.Unmarshal(e["time"], &ts)
		v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
		if v == "" {
			continue
		}
		r := source.Release{Version: v}
		if t, err := time.Parse(time.RFC3339, ts); err == nil {
			r.Published = t
		}
		rs = append(rs, r)
	}
	return finish(vercmp.Dotted, rs), nil
}

// expand undoes composer/2.0 minification: each entry inherits every key of the expanded previous one, and the
// string "__unset" removes a key.
func expand(entries []map[string]json.RawMessage) []map[string]json.RawMessage {
	out := make([]map[string]json.RawMessage, 0, len(entries))
	var prev map[string]json.RawMessage
	for _, e := range entries {
		cur := make(map[string]json.RawMessage, len(prev)+len(e))
		for k, v := range prev {
			cur[k] = v
		}
		for k, v := range e {
			var s string
			if json.Unmarshal(v, &s) == nil && s == unset {
				delete(cur, k)
				continue
			}
			cur[k] = v
		}
		out = append(out, cur)
		prev = cur
	}
	return out
}
