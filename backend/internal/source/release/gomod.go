package release

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

// goInfoMax caps the .info requests per call: the proxy answers one request per version, and only the newest
// releases' dates matter for the version table, so a module with hundreds of tags would otherwise cost hundreds of
// requests per pass. An older release comes back without a date; the store keeps the date it already has.
const goInfoMax = 30

// goIncompatible marks a tag of major 2 or above on a module without a /vN path; the version itself is the part
// before it.
const goIncompatible = "+incompatible"

// GoModule lists the releases of a Go module from {GoProxy}/{module}/@v/list. The leading "v" and a trailing
// "+incompatible" are stripped (a version listed in both forms counts once); what is then not valid under Dotted
// (pseudo-versions) is dropped. Published comes from
// {GoProxy}/{module}/@v/{version}.info for the newest goInfoMax stable releases only; a failing .info leaves the date
// unset.
func (s Sources) GoModule(ctx context.Context, module string) ([]source.Release, error) {
	prefix := base(s.GoProxyURL, defaultGoProxy) + "/" + goEscape(module) + "/@v/"
	body, err := s.get(ctx, prefix+"list")
	if err != nil {
		return nil, wrap("goproxy", module, err)
	}
	if strings.TrimSpace(string(body)) == "" {
		return nil, wrap("goproxy", module, errors.New("module has no versions"))
	}
	tag := map[string]string{} // stored version -> the proxy's version
	var rs []source.Release
	for _, line := range strings.Split(string(body), "\n") {
		raw := strings.TrimSpace(line)
		plain := strings.TrimSuffix(raw, goIncompatible)
		if !strings.HasPrefix(plain, "v") || !vercmp.Valid(vercmp.Dotted, plain) {
			continue
		}
		v := strings.TrimPrefix(plain, "v")
		if _, dup := tag[v]; dup {
			continue
		}
		tag[v] = raw
		rs = append(rs, source.Release{Version: v})
	}
	rs = finish(vercmp.Dotted, rs)
	for i, n := len(rs)-1, 0; i >= 0 && n < goInfoMax; i-- {
		if rs[i].Prerelease {
			continue
		}
		n++
		rs[i].Published = s.goInfoTime(ctx, prefix+goEscape(tag[rs[i].Version])+".info")
	}
	return rs, nil
}

// goInfoTime is the "Time" of a version's .info document; zero when the request or the JSON fails.
func (s Sources) goInfoTime(ctx context.Context, u string) time.Time {
	body, err := s.get(ctx, u)
	if err != nil {
		return time.Time{}
	}
	var info struct {
		Time time.Time `json:"Time"`
	}
	if json.Unmarshal(body, &info) != nil {
		return time.Time{}
	}
	return info.Time
}

// goEscape is the module proxy's case encoding: every upper-case letter becomes "!" and its lower-case letter.
func goEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}
