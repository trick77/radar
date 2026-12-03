package release

import (
	"context"
	"encoding/xml"
	"errors"
	"net/url"
	"strings"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

// Maven lists the versions of "group:artifact" from its maven-metadata.xml on {Maven}. Maven metadata carries no
// dates, so Published stays zero.
func (s Sources) Maven(ctx context.Context, groupArtifact string) ([]source.Release, error) {
	group, artifact, ok := strings.Cut(groupArtifact, ":")
	if !ok || group == "" || artifact == "" || strings.Contains(artifact, ":") {
		return nil, wrap("maven", groupArtifact, errors.New("want group:artifact"))
	}
	segs := strings.Split(group, ".")
	for i, sg := range segs {
		segs[i] = url.PathEscape(sg)
	}
	u := base(s.MavenURL, defaultMaven) + "/" + strings.Join(segs, "/") + "/" + url.PathEscape(artifact) +
		"/maven-metadata.xml"
	body, err := s.get(ctx, u)
	if err != nil {
		return nil, wrap("maven", groupArtifact, err)
	}
	var doc struct {
		XMLName  xml.Name `xml:"metadata"`
		Versions []string `xml:"versioning>versions>version"`
	}
	if err := xml.Unmarshal(body, &doc); err != nil {
		return nil, wrap("maven", groupArtifact, err)
	}
	rs := make([]source.Release, 0, len(doc.Versions))
	for _, v := range doc.Versions {
		if v = strings.TrimSpace(v); v != "" {
			rs = append(rs, source.Release{Version: v})
		}
	}
	return finish(vercmp.Maven, rs), nil
}
