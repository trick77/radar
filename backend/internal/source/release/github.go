package release

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

// githubPagesMax caps the release pages read per call: 300 releases cover the latest release and the version table;
// projects with nightly betas fill them fast.
const githubPagesMax = 3

// githubPerPage is the most GitHub's releases endpoint returns per page.
const githubPerPage = 100

// tagWordPrefix is an alphabetic "word-" ahead of a version, as in "release-1.31.10"; inventory strips the same from
// image tags, so a release and a running version read alike.
var tagWordPrefix = regexp.MustCompile(`(?i)^[a-z]+-(v?\d)`)

type githubRelease struct {
	TagName     string     `json:"tag_name"`
	Draft       bool       `json:"draft"`
	Prerelease  bool       `json:"prerelease"`
	PublishedAt *time.Time `json:"published_at"`
}

// GitHub lists the releases of a GitHub repository ("owner/name") from {GitHub}/repos/{owner}/{name}/releases,
// following the Link header's rel="next" for at most githubPagesMax pages. Drafts are skipped; the version is the
// tag with a "word-" prefix and one leading "v" dropped ("release-1.31.10" → "1.31.10", "v5.0.0.3041" →
// "5.0.0.3041"), kept only when valid under Dotted; the first release of a version wins. A release is a pre-release
// when GitHub flags it or its version says so. A repo without releases gives an empty list, no error.
func (s Sources) GitHub(ctx context.Context, repo string) ([]source.Release, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return nil, wrap("github", repo, errors.New("repo is not owner/name"))
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/releases?per_page=%d", base(s.GitHubURL, defaultGitHub),
		url.PathEscape(owner), url.PathEscape(name), githubPerPage)
	header := []string{"Accept", "application/vnd.github+json", "X-GitHub-Api-Version", "2022-11-28"}
	if s.GitHubToken != "" {
		header = append(header, "Authorization", "Bearer "+s.GitHubToken)
	}
	c := s.Client
	if c == nil {
		c = source.NewClient(nil)
	}

	var rs []source.Release
	flagged := map[string]bool{}
	next := endpoint
	for page := 1; next != "" && page <= githubPagesMax; page++ {
		body, h, err := c.GetWithHeader(ctx, next, maxBody, header...)
		if err != nil {
			var se *source.StatusError
			if errors.As(err, &se) && se.Code == http.StatusNotFound {
				return nil, wrap("github", repo, fmt.Errorf("repo not found: %w", err))
			}
			return nil, wrap("github", repo, err)
		}
		if next, err = githubNextLink(h.Values("Link"), endpoint); err != nil {
			return nil, wrap("github", repo, fmt.Errorf("page %d: %w", page, err))
		}
		var items []githubRelease
		if err := json.Unmarshal(body, &items); err != nil {
			return nil, wrap("github", repo, fmt.Errorf("page %d: decode: %w", page, err))
		}
		for _, it := range items {
			if it.Draft {
				continue
			}
			v := tagVersion(it.TagName)
			if !vercmp.Valid(vercmp.Dotted, v) {
				continue
			}
			r := source.Release{Version: v}
			if it.PublishedAt != nil {
				r.Published = *it.PublishedAt
			}
			if _, dup := flagged[v]; !dup {
				flagged[v] = it.Prerelease
			}
			rs = append(rs, r)
		}
	}
	rs = finish(vercmp.Dotted, rs)
	for i := range rs {
		rs[i].Prerelease = rs[i].Prerelease || flagged[rs[i].Version]
	}
	return rs, nil
}

// tagVersion is the version a release tag names: a "word-" prefix ahead of a digit or "v"+digit and one leading "v"
// or "V" dropped.
func tagVersion(tag string) string {
	v := tagWordPrefix.ReplaceAllString(strings.TrimSpace(tag), "$1")
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') {
		v = v[1:]
	}
	return v
}

// githubNextLink is the rel="next" URL of a Link header, "" when there is none. It must point at the same scheme and
// host as endpoint: the token travels with the request.
func githubNextLink(links []string, endpoint string) (string, error) {
	for _, l := range links {
		for part := range strings.SplitSeq(l, ",") {
			target, params, ok := strings.Cut(strings.TrimSpace(part), ";")
			if !ok || !strings.HasPrefix(target, "<") || !strings.HasSuffix(target, ">") {
				continue
			}
			isNext := false
			for p := range strings.SplitSeq(params, ";") {
				k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
				if strings.EqualFold(k, "rel") && slices.Contains(strings.Fields(strings.Trim(v, `"`)), "next") {
					isNext = true
				}
			}
			if !isNext {
				continue
			}
			raw := target[1 : len(target)-1]
			u, err := url.Parse(raw)
			b, berr := url.Parse(endpoint)
			if err != nil || berr != nil || u.Scheme != b.Scheme || u.Host != b.Host {
				return "", errors.New("next page link points elsewhere")
			}
			return raw, nil
		}
	}
	return "", nil
}
