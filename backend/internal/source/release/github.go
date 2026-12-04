package release

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

// githubPagesMax caps the release pages read per call: 300 releases cover the latest release and the version table;
// projects with nightly betas fill them fast.
const githubPagesMax = 3

// githubPagesStableMax is how far reading goes on when the first githubPagesMax pages hold no stable release: a repo
// publishing a beta per night would otherwise show no latest release at all. It stops at the first page holding a
// stable one; 10 pages are 1000 releases, the most a pass spends on one repo.
const githubPagesStableMax = 10

// githubPerPage is the most GitHub's releases endpoint returns per page.
const githubPerPage = 100

// GitHubCache remembers per repo the first release page's ETag and the releases of the last full read, so a pass whose
// first page is unchanged costs one conditional request, which GitHub does not count against the rate limit (60 an
// hour without a token, shared with the advisories). The zero value is ready; it lives in memory only.
type GitHubCache struct {
	mu    sync.Mutex
	repos map[string]githubCached
}

type githubCached struct {
	etag     string
	releases []source.Release
}

func (c *GitHubCache) get(repo string) (githubCached, bool) {
	if c == nil {
		return githubCached{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.repos[repo]
	return e, ok
}

func (c *GitHubCache) put(repo, etag string, rs []source.Release) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if etag == "" {
		delete(c.repos, repo)
		return
	}
	if c.repos == nil {
		c.repos = map[string]githubCached{}
	}
	c.repos[repo] = githubCached{etag: etag, releases: slices.Clone(rs)}
}

type githubRelease struct {
	TagName     string     `json:"tag_name"`
	Draft       bool       `json:"draft"`
	Prerelease  bool       `json:"prerelease"`
	PublishedAt *time.Time `json:"published_at"`
}

// GitHub lists the releases of a GitHub repository ("owner/name") from {GitHub}/repos/{owner}/{name}/releases,
// following the Link header's rel="next" for githubPagesMax pages, further up to githubPagesStableMax while no stable
// release turned up. Drafts are skipped; the version is the tag read by tagVersion, kept only when valid under
// Dotted; the first release of a version wins. A release is a pre-release when GitHub flags it or its version says
// so. A repo without releases gives an empty list, no error. With s.GitHubCache set the first page is asked with
// If-None-Match; 304 returns the releases of the last full read.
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
	cached, hasCached := s.GitHubCache.get(repo)

	var (
		rs      []source.Release
		etag    string
		stable  bool
		flagged = map[string]bool{}
	)
	next := endpoint
	for page := 1; next != ""; page++ {
		if page > githubPagesMax && (stable || page > githubPagesStableMax) {
			break
		}
		h := header
		if page == 1 && hasCached {
			h = append(slices.Clone(header), "If-None-Match", cached.etag)
		}
		body, resp, err := c.GetWithHeader(ctx, next, maxBody, h...)
		if err != nil {
			var se *source.StatusError
			switch {
			case page == 1 && hasCached && errors.As(err, &se) && se.Code == http.StatusNotModified:
				return slices.Clone(cached.releases), nil
			case errors.As(err, &se) && se.Code == http.StatusNotFound:
				return nil, wrap("github", repo, fmt.Errorf("repo not found: %w", err))
			}
			return nil, wrap("github", repo, err)
		}
		if page == 1 {
			etag = resp.Get("ETag")
		}
		if next, err = githubNextLink(resp.Values("Link"), endpoint); err != nil {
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
			v, ok := tagVersion(name, it.TagName)
			if !ok || !vercmp.Valid(vercmp.Dotted, v) {
				continue
			}
			if !it.Prerelease && !vercmp.Prerelease(vercmp.Dotted, v) {
				stable = true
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
	s.GitHubCache.put(repo, etag, rs)
	return rs, nil
}

// tagPrefixes are the words a release tag may carry ahead of its version, besides the repo's own name.
var tagPrefixes = []string{"release-", "version-"}

// tagVersion is the version a release tag of repo name names: "release-", "version-" or "<name>-" (any case) and then
// one leading "v" or "V" dropped. ok is false when what is left does not start with a digit: a tag of another
// artefact of the same repo ("chart-9.1.0", "cli-v2.3.0") or no version at all ("nightly").
func tagVersion(name, tag string) (string, bool) {
	v := strings.TrimSpace(tag)
	for _, p := range append(slices.Clone(tagPrefixes), name+"-") {
		if len(v) > len(p) && strings.EqualFold(v[:len(p)], p) {
			v = v[len(p):]
			break
		}
	}
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') {
		v = v[1:]
	}
	if v == "" || v[0] < '0' || v[0] > '9' {
		return "", false
	}
	return v, true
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
