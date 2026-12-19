// Package repofile reads files of a GitHub repo at a commit (ship.yaml, package-lock.json) and lists the npm
// production packages of a lockfile.
package repofile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/trick77/radar/internal/source"
)

const (
	defaultBaseURL = "https://api.github.com"
	maxBody        = 32 << 20
	// defaultUIDir is ship's ui.dir when a ui section names none.
	defaultUIDir = "ui"
)

// ErrNotFound is wrapped when the repo, the commit or the file does not exist (or the token cannot see it).
var ErrNotFound = errors.New("repofile: not found")

var (
	repoRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$`)
	refRe  = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
)

// Client reads repo contents through the GitHub API. BaseURL "" = https://api.github.com; Token, when set, goes
// only to BaseURL.
type Client struct {
	HTTP    *source.Client
	BaseURL string
	Token   string
}

// File reads one file of a GitHub repo at a commit. repo is "owner/name", ref a full commit SHA, path relative to
// the repo root. All three come from image labels: they are checked before any request.
func (c Client) File(ctx context.Context, repo, filePath, ref string) ([]byte, error) {
	if !validRepo(repo) {
		return nil, fmt.Errorf("repofile: bad repo %q", repo)
	}
	if !refRe.MatchString(ref) {
		return nil, fmt.Errorf("repofile: bad ref %q", ref)
	}
	if !validPath(filePath) {
		return nil, fmt.Errorf("repofile: bad path %q", filePath)
	}
	if c.HTTP == nil {
		return nil, errors.New("repofile: no HTTP client")
	}
	base := c.BaseURL
	if base == "" {
		base = defaultBaseURL
	}
	segs := strings.Split(filePath, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	endpoint := strings.TrimRight(base, "/") + "/repos/" + repo + "/contents/" + strings.Join(segs, "/") + "?ref=" + ref
	header := []string{"Accept", "application/vnd.github.raw+json", "X-GitHub-Api-Version", "2022-11-28"}
	if c.Token != "" {
		header = append(header, "Authorization", "Bearer "+c.Token)
	}
	body, err := c.HTTP.Get(ctx, endpoint, maxBody, header...)
	if err != nil {
		var se *source.StatusError
		if errors.As(err, &se) && se.Code == http.StatusNotFound {
			return nil, fmt.Errorf("repofile: %s %s@%s: %w", repo, filePath, ref, ErrNotFound)
		}
		return nil, fmt.Errorf("repofile: %s %s@%s: %w", repo, filePath, ref, err)
	}
	return body, nil
}

func validRepo(repo string) bool {
	if !repoRe.MatchString(repo) {
		return false
	}
	_, name, _ := strings.Cut(repo, "/")
	return name != "." && name != ".."
}

// validPath reports whether p is a cleaned relative path without "..", "." or empty segments and without
// backslashes.
func validPath(p string) bool {
	if p == "" || p == "." || strings.ContainsAny(p, "\\\x00") || path.IsAbs(p) || path.Clean(p) != p {
		return false
	}
	for _, s := range strings.Split(p, "/") {
		if s == "" || s == "." || s == ".." {
			return false
		}
	}
	return true
}

// Repo accepts an image's org.opencontainers.image.source label only as https://github.com/<owner>/<name>
// (optional ".git" suffix or trailing "/") and returns "owner/name".
func Repo(sourceLabel string) (repo string, ok bool) {
	if strings.ContainsAny(sourceLabel, "%?#@\\ \t\r\n") {
		return "", false
	}
	u, err := url.Parse(sourceLabel)
	if err != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return "", false
	}
	p := strings.TrimPrefix(u.Path, "/")
	p = strings.TrimSuffix(p, "/")
	p = strings.TrimSuffix(p, ".git")
	if !validRepo(p) {
		return "", false
	}
	return p, true
}

// UIDir reads ship.yaml and returns its ui.dir; ok=false when the file has no ui section. A ui section without dir
// (or a bare `ui:`) is ship's default "ui"; "." is a UI at the repo root.
func UIDir(shipYAML []byte) (dir string, ok bool, err error) {
	var doc map[string]any
	if err := yaml.Unmarshal(shipYAML, &doc); err != nil {
		return "", false, fmt.Errorf("repofile: ship.yaml: %w", err)
	}
	raw, has := doc["ui"]
	if !has {
		return "", false, nil
	}
	dir = defaultUIDir
	switch ui := raw.(type) {
	case nil:
	case map[string]any:
		if v, set := ui["dir"]; set && v != nil {
			s, isStr := v.(string)
			if !isStr {
				return "", false, errors.New("repofile: ship.yaml: ui.dir is not a string")
			}
			if s != "" {
				dir = s
			}
		}
	default:
		return "", false, errors.New("repofile: ship.yaml: ui is not a mapping")
	}
	clean := path.Clean(dir)
	if clean != "." && !validPath(clean) || strings.Contains(dir, "\\") {
		return "", false, fmt.Errorf("repofile: ship.yaml: bad ui.dir %q", dir)
	}
	return clean, true, nil
}

// Package is one npm package of a lockfile.
type Package struct{ Name, Version string }

type lockfile struct {
	LockfileVersion int                  `json:"lockfileVersion"`
	Packages        map[string]lockEntry `json:"packages"`
}

type lockEntry struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Dev     bool   `json:"dev"`
	Link    bool   `json:"link"`
}

// LockPackages lists the production packages of a package-lock.json (lockfileVersion 2 or 3), de-duplicated and
// sorted. Dev and linked entries, the root and workspace entries are left out; optional and peer ones stay.
func LockPackages(lock []byte) ([]Package, error) {
	var lf lockfile
	if err := json.Unmarshal(lock, &lf); err != nil {
		return nil, fmt.Errorf("repofile: package-lock.json: %w", err)
	}
	if lf.LockfileVersion != 2 && lf.LockfileVersion != 3 {
		return nil, fmt.Errorf("repofile: package-lock.json: lockfileVersion %d not supported", lf.LockfileVersion)
	}
	if lf.Packages == nil {
		return nil, errors.New("repofile: package-lock.json: no packages")
	}
	seen := map[Package]bool{}
	var out []Package
	for key, e := range lf.Packages {
		i := strings.LastIndex(key, "node_modules/")
		if key == "" || i < 0 || e.Dev || e.Link || e.Version == "" {
			continue
		}
		name := e.Name
		if name == "" {
			name = key[i+len("node_modules/"):]
		}
		if name == "" {
			continue
		}
		p := Package{Name: name, Version: e.Version}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b Package) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Version, b.Version)
	})
	return out, nil
}
