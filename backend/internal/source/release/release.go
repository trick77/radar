// Package release answers which versions of a package exist (PyPI, Maven Central, php.net, Packagist, WordPress,
// Adoptium, the Go module proxy, GitHub releases) and which release lines are still supported (endoflife.date).
package release

import (
	"context"
	"fmt"
	"strings"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

// Public defaults for the URL fields of Sources.
const (
	defaultPyPI      = "https://pypi.org"
	defaultMaven     = "https://repo1.maven.org/maven2"
	defaultPHP       = "https://www.php.net"
	defaultPackagist = "https://repo.packagist.org"
	defaultWordPress = "https://api.wordpress.org"
	defaultAdoptium  = "https://api.adoptium.net"
	defaultEOL       = "https://endoflife.date"
	defaultGoProxy   = "https://proxy.golang.org"
	defaultGitHub    = "https://api.github.com"
)

// maxBody caps every response; PyPI's JSON for a busy package runs to several MB.
const maxBody = 64 << 20

// Sources holds the base URLs; the zero value of a field means its public default. Tests point them at httptest
// servers. A nil Client means a fresh source.NewClient(nil) per call.
type Sources struct {
	Client       *source.Client
	PyPIURL      string // https://pypi.org
	MavenURL     string // https://repo1.maven.org/maven2
	PHPURL       string // https://www.php.net
	PackagistURL string // https://repo.packagist.org
	WordPressURL string // https://api.wordpress.org
	AdoptiumURL  string // https://api.adoptium.net
	EOLURL       string // https://endoflife.date
	GoProxyURL   string // https://proxy.golang.org
	GitHubURL    string // https://api.github.com
	// GitHubToken authenticates the GitHub requests; "" = unauthenticated.
	GitHubToken string
	// GitHubCache keeps the releases of each repo between calls (ETag); nil = every call reads every page.
	GitHubCache *GitHubCache
}

// base returns u without a trailing slash, or def when u is empty.
func base(u, def string) string {
	if u == "" {
		u = def
	}
	return strings.TrimRight(u, "/")
}

// get fetches rawURL through the configured client.
func (s Sources) get(ctx context.Context, rawURL string) ([]byte, error) {
	c := s.Client
	if c == nil {
		c = source.NewClient(nil)
	}
	return c.Get(ctx, rawURL, maxBody)
}

// finish de-duplicates rs by version (first wins), sets Prerelease under sc, drops unparsable versions and sorts
// ascending.
func finish(sc vercmp.Scheme, rs []source.Release) []source.Release {
	byVersion := make(map[string]source.Release, len(rs))
	vs := make([]string, 0, len(rs))
	for _, r := range rs {
		if _, dup := byVersion[r.Version]; dup {
			continue
		}
		byVersion[r.Version] = r
		vs = append(vs, r.Version)
	}
	sorted, _ := vercmp.Sort(sc, vs)
	out := make([]source.Release, 0, len(sorted))
	for _, v := range sorted {
		r := byVersion[v]
		r.Prerelease = vercmp.Prerelease(sc, v)
		out = append(out, r)
	}
	return out
}

// Latest picks, under scheme sc, the highest non-prerelease, non-yanked release with an image overall and the highest
// one in the same line as running ("" when running does not parse or nothing matches).
func Latest(sc vercmp.Scheme, rs []source.Release, running string) (overall, inLine string) {
	line, lineErr := vercmp.Line(sc, running)
	for _, r := range rs {
		if r.Yanked || r.NoImage || vercmp.Prerelease(sc, r.Version) || !vercmp.Valid(sc, r.Version) {
			continue
		}
		if higher(sc, r.Version, overall) {
			overall = r.Version
		}
		if lineErr != nil {
			continue
		}
		if l, err := vercmp.Line(sc, r.Version); err == nil && l == line && higher(sc, r.Version, inLine) {
			inLine = r.Version
		}
	}
	return overall, inLine
}

// higher reports whether v is above cur; cur "" is below everything. v must parse under sc.
func higher(sc vercmp.Scheme, v, cur string) bool {
	if cur == "" {
		return true
	}
	c, err := vercmp.Compare(sc, v, cur)
	return err == nil && c > 0
}

// wrap prefixes err with the adapter and subject.
func wrap(adapter, subject string, err error) error {
	if subject == "" {
		return fmt.Errorf("release: %s: %w", adapter, err)
	}
	return fmt.Errorf("release: %s %s: %w", adapter, subject, err)
}
