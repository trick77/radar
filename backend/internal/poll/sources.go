package poll

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/source/bom"
	"github.com/trick77/radar/internal/source/ghsa"
	"github.com/trick77/radar/internal/source/nvd"
	"github.com/trick77/radar/internal/source/openjdk"
	"github.com/trick77/radar/internal/source/osv"
	"github.com/trick77/radar/internal/source/release"
	"github.com/trick77/radar/internal/source/signal"
	"github.com/trick77/radar/internal/source/wpvuln"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
	"github.com/trick77/radar/internal/watch"
)

// Advisory source names, as Sources.Advisories keys its answer and source_state stores them.
const (
	SrcOSV     = "osv"
	SrcGHSA    = "ghsa"
	SrcNVD     = "nvd"
	SrcOpenJDK = "openjdk"
	SrcWPVuln  = "wpvuln"
)

// SrcRegistry names the image repository lookups of products with a watchlist registry in source_state.
const SrcRegistry = "registry"

// Sources is everything the poller fetches; the real one wraps the adapters, tests use a fake.
type Sources interface {
	// Advisories fetches a product's advisories, keyed by source name ("osv", "ghsa", "nvd", "openjdk", "wpvuln").
	// since zero asks the fast sources (osv, ghsa, openjdk, wpvuln); since set asks NVD for the CVEs modified from
	// since on (jdk and php only). A source that failed is reported through the returned *SourceErrors, the others
	// still count; so is a failed Target.Window version, which fails no source.
	Advisories(ctx context.Context, p store.Product, comps []Target, since time.Time) (map[string][]source.Advisory, error)
	// Releases lists the published versions of one component; nil, nil when no release source serves it.
	Releases(ctx context.Context, p store.Product, t Target) ([]source.Release, error)
	// Cycles lists a product's release lines; nil, nil when no cycle source serves it (stored lines stay), an empty
	// non-nil slice when the stored lines must go (a go or github product whose eol slug was removed).
	Cycles(ctx context.Context, p store.Product) ([]source.Cycle, error)
	// BootVersions maps component name → version for one Spring Boot version.
	BootVersions(ctx context.Context, bootVersion string, comps []Target) (map[string]string, error)
	// KEV is the CISA catalogue keyed by CVE id.
	KEV(ctx context.Context) (map[string]signal.KEVEntry, error)
	// EPSS scores the given CVE ids; unknown ids are absent.
	EPSS(ctx context.Context, cves []string) (map[string]signal.EPSSScore, error)
	// Nuclei maps the CVE ids with a public nuclei template to the template's path.
	Nuclei(ctx context.Context) (map[string]string, error)
	// RedHat is Red Hat's rating of one CVE; ok is false when Red Hat does not know it.
	RedHat(ctx context.Context, cve string) (signal.RedHatRating, bool, error)
	// ImageVersions lists the stable versions, under sc, the product's image repository (watchlist registry) has a
	// tag for. configured is false when the product names none; a missing repository is an error.
	ImageVersions(ctx context.Context, p store.Product, sc vercmp.Scheme) (versions []string, configured bool, err error)
}

// Target is one component with its package names.
type Target struct {
	Component store.Component
	Packages  []source.PackageRef
	// Running lists the product's running versions, for sources asked per version (WPVulnerability core).
	Running []string
	// Window lists further versions of the self component asked per version (WPVulnerability core, the checked
	// versions around the running ones); a failure there is reported in SourceErrors.Window, not as a source failure.
	Window []string
}

// SourceErrors carries per-source failures of one Advisories call, and the Target.Window versions whose fetch
// failed. Running names the Target.Running versions whose WPVulnerability core fetch failed; each of those fails
// the wpvuln source in Errs too.
type SourceErrors struct {
	Errs    map[string]error
	Window  map[string]error
	Running map[string]error
}

// Error lists the failed sources with their errors, by source name, then the failed window versions.
func (e *SourceErrors) Error() string {
	parts := make([]string, 0, len(e.Errs)+len(e.Window))
	for _, n := range slices.Sorted(maps.Keys(e.Errs)) {
		parts = append(parts, n+": "+e.Errs[n].Error())
	}
	for _, v := range slices.Sorted(maps.Keys(e.Window)) {
		parts = append(parts, SrcWPVuln+" "+v+": "+e.Window[v].Error())
	}
	return strings.Join(parts, "; ")
}

// SourceConfig configures the real Sources: credentials and every base URL ("" = the public default).
type SourceConfig struct {
	GitHubToken, NVDKey string

	OSVURL, GitHubURL, NVDURL, OpenJDKURL, WPVulnURL                           string
	PyPIURL, MavenURL, PHPURL, PackagistURL, WordPressURL, AdoptiumURL, EOLURL string
	GoProxyURL                                                                 string
	KEVURL, EPSSURL, NucleiURL, RedHatURL                                      string

	// Now ends the NVD window and paces NVD requests; nil = the wall clock.
	Now func() time.Time
	// Sleep waits d or until ctx ends, to pace NVD requests; nil = a timer.
	Sleep func(ctx context.Context, d time.Duration) error
	// Log takes the warnings about skipped pages; nil = slog.Default().
	Log *slog.Logger

	// Registry lists the tags of the image repositories in Registries; nil = no product's releases are checked.
	Registry ImageLister
	// Registries maps a product id to the image repository its watchlist names (registry): only a release with a
	// tag there counts as stable.
	Registries map[string]string
}

// ImageLister lists the versions an image repository has a tag for, newest first; found is false for a missing
// repository. *registry.Client is one.
type ImageLister interface {
	Versions(ctx context.Context, repository string, valid func(tag string) (version string, ok bool),
		less func(a, b string) bool) (versions []string, found bool, err error)
}

// Defaults the real Sources applies.
const (
	// openJDKRecent is how many of the newest OpenJDK advisories a pass reads.
	openJDKRecent = 6
	// openJDKFirst caps the advisories read on a product's first pass (before its baseline).
	openJDKFirst = 40
	// bootArtifact is the Maven artifact whose versions are Spring Boot's releases.
	bootArtifact   = "org.springframework.boot:spring-boot"
	defaultPHPRepo = "php/php-src"
	defaultWPRepo  = "WordPress/wordpress-develop"
)

// Gaps between NVD requests: NVD allows 5 requests per 30 s without an API key, 50 with one.
const (
	nvdGapAnonymous = 6500 * time.Millisecond
	nvdGapKey       = 700 * time.Millisecond
)

// pacer keeps at least gap between the starts of two requests.
type pacer struct {
	mu    sync.Mutex
	gap   time.Duration
	last  time.Time
	now   func() time.Time
	sleep func(ctx context.Context, d time.Duration) error
}

// wait blocks until gap has passed since the previous request, then counts this one.
func (p *pacer) wait(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.last.IsZero() {
		if d := p.last.Add(p.gap).Sub(p.now()); d > 0 {
			if err := p.sleep(ctx, d); err != nil {
				return err
			}
		}
	}
	p.last = p.now()
	return nil
}

// sleepCtx waits d or until ctx ends.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// nvdCPE is the CPE prefix NVD is asked by, per product kind with a fixed one.
var nvdCPE = map[string]string{
	string(watch.KindJDK): "cpe:2.3:a:oracle:jdk",
	string(watch.KindPHP): "cpe:2.3:a:php:php",
}

// nvdCPEs are the CPE prefixes NVD is asked by for a product: its kind's fixed one (jdk, php), else for a github
// product one per vendor:product pair the watchlist names; nil when NVD does not serve the product.
func nvdCPEs(p store.Product) []string {
	if cpe, ok := nvdCPE[p.Kind]; ok {
		return []string{cpe}
	}
	if p.Kind != string(watch.KindGitHub) || len(p.CPEs) == 0 {
		return nil
	}
	out := make([]string, 0, len(p.CPEs))
	for _, c := range p.CPEs {
		out = append(out, "cpe:2.3:a:"+c)
	}
	return out
}

// eolProduct is the endoflife.date product of a kind; packagist is decided by package.
var eolProduct = map[string]string{
	string(watch.KindMavenBoot): "spring-boot",
	string(watch.KindJDK):       "eclipse-temurin",
	string(watch.KindPHP):       "php",
	string(watch.KindWordPress): "wordpress",
}

// realSources serves Sources from the adapters.
type realSources struct {
	client  *source.Client
	osv     osv.Client
	ghsa    ghsa.Client
	nvd     nvd.Client
	openjdk openjdk.Client
	wpvuln  wpvuln.Client
	rel     release.Sources
	sig     signal.Feeds
	maven   string
	secrets []string
	now     func() time.Time
	log     *slog.Logger

	mu sync.Mutex
	// selfPkg remembers each product's self package name from Advisories and Releases: Cycles gets the product
	// alone and needs it for packagist.
	selfPkg map[string]string
	// badPages lists the OpenJDK advisory pages already warned about.
	badPages map[string]bool
	// images and imageRepo are SourceConfig.Registry and Registries.
	images    ImageLister
	imageRepo map[string]string
}

// NewSources builds the real Sources over c (nil = source.NewClient(nil)).
func NewSources(c *source.Client, cfg SourceConfig) Sources {
	if c == nil {
		c = source.NewClient(nil)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	var secrets []string
	for _, s := range []string{cfg.GitHubToken, cfg.NVDKey} {
		if s != "" {
			secrets = append(secrets, s)
		}
	}
	pace := &pacer{gap: nvdGapAnonymous, now: now, sleep: cfg.Sleep}
	if cfg.NVDKey != "" {
		pace.gap = nvdGapKey
	}
	if pace.sleep == nil {
		pace.sleep = sleepCtx
	}
	return &realSources{
		client:  c,
		osv:     osv.Client{HTTP: c, BaseURL: cfg.OSVURL},
		ghsa:    ghsa.Client{HTTP: c, BaseURL: cfg.GitHubURL, Token: cfg.GitHubToken},
		nvd:     nvd.Client{HTTP: c, BaseURL: cfg.NVDURL, APIKey: cfg.NVDKey, Wait: pace.wait},
		openjdk: openjdk.Client{HTTP: c, BaseURL: cfg.OpenJDKURL},
		wpvuln:  wpvuln.Client{HTTP: c, BaseURL: cfg.WPVulnURL},
		rel: release.Sources{Client: c, PyPIURL: cfg.PyPIURL, MavenURL: cfg.MavenURL, PHPURL: cfg.PHPURL,
			PackagistURL: cfg.PackagistURL, WordPressURL: cfg.WordPressURL, AdoptiumURL: cfg.AdoptiumURL,
			EOLURL: cfg.EOLURL, GoProxyURL: cfg.GoProxyURL, GitHubURL: cfg.GitHubURL, GitHubToken: cfg.GitHubToken,
			GitHubCache: &release.GitHubCache{}},
		sig: signal.Feeds{HTTP: c, KEVURL: cfg.KEVURL, EPSSURL: cfg.EPSSURL, NucleiURL: cfg.NucleiURL,
			RedHatURL: cfg.RedHatURL},
		maven:     cfg.MavenURL,
		secrets:   secrets,
		now:       now,
		log:       cmp.Or(cfg.Log, slog.Default()),
		selfPkg:   map[string]string{},
		badPages:  map[string]bool{},
		images:    cfg.Registry,
		imageRepo: maps.Clone(cfg.Registries),
	}
}

// scrub keeps credentials out of an error's text; the adapters already drop query strings, this is the backstop.
func (s *realSources) scrub(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	clean := msg
	for _, sec := range s.secrets {
		clean = strings.ReplaceAll(clean, sec, "[redacted]")
	}
	if clean == msg {
		return err
	}
	return errors.New(clean)
}

// selfTarget is the product's self component and its first package.
func selfTarget(comps []Target) (Target, source.PackageRef, bool) {
	for _, t := range comps {
		if t.Component.Role == store.RoleSelf && len(t.Packages) > 0 {
			return t, t.Packages[0], true
		}
	}
	return Target{}, source.PackageRef{}, false
}

// remember stores a product's self package name for Cycles.
func (s *realSources) remember(productID string, pkg source.PackageRef) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.selfPkg[productID] = pkg.Name
}

// collector gathers one Advisories call's answers and failures.
type collector struct {
	out     map[string][]source.Advisory
	errs    map[string]error
	window  map[string]error
	running map[string]error
}

func (c *collector) add(src string, as []source.Advisory, err error) {
	if err != nil {
		if c.errs[src] == nil {
			c.errs[src] = err
		}
	}
	c.out[src] = append(c.out[src], as...)
}

func (c *collector) result() (map[string][]source.Advisory, error) {
	if len(c.errs) > 0 || len(c.window) > 0 {
		return c.out, &SourceErrors{Errs: c.errs, Window: c.window, Running: c.running}
	}
	return c.out, nil
}

// Advisories implements Sources.
func (s *realSources) Advisories(ctx context.Context, p store.Product, comps []Target, since time.Time) (map[string][]source.Advisory, error) {
	c := &collector{out: map[string][]source.Advisory{}, errs: map[string]error{}, window: map[string]error{},
		running: map[string]error{}}
	self, selfPkg, hasSelf := selfTarget(comps)
	if hasSelf {
		s.remember(p.ID, selfPkg)
	}
	if !since.IsZero() {
		if cpes := nvdCPEs(p); len(cpes) > 0 && hasSelf {
			to := s.now()
			// The first fetch asks 120 days back from the pass's start; measured from now that is a little more,
			// which would cost a second window for seconds. A longer gap (an old cursor) keeps all its windows.
			if span := to.Sub(since); span > nvdFirstBack && span <= nvdFirstBack+24*time.Hour {
				since = to.Add(-nvdFirstBack)
			}
			fetch := func(cpe string) ([]source.Advisory, error) { return s.nvd.Modified(ctx, cpe, selfPkg, since, to) }
			if nvdFull(p) {
				fetch = func(cpe string) ([]source.Advisory, error) { return s.nvd.All(ctx, cpe, selfPkg) }
			}
			as, err := nvdAll(cpes, fetch)
			c.add(SrcNVD, as, s.scrub(err))
		}
		return c.result()
	}
	switch watch.Kind(p.Kind) {
	case watch.KindPyPI, watch.KindGo:
		s.osvAll(ctx, c, comps)
		if p.Repo != "" && hasSelf {
			as, err := s.ghsa.Repo(ctx, p.Repo, selfPkg)
			c.add(SrcGHSA, as, s.scrub(err))
		}
	case watch.KindGitHub:
		// Software published only in a repo: no OSV ecosystem, so its own advisories here; NVD adds the CVEs of its
		// cpes in the slow pass.
		if p.Repo != "" && hasSelf {
			as, err := s.ghsa.Repo(ctx, p.Repo, selfPkg)
			c.add(SrcGHSA, as, s.scrub(err))
		}
	case watch.KindMavenBoot, watch.KindPackagist:
		s.osvAll(ctx, c, comps)
	case watch.KindJDK:
		if hasSelf {
			s.openJDK(ctx, c, p, selfPkg)
		}
	case watch.KindPHP:
		if hasSelf {
			as, err := s.ghsa.Repo(ctx, repoOr(p.Repo, defaultPHPRepo), selfPkg)
			c.add(SrcGHSA, as, s.scrub(err))
		}
	case watch.KindWordPress:
		if hasSelf {
			as, err := s.ghsa.Repo(ctx, repoOr(p.Repo, defaultWPRepo), selfPkg)
			c.add(SrcGHSA, as, s.scrub(err))
			for _, v := range self.Running {
				as, err := s.wpvuln.Core(ctx, v)
				if err != nil {
					c.running[v] = s.scrub(err)
				}
				c.add(SrcWPVuln, as, s.scrub(err))
			}
			for _, v := range self.Window {
				as, err := s.wpvuln.Core(ctx, v)
				if err != nil {
					c.window[v] = s.scrub(err)
					continue
				}
				c.add(SrcWPVuln, as, nil)
			}
		}
		for _, t := range comps {
			if t.Component.Role != store.RolePlugin {
				continue
			}
			for _, pkg := range t.Packages {
				as, err := s.wpvuln.Plugin(ctx, pkg.Name)
				c.add(SrcWPVuln, as, s.scrub(err))
			}
		}
	}
	return c.result()
}

// nvdFull reports whether a github product's NVD fetch must return every CVE of its CPEs rather than those modified
// since the cursor: NVD may be its only advisory source, and its CPE set was never fetched in full or changed since
// (NVDCPEs). jdk and php keep the 120-day first window.
func nvdFull(p store.Product) bool {
	return p.Kind == string(watch.KindGitHub) && len(p.CPEs) > 0 &&
		!slices.Equal(slices.Sorted(slices.Values(p.CPEs)), p.NVDCPEs)
}

// nvdAll asks NVD for each CPE in turn through fetch (the client paces every request) and merges the answers: a CVE
// several CPEs return is one advisory whose affected entries are those of all of them. The first failure ends the
// fetch: the source failed this pass either way, and further requests would only spend the rate limit.
func nvdAll(cpes []string, fetch func(cpe string) ([]source.Advisory, error)) ([]source.Advisory, error) {
	var out []source.Advisory
	seen := map[string]int{}
	for _, cpe := range cpes {
		as, err := fetch(cpe)
		if err != nil {
			return nil, err
		}
		for _, a := range as {
			if i, ok := seen[a.ID]; ok {
				out[i].Affected = append(out[i].Affected, a.Affected...)
				continue
			}
			seen[a.ID] = len(out)
			out = append(out, a)
		}
	}
	return out, nil
}

func repoOr(repo, def string) string {
	if repo == "" {
		return def
	}
	return repo
}

// osvAll asks OSV for every package of every component.
func (s *realSources) osvAll(ctx context.Context, c *collector, comps []Target) {
	for _, t := range comps {
		for _, pkg := range t.Packages {
			as, err := s.osv.Package(ctx, pkg)
			c.add(SrcOSV, as, s.scrub(err))
		}
	}
}

// openJDK reads the newest OpenJDK advisories (all of them, capped, before the product's baseline) and attributes
// the Temurin package names to the product's distribution.
func (s *realSources) openJDK(ctx context.Context, c *collector, p store.Product, pkg source.PackageRef) {
	dates, err := s.openjdk.Index(ctx)
	if err != nil {
		c.add(SrcOpenJDK, nil, s.scrub(err))
		return
	}
	n := openJDKRecent
	if p.BaselineAt == nil {
		n = openJDKFirst
	}
	dates = dates[:min(n, len(dates))]
	prefix := pkg.Name[:strings.LastIndex(pkg.Name, "-")+1] // "temurin-" of "temurin-25"
	parsed := 0
	var firstErr error
	for _, d := range dates {
		as, err := s.openjdk.Advisory(ctx, d)
		var fe *openjdk.FormatError
		if err != nil && !errors.As(err, &fe) {
			// Not fetched (status, transport, context): the source failed this pass.
			c.add(SrcOpenJDK, nil, s.scrub(err))
			return
		}
		if err != nil {
			// Pages from before the risk-matrix format (2020-01-14 and older) never parse: skip, warn once.
			err = s.scrub(err)
			firstErr = cmp.Or(firstErr, err)
			s.mu.Lock()
			warned := s.badPages[d]
			s.badPages[d] = true
			s.mu.Unlock()
			if !warned {
				s.log.Warn("openjdk advisory page skipped", "date", d, logging.Err(err))
			}
			continue
		}
		parsed++
		for i := range as {
			for j := range as[i].Affected {
				ref := &as[i].Affected[j].Package
				if ref.Ecosystem == pkg.Ecosystem {
					if major, ok := strings.CutPrefix(ref.Name, "temurin-"); ok {
						ref.Name = prefix + major
					}
				}
			}
		}
		c.add(SrcOpenJDK, as, nil)
	}
	if parsed == 0 && firstErr != nil {
		c.add(SrcOpenJDK, nil, firstErr)
	}
}

// Releases implements Sources.
func (s *realSources) Releases(ctx context.Context, p store.Product, t Target) ([]source.Release, error) {
	if len(t.Packages) == 0 {
		return nil, nil
	}
	pkg := t.Packages[0]
	if t.Component.Role == store.RoleSelf {
		s.remember(p.ID, pkg)
	}
	var (
		rs  []source.Release
		err error
	)
	switch {
	case t.Component.Role == store.RolePlugin:
		rs, err = s.rel.WordPressPlugin(ctx, pkg.Name)
	case t.Component.Role != store.RoleSelf:
		return nil, nil
	case p.Kind == string(watch.KindPyPI):
		rs, err = s.rel.PyPI(ctx, pkg.Name)
	case p.Kind == string(watch.KindMavenBoot):
		rs, err = s.rel.Maven(ctx, bootArtifact)
	case p.Kind == string(watch.KindJDK):
		major, perr := strconv.Atoi(pkg.Name[strings.LastIndex(pkg.Name, "-")+1:])
		if perr != nil {
			return nil, fmt.Errorf("jdk package %q has no major", pkg.Name)
		}
		rs, err = s.rel.JDK(ctx, major)
	case p.Kind == string(watch.KindPHP):
		rs, err = s.rel.PHP(ctx)
	case p.Kind == string(watch.KindPackagist):
		rs, err = s.rel.Packagist(ctx, pkg.Name)
	case p.Kind == string(watch.KindGo):
		rs, err = s.rel.GoModule(ctx, pkg.Name)
	case p.Kind == string(watch.KindGitHub):
		rs, err = s.rel.GitHub(ctx, p.Repo)
	case p.Kind == string(watch.KindWordPress):
		rs, err = s.rel.WordPressCore(ctx)
	default:
		return nil, nil
	}
	return rs, s.scrub(err)
}

// ImageVersions implements Sources.
func (s *realSources) ImageVersions(ctx context.Context, p store.Product, sc vercmp.Scheme) ([]string, bool, error) {
	repo := s.imageRepo[p.ID]
	if repo == "" || s.images == nil {
		return nil, false, nil
	}
	vs, err := listImageVersions(ctx, s.images, repo, sc)
	return vs, true, s.scrub(err)
}

// listImageVersions asks l for repo's stable versions under sc. A missing repository is an error, and so is one
// without a single version tag (the wrong repository, or tags the rule does not read): it would mark every release.
func listImageVersions(ctx context.Context, l ImageLister, repo string, sc vercmp.Scheme) ([]string, error) {
	vs, found, err := l.Versions(ctx, repo, imageTagVersion(sc), func(a, b string) bool { return lower(sc, a, b) })
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("registry: repository %s not found", repo)
	}
	if len(vs) == 0 {
		return nil, fmt.Errorf("%s: no version tags", repo)
	}
	return vs, nil
}

// imageTagVersion reads a stable version under sc from an image tag: the version itself or "v" + version, nothing
// else. Unlike the inventory's tag rule it cuts no suffix: 1.110.4-lts is no image of release 1.110.4.
func imageTagVersion(sc vercmp.Scheme) func(tag string) (string, bool) {
	return func(tag string) (string, bool) {
		v := strings.TrimPrefix(tag, "v")
		if !vercmp.Valid(sc, v) || vercmp.Prerelease(sc, v) {
			return "", false
		}
		return v, true
	}
}

// Cycles implements Sources.
func (s *realSources) Cycles(ctx context.Context, p store.Product) ([]source.Cycle, error) {
	name, ok := eolProduct[p.Kind]
	if p.Kind == string(watch.KindPackagist) {
		s.mu.Lock()
		ok = s.selfPkg[p.ID] == "moodle/moodle"
		s.mu.Unlock()
		name = "moodle"
	}
	if p.Kind == string(watch.KindGo) || p.Kind == string(watch.KindGitHub) {
		// The watchlist names a go or github product's slug. Without one there is nothing to look up, and lines stored under
		// an earlier slug go: an empty slice replaces them.
		if p.EOL == "" {
			return []source.Cycle{}, nil
		}
		name, ok = p.EOL, true
	}
	if !ok {
		return nil, nil
	}
	cs, err := s.rel.Cycles(ctx, name)
	return cs, s.scrub(err)
}

// BootVersions implements Sources: the self component is bootVersion, every other one the version of its first
// package the BOM knows; a component the BOM knows nothing of is left out.
func (s *realSources) BootVersions(ctx context.Context, bootVersion string, comps []Target) (map[string]string, error) {
	m, err := bom.Fetch(ctx, s.client, s.maven, bootVersion)
	if err != nil {
		return nil, s.scrub(err)
	}
	out := map[string]string{}
	for _, t := range comps {
		if t.Component.Role == store.RoleSelf {
			out[t.Component.Name] = bootVersion
			continue
		}
		for _, pkg := range t.Packages {
			if v, ok := bom.Version(m, m, pkg.Name); ok {
				out[t.Component.Name] = v
				break
			}
		}
	}
	return out, nil
}

// KEV implements Sources.
func (s *realSources) KEV(ctx context.Context) (map[string]signal.KEVEntry, error) {
	m, err := s.sig.KEV(ctx)
	return m, s.scrub(err)
}

// EPSS implements Sources.
func (s *realSources) EPSS(ctx context.Context, cves []string) (map[string]signal.EPSSScore, error) {
	m, err := s.sig.EPSS(ctx, cves)
	return m, s.scrub(err)
}

// Nuclei implements Sources.
func (s *realSources) Nuclei(ctx context.Context) (map[string]string, error) {
	m, err := s.sig.Nuclei(ctx)
	return m, s.scrub(err)
}

// RedHat implements Sources.
func (s *realSources) RedHat(ctx context.Context, cve string) (signal.RedHatRating, bool, error) {
	r, ok, err := s.sig.RedHat(ctx, cve)
	return r, ok, s.scrub(err)
}
