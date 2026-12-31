package poll

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/radar/internal/registry"
	"github.com/trick77/radar/internal/sbom"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/source/bom"
	"github.com/trick77/radar/internal/source/ghsa"
	"github.com/trick77/radar/internal/source/nvd"
	"github.com/trick77/radar/internal/source/openjdk"
	"github.com/trick77/radar/internal/source/osv"
	"github.com/trick77/radar/internal/source/release"
	"github.com/trick77/radar/internal/source/repofile"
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
	// InspectImage reads an own image's config labels and SBOM packages for one digest (arch an OCI name, ""
	// amd64). The error is a hard failure: the config was not read, the labels are unknown. A repository the
	// operator's own_images do not cover is refused with ErrNotOwnImage.
	InspectImage(ctx context.Context, repository, digest, arch string) (ImageContent, error)
	// LatestImage is the digest an own image's tag latest points at, "" when it has none; ErrNotOwnImage as for
	// InspectImage.
	LatestImage(ctx context.Context, repository string) (digest string, err error)
	// NPMPackages lists the npm production packages of package-lock.json in ship.yaml's ui.dir of repo
	// ("owner/name") at revision; hasUI is false when ship.yaml has no ui section.
	NPMPackages(ctx context.Context, repo, revision string) (pkgs []repofile.Package, hasUI bool, err error)
	// BundledAdvisories asks OSV in one batch which advisories affect each query and returns the records to upsert:
	// those of ids have does not know, whose modified time changed, or whose stored record does not cover a queried
	// package yet; one advisory per id, with the Affected entries of every queried package it hits. A stored record
	// that still matches a query's version but the batch no longer names for it is read again once per modified time
	// (OSV narrowed or fixed it): its entries of those packages are replaced, a record OSV no longer has comes back
	// withdrawn. Advisories got before a failure come with the error.
	BundledAdvisories(ctx context.Context, qs []osv.Query, have map[string]KnownRecord) ([]source.Advisory, error)
	// CVEText is the text of OSV's own record of one CVE; ok is false when OSV has none, or none with a text.
	CVEText(ctx context.Context, cve string) (text CVEText, ok bool, err error)
}

// ErrNotOwnImage refuses an image repository the operator's own_images do not cover: its registry host comes from
// an agent report, so it is never asked.
var ErrNotOwnImage = errors.New("not an own image")

// ImageContent is what InspectImage read of one own image.
type ImageContent struct {
	// Labels are the image config's labels; nil when none.
	Labels map[string]string
	// HasSBOM is false when the image carries no SBOM attestation; SBOMErr is set when it carries one that could
	// not be read or parsed. Packages is the SBOM's packages when HasSBOM and SBOMErr is nil, Programs the binaries
	// its Go packages are compiled into.
	HasSBOM  bool
	SBOMErr  error
	Packages []sbom.Package
	Programs map[sbom.Package][]sbom.Program
}

// KnownRecord is what the store holds of one OSV record: its modified time, the packages its affected list names,
// that list and whether it is withdrawn. Stale holds the packages of that list the stored record no longer converts
// to an entry for (osv.Convert's rules changed since it was stored): the record is read again and their entries go.
type KnownRecord struct {
	Modified  time.Time
	Packages  map[source.PackageRef]bool
	Stale     map[source.PackageRef]bool
	Affected  []source.Affected
	Withdrawn bool
}

// ImageInspector reads an own image's labels and SBOM attestation, and the digest a tag of it points at ("" for a
// missing tag); *registry.Client is one.
type ImageInspector interface {
	Digest(ctx context.Context, repository, tag string) (string, error)
	Inspect(ctx context.Context, repository, digest, arch string) (registry.Image, error)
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

	// Inspector reads own images' configs and SBOMs; nil = no own image is inspected.
	Inspector ImageInspector
	// OwnImage is the watchlist's own_images matcher: a repository it rejects is never inspected; nil rejects all.
	OwnImage func(repository string) bool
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
	// inspector, ownImage and repoFiles serve the own images: SourceConfig.Inspector and OwnImage, and the GitHub
	// contents reader.
	inspector ImageInspector
	ownImage  func(string) bool
	repoFiles repofile.Client
	// absent remembers the (OSV id, modified, package) whose fetched record had no entry for the package: asking
	// again would fetch it every pass.
	absent map[absentKey]bool
	// refetched remembers the (OSV id, modified) read again because the batch no longer named it: a record that
	// still lists a version the batch does not would be read every pass. Entries whose id the store no longer holds
	// at that modified time go at the next call.
	refetched map[refetchKey]bool
}

// refetchKey is one (OSV id, modified) read again.
type refetchKey struct {
	id       string
	modified int64
}

// absentKey is one (OSV id, modified, package) without an affected entry.
type absentKey struct {
	id       string
	modified int64
	pkg      source.PackageRef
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
		inspector: cfg.Inspector,
		ownImage:  cfg.OwnImage,
		repoFiles: repofile.Client{HTTP: c, BaseURL: cfg.GitHubURL, Token: cfg.GitHubToken},
		absent:    map[absentKey]bool{},
		refetched: map[refetchKey]bool{},
	}
}

// InspectImage implements Sources.
func (s *realSources) InspectImage(ctx context.Context, repository, digest, arch string) (ImageContent, error) {
	if err := s.mayInspect(repository); err != nil {
		return ImageContent{}, err
	}
	img, err := s.inspector.Inspect(ctx, repository, digest, arch)
	if err != nil {
		return ImageContent{}, s.scrub(err)
	}
	out := ImageContent{Labels: img.Labels}
	switch {
	case img.SBOMErr != nil:
		out.HasSBOM, out.SBOMErr = true, s.scrub(img.SBOMErr)
	case img.SBOM == nil:
	default:
		out.HasSBOM = true
		out.Packages, out.Programs, out.SBOMErr = sbom.Parse(img.SBOM)
	}
	return out, nil
}

// mayInspect refuses a repository that is no own image, and every one without a registry client.
func (s *realSources) mayInspect(repository string) error {
	if s.ownImage == nil || !s.ownImage(repository) {
		return fmt.Errorf("registry: %s: %w", repository, ErrNotOwnImage)
	}
	if s.inspector == nil {
		return errors.New("registry: no client configured")
	}
	return nil
}

// LatestImage implements Sources.
func (s *realSources) LatestImage(ctx context.Context, repository string) (string, error) {
	if err := s.mayInspect(repository); err != nil {
		return "", err
	}
	digest, err := s.inspector.Digest(ctx, repository, "latest")
	return digest, s.scrub(err)
}

// NPMPackages implements Sources.
func (s *realSources) NPMPackages(ctx context.Context, repo, revision string) ([]repofile.Package, bool, error) {
	ship, err := s.repoFiles.File(ctx, repo, "ship.yaml", revision)
	if err != nil {
		return nil, false, s.scrub(err)
	}
	dir, ok, err := repofile.UIDir(ship)
	if err != nil || !ok {
		return nil, false, err
	}
	lock, err := s.repoFiles.File(ctx, repo, path.Join(dir, "package-lock.json"), revision)
	if err != nil {
		return nil, false, s.scrub(err)
	}
	pkgs, err := repofile.LockPackages(lock)
	if err != nil {
		return nil, false, err
	}
	return pkgs, true, nil
}

// BundledAdvisories implements Sources.
func (s *realSources) BundledAdvisories(ctx context.Context, qs []osv.Query,
	have map[string]KnownRecord) ([]source.Advisory, error) {
	if len(qs) == 0 {
		return nil, nil
	}
	res, err := s.osv.QueryBatch(ctx, qs)
	if err != nil {
		return nil, s.scrub(err)
	}
	ids, hits := groupHits(qs, res)
	s.mu.Lock()
	stale := s.dropped(qs, res, have)
	s.mu.Unlock()
	var out []source.Advisory
	for _, id := range ids {
		h := hits[id]
		s.mu.Lock()
		need := needDetails(id, h, have, s.absent)
		s.mu.Unlock()
		extra := stale[id]
		delete(stale, id)
		if !need && len(extra) == 0 {
			continue
		}
		raw, err := s.osv.Vuln(ctx, id)
		if err != nil {
			return out, s.scrub(err)
		}
		pkgs := slices.Clone(h.pkgs)
		for _, pkg := range extra {
			if !slices.Contains(pkgs, pkg) {
				pkgs = append(pkgs, pkg)
			}
		}
		a, ok, err := mergeConverted(raw, pkgs)
		if err != nil {
			return out, err
		}
		s.mu.Lock()
		for _, pkg := range h.pkgs {
			if !ok || !slices.ContainsFunc(a.Affected, func(e source.Affected) bool { return e.Package == pkg }) {
				s.absent[absentKey{id, h.modified.Unix(), pkg}] = true
			}
		}
		s.mu.Unlock()
		if _, stored := have[id]; !ok && (len(extra) > 0 || stored) {
			// The stored entries of these packages go: the record names none of them any more. A stored record
			// without one takes the modified time read, so it is not read again every pass.
			if a, err = osv.Header(raw); err != nil {
				return out, err
			}
			a.Complete, ok = pkgs, true
		}
		if len(extra) > 0 {
			s.noteRefetched(id, have[id].Modified, a.Modified)
		}
		if ok {
			out = append(out, a)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(stale)) {
		a, err := s.refetch(ctx, id, stale[id], have[id])
		if err != nil {
			return out, err
		}
		out = append(out, a)
	}
	return out, nil
}

// dropped lists, by OSV id, the queried packages whose stored record (have, not withdrawn) still matches the
// queried version under the bundled scheme but the batch answer res no longer names for that query, leaving out
// the (id, modified) read again before; entries of refetched for ids have holds at another modified time, or not at
// all, go. Callers hold s.mu.
func (s *realSources) dropped(qs []osv.Query, res [][]osv.Hit, have map[string]KnownRecord) map[string][]source.PackageRef {
	for k := range s.refetched {
		if h, ok := have[k.id]; !ok || h.Modified.Unix() != k.modified {
			delete(s.refetched, k)
		}
	}
	byPkg := map[source.PackageRef][]string{}
	for id, k := range have {
		if k.Withdrawn || s.refetched[refetchKey{id, k.Modified.Unix()}] {
			continue
		}
		for pkg := range k.Packages {
			byPkg[pkg] = append(byPkg[pkg], id)
		}
	}
	out := map[string][]source.PackageRef{}
	for i, q := range qs {
		ids := byPkg[q.Package]
		if len(ids) == 0 {
			continue
		}
		var named []osv.Hit
		if i < len(res) {
			named = res[i]
		}
		sc, _ := vercmp.ForBundled(q.Package.Ecosystem)
		for _, id := range ids {
			if slices.Contains(out[id], q.Package) ||
				slices.ContainsFunc(named, func(h osv.Hit) bool { return strings.EqualFold(h.ID, id) }) {
				continue
			}
			if v, _ := source.MatchScheme(source.Advisory{Affected: have[id].Affected}, q.Package, q.Version,
				sc); v == source.NotAffected {
				continue
			}
			out[id] = append(out[id], q.Package)
		}
	}
	return out
}

// refetch reads a stored record the batch no longer names for pkgs again: its current entries of pkgs replace the
// stored ones (none left: they go), and a record OSV no longer has (404) is stored withdrawn, so the judge skips it.
func (s *realSources) refetch(ctx context.Context, id string, pkgs []source.PackageRef,
	k KnownRecord) (source.Advisory, error) {
	raw, err := s.osv.Vuln(ctx, id)
	var se *source.StatusError
	switch {
	case errors.As(err, &se) && se.Code == http.StatusNotFound:
		s.noteRefetched(id, k.Modified, k.Modified)
		return source.Advisory{Source: SrcOSV, ID: id, Modified: k.Modified, Withdrawn: true,
			Affected: k.Affected}, nil
	case err != nil:
		return source.Advisory{}, s.scrub(err)
	}
	a, ok, err := mergeConverted(raw, pkgs)
	if err != nil {
		return source.Advisory{}, err
	}
	if !ok {
		if a, err = osv.Header(raw); err != nil {
			return source.Advisory{}, err
		}
		a.Complete = slices.Clone(pkgs)
	}
	s.noteRefetched(id, k.Modified, a.Modified)
	return a, nil
}

// noteRefetched records id as read again at the stored modified time and at the one read.
func (s *realSources) noteRefetched(id string, stored, read time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refetched[refetchKey{id, stored.Unix()}] = true
	s.refetched[refetchKey{id, read.Unix()}] = true
}

// bundledHit is one OSV id of a batch answer: its modified time and the queried packages it hits, in query order.
type bundledHit struct {
	modified time.Time
	pkgs     []source.PackageRef
}

// groupHits groups a batch answer by id: ids in first-seen order, each with the distinct packages it hit.
func groupHits(qs []osv.Query, res [][]osv.Hit) (ids []string, hits map[string]*bundledHit) {
	hits = map[string]*bundledHit{}
	for i, hs := range res {
		if i >= len(qs) {
			break
		}
		for _, h := range hs {
			b, ok := hits[h.ID]
			if !ok {
				b = &bundledHit{modified: h.Modified}
				hits[h.ID] = b
				ids = append(ids, h.ID)
			}
			if h.Modified.After(b.modified) {
				b.modified = h.Modified
			}
			if !slices.Contains(b.pkgs, qs[i].Package) {
				b.pkgs = append(b.pkgs, qs[i].Package)
			}
		}
	}
	return ids, hits
}

// CVEText implements Sources. A withdrawn record is none: its text says why the id was rejected.
func (s *realSources) CVEText(ctx context.Context, cve string) (CVEText, bool, error) {
	raw, err := s.osv.Vuln(ctx, cve)
	var se *source.StatusError
	if errors.As(err, &se) && se.Code == http.StatusNotFound {
		return CVEText{}, false, nil
	}
	if err != nil {
		return CVEText{}, false, s.scrub(err)
	}
	a, err := osv.Header(raw)
	if err != nil {
		return CVEText{}, false, err
	}
	if a.Withdrawn || !strings.EqualFold(a.ID, cve) || strings.TrimSpace(a.Summary+a.Details) == "" {
		return CVEText{}, false, nil
	}
	return CVEText{Summary: a.Summary, Details: a.Details, URL: a.URL}, true, nil
}

// needDetails reports whether the record of id must be fetched: the store does not hold it, the batch names a later
// modified time (compared in seconds, as stored), or its stored affected list misses a package the batch hit and
// the record was not seen without that package at this modified time (absent).
func needDetails(id string, h *bundledHit, have map[string]KnownRecord, absent map[absentKey]bool) bool {
	k, ok := have[id]
	if ok && h.modified.Unix() > k.Modified.Unix() {
		return true
	}
	for _, pkg := range h.pkgs {
		if (!k.Packages[pkg] || k.Stale[pkg]) && !absent[absentKey{id, h.modified.Unix(), pkg}] {
			return true
		}
	}
	return false
}

// mergeConverted is osv.Convert of raw for each of pkgs merged into one advisory carrying the Affected entries of
// all of them, Complete for every one of pkgs (their stored entries are replaced); ok is false when the record
// names none of them.
func mergeConverted(raw json.RawMessage, pkgs []source.PackageRef) (source.Advisory, bool, error) {
	var (
		out   source.Advisory
		found bool
	)
	for _, pkg := range pkgs {
		a, ok, err := osv.Convert(raw, pkg)
		if err != nil {
			return source.Advisory{}, false, err
		}
		if !ok {
			continue
		}
		if !found {
			out, found = a, true
			continue
		}
		out.Affected = append(out.Affected, a.Affected...)
	}
	if found {
		out.Complete = slices.Clone(pkgs)
	}
	return out, found, nil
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
