package inventory

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/radar/internal/agentwire"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/watch"
)

// How long a report counts.
const (
	// GoneAfter is how long an observation absent from reports keeps counting. A day, so a container stopped for a
	// maintenance window keeps its version in use: were it to go, the judge would resolve its findings (dropping
	// their mutes) and the restart would reopen them as new and push again. The price: a removed container's version
	// counts for a day.
	GoneAfter = 24 * time.Hour
	// StaleAfter is how long a host may be silent before the UI flags it; nothing else depends on it.
	StaleAfter = 3 * time.Hour
)

// Report limits. Over a count limit the report is refused whole; an entry with an over-long or missing field is
// skipped (or the field cleared), so one odd entry cannot make every report of a host fail.
const (
	maxContainers    = 2000
	maxPackages      = 20000
	maxString        = 512
	maxCollectErr    = 1000
	maxFailedSockets = 64
	// maxEnvVars and maxEnvString bound a container's version variables; the rest are dropped silently.
	maxEnvVars   = 16
	maxEnvString = watch.MaxVersionEnvLen
)

// sweepEvery is how often Run recomputes the agent running versions, so a silent host drops out without a report and
// a host removed by `radar host rm` (another process, which leaves the recompute to the hub) is noticed, published
// and kicked within a minute. One cheap statement.
const sweepEvery = time.Minute

// Options configures a Service.
type Options struct {
	Store     *store.Store
	Mapper    *Mapper
	Log       *slog.Logger
	Now       func() time.Time // nil = time.Now
	DropAfter time.Duration    // a host silent this long stops feeding running_version
	OnChange  func()           // may be nil
	Kick      func(full bool)  // may be nil (offline: no poller)
	// Resolver looks image digests up at their registry; nil (offline, or none configured) = no digest lookups,
	// stored answers still apply.
	Resolver Resolver
}

// Service stores agent reports mapped to the watchlist and keeps the agent running versions current.
type Service struct {
	o    Options
	wake chan struct{} // asks the digest worker for a pass
}

// New returns a Service with o's nil fields defaulted.
func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	return &Service{o: o, wake: make(chan struct{}, 1)}
}

// InvalidError is a report the hub refuses; the handler answers 400 with its text.
type InvalidError struct{ Msg string }

func (e *InvalidError) Error() string { return e.Msg }

// invalid builds an *InvalidError.
func invalid(format string, args ...any) error {
	return &InvalidError{Msg: fmt.Sprintf(format, args...)}
}

// validate refuses a report of another schema or over a count limit; everything else is mapReport's to clean up.
func validate(rep agentwire.Report) error {
	if rep.Schema != agentwire.Schema {
		return invalid("unsupported schema %d, want %d", rep.Schema, agentwire.Schema)
	}
	if len(rep.Containers) > maxContainers {
		return invalid("more than %d containers", maxContainers)
	}
	if len(rep.Packages) > maxPackages {
		return invalid("more than %d packages", maxPackages)
	}
	return nil
}

// long reports whether any of ss is over maxString bytes.
func long(ss ...string) bool {
	for _, s := range ss {
		if len(s) > maxString {
			return true
		}
	}
	return false
}

// isControl reports whether r is an ASCII control character.
func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

// containerFault is why a container is skipped; "" when it is kept.
func containerFault(i int, c agentwire.Container) string {
	switch {
	case c.Socket == "" || c.Name == "":
		return fmt.Sprintf("container %d: empty socket or name", i)
	case c.Runtime != "docker" && c.Runtime != "podman":
		return fmt.Sprintf("container %d: runtime is not docker or podman", i)
	case long(c.Socket, c.Name, c.Image, c.ImageID):
		return fmt.Sprintf("container %d: a field is longer than %d bytes", i, maxString)
	}
	return ""
}

// packageFault is why a package is skipped; "" when it is kept.
func packageFault(i int, p agentwire.Package) string {
	switch {
	case p.Ecosystem == "" || p.Name == "" || p.Version == "":
		return fmt.Sprintf("package %d: empty ecosystem, name or version", i)
	case long(p.Ecosystem, p.Name, p.Version):
		return fmt.Sprintf("package %d: a field is longer than %d bytes", i, maxString)
	}
	return ""
}

// shortOnly is ss without the entries over maxString bytes and the empty ones, at most limit of them (0 = no limit).
func shortOnly(ss []string, limit int) []string {
	var out []string
	for _, s := range ss {
		if limit > 0 && len(out) == limit {
			break
		}
		if s != "" && !long(s) {
			out = append(out, s)
		}
	}
	return out
}

// versionEnv is the reported image variables an image may take its version from: entries whose name does not match
// watch.VersionEnvPattern, or whose name or value is empty or over maxEnvString bytes, are dropped; of the rest the
// first maxEnvVars by name are kept. nil when none is left. Never a reason to skip the container.
func versionEnv(in map[string]string) map[string]string {
	keys := make([]string, 0, len(in))
	for k, v := range in {
		if len(k) > maxEnvString || !watch.VersionEnvPattern.MatchString(k) || v == "" || len(v) > maxEnvString {
			continue
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil
	}
	slices.Sort(keys)
	keys = keys[:min(len(keys), maxEnvVars)]
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		out[k] = in[k]
	}
	return out
}

// keptEnv is the stored variables of a container reported without any, while its image id is the stored one: an
// image's configuration cannot change under the same id, and the agent omits the field when the image inspect failed
// (an old agent never sends it), so the absence says nothing. nil once the image id changed or is unknown.
func keptEnv(prev store.HostImage, imageID string) map[string]string {
	if imageID == "" || prev.ImageID != imageID {
		return nil
	}
	return prev.VersionEnv
}

// storedImages is the host's stored images by (socket, container).
func (s *Service) storedImages(ctx context.Context, hostID int64) (map[[2]string]store.HostImage, error) {
	ims, err := s.o.Store.HostImages(ctx, hostID)
	if err != nil {
		return nil, err
	}
	out := make(map[[2]string]store.HostImage, len(ims))
	for _, im := range ims {
		out[[2]string{im.Socket, im.Container}] = im
	}
	return out, nil
}

// skipped counts the entries mapReport left out and keeps the first reason.
type skipped struct {
	n     int
	first string
}

func (sk *skipped) add(reason string) {
	if sk.n == 0 {
		sk.first = reason
	}
	sk.n++
}

// collectError is the agent's errors (each cut to maxString), joined, with the skip note appended; at most
// maxCollectErr bytes, the note kept whole.
func collectError(errs []string, sk skipped) string {
	cutErrs := make([]string, len(errs))
	for i, e := range errs {
		cutErrs[i] = cut(e, maxString)
	}
	text := strings.Join(cutErrs, "; ")
	if sk.n == 0 {
		return cut(text, maxCollectErr)
	}
	note := cut(fmt.Sprintf("%d entries skipped by the hub: %s", sk.n, sk.first), maxCollectErr)
	if text == "" {
		return note
	}
	room := maxCollectErr - len(note) - len("; ")
	if room <= 0 {
		return note
	}
	return cut(text, room) + "; " + note
}

// repoDigest is the "sha256:…" part of the repo digest ("repo@sha256:…") at index i, of the first one when i is
// -1; "" when there is none.
func repoDigest(digests []string, i int) string {
	if i < 0 {
		i = 0
	}
	if i >= len(digests) {
		return ""
	}
	d := digests[i]
	if i := strings.LastIndex(d, "@"); i >= 0 {
		d = d[i+1:]
	}
	if !strings.HasPrefix(d, "sha256:") {
		return ""
	}
	return d
}

// cut shortens s to at most n bytes without splitting a UTF-8 sequence.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// mapReport turns a report validate passed into the stored shape. Odd entries are skipped and over-long optional
// fields cleared (both noted in CollectError), over-long host fields cut; a repeated container or package keeps its
// first entry. stored holds the host's stored images by (socket, container): a container reported without version
// variables keeps the stored ones while its image id is unchanged (see keptEnv). own holds the image product of every
// image assigned to one, by index in Images; ensureOwn makes sure their rows exist.
func (s *Service) mapReport(rep agentwire.Report, stored map[[2]string]store.HostImage) (store.HostReport,
	map[int]store.ImageProduct) {
	var own map[int]store.ImageProduct
	out := store.HostReport{
		AgentVersion: cut(rep.AgentVersion, maxString), ReportedName: cut(rep.Host.Hostname, maxString),
		OSID: cut(rep.Host.OSID, maxString), OSVersion: cut(rep.Host.OSVersion, maxString),
		Arch:      cut(rep.Host.Arch, maxString),
		HasImages: rep.Containers != nil, HasPackages: rep.Packages != nil,
		KeepSockets: shortOnly(rep.FailedSockets, maxFailedSockets),
	}
	var sk skipped
	seenC := map[[2]string]bool{}
	for i, c := range rep.Containers {
		if f := containerFault(i, c); f != "" {
			sk.add(f)
			continue
		}
		key := [2]string{c.Socket, c.Name}
		if seenC[key] {
			continue
		}
		seenC[key] = true
		if long(c.VersionLabel) {
			c.VersionLabel = ""
		}
		if long(c.ComposeProject) || strings.ContainsFunc(c.ComposeProject, isControl) {
			c.ComposeProject = ""
		}
		c.RepoDigests = shortOnly(c.RepoDigests, 0)
		env := versionEnv(c.VersionEnv)
		if len(c.VersionEnv) == 0 {
			env = keptEnv(stored[key], c.ImageID)
		}
		// The stored digest is the one of the repo digest that gave the product (for an assigned image reference the
		// one of its own repository, the digest its registry knows), else the first.
		a, matched := s.o.Mapper.ImageDigest(c.Image, c.RepoDigests, c.VersionLabel, env)
		if repo, ok := assignedRepository(c.Image, c.RepoDigests, matched); ok {
			if p, ok := s.o.Mapper.ownOf(repo, a); ok {
				if own == nil {
					own = map[int]store.ImageProduct{}
				}
				own[len(out.Images)] = p
			}
		}
		if ref, ok := ParseRef(c.Image); ok && a.ProductID != "" {
			matched = ownDigest(c.RepoDigests, ref.Repository())
		}
		out.Images = append(out.Images, store.HostImage{Socket: c.Socket, Container: c.Name, Runtime: c.Runtime,
			Image: c.Image, Digest: repoDigest(c.RepoDigests, matched), ImageID: c.ImageID, VersionLabel: c.VersionLabel,
			ComposeProject: c.ComposeProject,
			ProductID:      a.ProductID, Version: a.Version, VersionEnv: env, VersionSource: a.Source,
			Extra: extra(s.o.Mapper.Also(c.Image, c.RepoDigests, c.VersionLabel, env))})
	}
	seenP := map[[2]string]bool{}
	for i, p := range rep.Packages {
		if f := packageFault(i, p); f != "" {
			sk.add(f)
			continue
		}
		key := [2]string{p.Ecosystem, p.Name}
		if seenP[key] {
			continue
		}
		seenP[key] = true
		out.Packages = append(out.Packages, store.HostPackage{Ecosystem: p.Ecosystem, Name: p.Name,
			Version: p.Version, ProductID: s.packageProduct(p.Ecosystem, p.Name, p.Version)})
	}
	out.CollectError = collectError(rep.Errors, sk)
	return out, own
}

// assignedRepository is the repository that gave an image its product: its reference's, for a bare image id that
// of the repo digest at matched (ImageDigest); false when there is none.
func assignedRepository(image string, repoDigests []string, matched int) (string, bool) {
	if repo, ok := imageRepository(image); ok {
		return repo, true
	}
	if matched < 0 || matched >= len(repoDigests) {
		return "", false
	}
	return imageRepository(repoDigests[matched])
}

// ensureOwn makes sure p's product row exists, once per id in done (which records the outcome); false when the id is
// taken by a watchlist product or by an image product of another image, which leaves the image unassigned.
func (s *Service) ensureOwn(ctx context.Context, done map[string]bool, p store.ImageProduct) (bool, error) {
	if ok, seen := done[p.ID]; seen {
		return ok, nil
	}
	created, err := s.o.Store.UpsertImageProduct(ctx, p, s.o.Now())
	switch {
	case errors.Is(err, store.ErrProductTaken):
		s.o.Log.Warn("own image left unassigned: product id taken", "image", p.Image, "product", p.ID)
		done[p.ID] = false
		return false, nil
	case err != nil:
		return false, err
	}
	if created {
		s.o.Log.Info("image product created", "image", p.Image, "product", p.ID)
	}
	done[p.ID] = true
	return true, nil
}

// ensureOwnImages makes sure the image products of images exist (own as mapReport gives it) and unassigns the images
// whose product id is taken.
func (s *Service) ensureOwnImages(ctx context.Context, images []store.HostImage, own map[int]store.ImageProduct) error {
	done := map[string]bool{}
	for _, i := range slices.Sorted(maps.Keys(own)) {
		ok, err := s.ensureOwn(ctx, done, own[i])
		if err != nil {
			return err
		}
		if !ok {
			images[i].ProductID, images[i].Version, images[i].VersionSource, images[i].Extra = "", "", "", nil
		}
	}
	return nil
}

// extra is the stored shape of an image's secondary assignments (Mapper.Also); nil when none.
func extra(as []Assignment) []store.HostImageProduct {
	if len(as) == 0 {
		return nil
	}
	out := make([]store.HostImageProduct, len(as))
	for i, a := range as {
		out[i] = store.HostImageProduct{ProductID: a.ProductID, Version: a.Version, VersionSource: a.Source}
	}
	return out
}

// sameExtra reports whether two secondary sets are equal, whatever their order.
func sameExtra(a, b []store.HostImageProduct) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// packageProduct is the product a package belongs to; "" also when its version is not valid for the ecosystem, as
// host_package has no "version unknown" state and such a version must never reach running_version.
func (s *Service) packageProduct(ecosystem, name, version string) string {
	a := s.o.Mapper.Package(ecosystem, name, version)
	if a.Version == "" {
		return ""
	}
	return a.ProductID
}

// firstVersion reports whether a product the report assigns a version to has no running version yet.
func (s *Service) firstVersion(ctx context.Context, r store.HostReport) (bool, error) {
	checked := map[string]bool{}
	check := func(productID, version string) (bool, error) {
		if productID == "" || version == "" || checked[productID] {
			return false, nil
		}
		checked[productID] = true
		rvs, err := s.o.Store.Running(ctx, productID)
		return len(rvs) == 0, err
	}
	for _, im := range r.Images {
		if first, err := check(im.ProductID, im.Version); first || err != nil {
			return first, err
		}
		for _, x := range im.Extra {
			if first, err := check(x.ProductID, x.Version); first || err != nil {
				return first, err
			}
		}
	}
	for _, p := range r.Packages {
		if first, err := check(p.ProductID, p.Version); first || err != nil {
			return first, err
		}
	}
	return false, nil
}

// Ingest validates rep, maps it to the watchlist and stores it as host h's latest report.
func (s *Service) Ingest(ctx context.Context, h store.Host, rep agentwire.Report) error {
	if err := validate(rep); err != nil {
		return err
	}
	var stored map[[2]string]store.HostImage
	if rep.Containers != nil {
		var err error
		if stored, err = s.storedImages(ctx, h.ID); err != nil {
			return err
		}
	}
	r, own := s.mapReport(rep, stored)
	if err := s.ensureOwnImages(ctx, r.Images, own); err != nil {
		return err
	}
	if err := s.applyDigestVersions(ctx, r.Images); err != nil {
		return err
	}
	full, err := s.firstVersion(ctx, r)
	if err != nil {
		return err
	}
	now := s.o.Now()
	changed, err := s.o.Store.PutHostReport(ctx, h.ID, r, now, now.Add(-GoneAfter), now.Add(-s.o.DropAfter))
	if err != nil {
		return err
	}
	s.notify(changed, full)
	s.wakeResolver()
	return nil
}

// notify tells the UI that host data changed and, when versions changed, kicks the poller.
func (s *Service) notify(versionsChanged, full bool) {
	if s.o.OnChange != nil {
		s.o.OnChange()
	}
	if versionsChanged && s.o.Kick != nil {
		s.o.Kick(full)
	}
}

// Remap re-runs the mapper over every stored image and package and stores the assignments that changed. It runs at
// start, after the watchlist sync, as the watchlist may have changed while the hub was down.
func (s *Service) Remap(ctx context.Context) error {
	images, err := s.o.Store.HostImages(ctx, 0)
	if err != nil {
		return err
	}
	pkgs, err := s.o.Store.HostPackages(ctx, 0)
	if err != nil {
		return err
	}
	var (
		reImages []store.HostImage
		rePkgs   []store.HostPackage
		full     bool
		checked  = map[string]bool{}
		own      = map[string]bool{}
	)
	first := func(productID, version string) error {
		if full || productID == "" || version == "" || checked[productID] {
			return nil
		}
		checked[productID] = true
		rvs, err := s.o.Store.Running(ctx, productID)
		full = len(rvs) == 0
		return err
	}
	for _, im := range images {
		// A bare image id took its repository from the repo digests, which are not stored: the next report remaps it.
		if _, ok := ParseRef(im.Image); !ok {
			continue
		}
		a := s.o.Mapper.Image(im.Image, nil, im.VersionLabel, im.VersionEnv)
		if repo, _ := imageRepository(im.Image); repo != "" {
			if p, ok := s.o.Mapper.ownOf(repo, a); ok {
				ok, err := s.ensureOwn(ctx, own, p)
				if err != nil {
					return err
				}
				if !ok {
					a = Assignment{}
				}
			}
		}
		if a.ProductID != "" && a.Version == "" {
			next := im
			next.ProductID, next.Version = a.ProductID, ""
			v, err := s.digestVersion(ctx, next)
			if err != nil {
				return err
			}
			if v != "" {
				a.Version, a.Source = v, SourceDigest
			}
		}
		also := extra(s.o.Mapper.Also(im.Image, nil, im.VersionLabel, im.VersionEnv))
		if a.ProductID == im.ProductID && a.Version == im.Version && a.Source == im.VersionSource &&
			sameExtra(also, im.Extra) {
			continue
		}
		im.ProductID, im.Version, im.VersionSource, im.Extra = a.ProductID, a.Version, a.Source, also
		reImages = append(reImages, im)
		if err := first(a.ProductID, a.Version); err != nil {
			return err
		}
		for _, x := range also {
			if err := first(x.ProductID, x.Version); err != nil {
				return err
			}
		}
	}
	for _, p := range pkgs {
		id := s.packageProduct(p.Ecosystem, p.Name, p.Version)
		if id == p.ProductID {
			continue
		}
		p.ProductID = id
		rePkgs = append(rePkgs, p)
		if err := first(id, p.Version); err != nil {
			return err
		}
	}
	if len(reImages) == 0 && len(rePkgs) == 0 {
		return nil
	}
	now := s.o.Now()
	changed, err := s.o.Store.Reassign(ctx, reImages, rePkgs, now, now.Add(-s.o.DropAfter))
	if err != nil {
		return err
	}
	s.o.Log.Info("inventory remapped", "images", len(reImages), "packages", len(rePkgs))
	s.notify(changed, full)
	return nil
}

// Run recomputes the agent running versions at once (covering a host removed while the hub was down) and then
// every sweepEvery until ctx ends, so a silent or removed host drops out without depending on reports arriving.
// With a Resolver it also runs the digest worker, woken by every sweep and accepted report, and waits for it to end.
// Errors are logged; Run returns nil when ctx ends.
func (s *Service) Run(ctx context.Context) error {
	var worker sync.WaitGroup
	defer worker.Wait()
	if s.o.Resolver != nil {
		worker.Go(func() { s.runResolver(ctx) })
	}
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	for {
		s.sweep(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// sweep recomputes the agent running versions once, deletes the registry answers no image needs any more and wakes
// the digest worker.
func (s *Service) sweep(ctx context.Context) {
	defer s.wakeResolver()
	if _, err := s.o.Store.DeleteOrphanImageVersions(ctx); err != nil && ctx.Err() == nil {
		s.o.Log.Error("delete orphan image versions", logging.Err(err))
	}
	now := s.o.Now()
	changed, err := s.o.Store.RecomputeAgentRunning(ctx, now, now.Add(-s.o.DropAfter))
	if err != nil {
		if ctx.Err() == nil {
			s.o.Log.Error("recompute agent versions", logging.Err(err))
		}
		return
	}
	if changed {
		s.notify(true, false)
	}
}
