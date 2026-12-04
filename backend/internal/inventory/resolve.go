package inventory

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/radar/internal/store"
)

// Digest resolution: an image assigned to a product whose tag, label and variable give no version (":latest") takes
// the version of the registry tag carrying its repo digest.
const (
	// resolveRetry is how long a miss (no tag had the digest, or the registry failed) stands before it is asked again.
	// A hit is kept for good: a digest never changes its content.
	resolveRetry = 6 * time.Hour
	// resolveContinue is how long a miss with older versions left to ask waits before the search goes on with them.
	resolveContinue = 15 * time.Minute
	// resolveMaxSearched caps the versions asked about one digest; a search that reaches it counts as exhausted.
	resolveMaxSearched = 200
	// resolvePerPass caps the registry lookups of one pass; the next wake-up takes the rest.
	resolvePerPass = 20
	// resolveTimeout bounds one lookup: a registry paging through thousands of tags must not hold the worker.
	resolveTimeout = 60 * time.Second
)

// Resolver finds the version whose tag carries an image digest; *registry.Client is one. valid reads a tag as a
// version of the product, less orders two versions. The versions are asked newest first, skip of them passed over;
// version is "" when none of those asked has the digest, next the skip that continues with older ones (0 when none
// remain or a version was found).
type Resolver interface {
	Resolve(ctx context.Context, repository, digest string, skip int, valid func(tag string) (string, bool),
		less func(a, b string) bool) (version string, next int, err error)
}

// pendingDigest is one registry lookup the worker owes; skip is how many of the newest versions were asked already.
type pendingDigest struct {
	repository, digest, productID string
	skip                          int
}

// imageRepository is the normalised repository of a stored image reference; false for a bare image id, whose
// repository came from a repo digest the store does not keep.
func imageRepository(image string) (string, bool) {
	ref, ok := ParseRef(image)
	if !ok {
		return "", false
	}
	return ref.Repository(), true
}

// ownDigest is the index of the repo digest naming repository, -1 when none does.
func ownDigest(repoDigests []string, repository string) int {
	for i, d := range repoDigests {
		if ref, ok := ParseRef(d); ok && ref.Repository() == repository {
			return i
		}
	}
	return -1
}

// awaitsDigest reports whether an image's version can only come from its digest: assigned, no version from variable,
// tag or label, and a repo digest to ask about.
func awaitsDigest(im store.HostImage) bool {
	return im.ProductID != "" && im.Version == "" && im.Digest != ""
}

// digestVersion is the stored registry answer for an image awaiting its digest's version under its product, "" when
// there is none yet, it was a miss, or it no longer passes the product's tag rule (its majors changed since).
func (s *Service) digestVersion(ctx context.Context, im store.HostImage) (string, error) {
	if !awaitsDigest(im) {
		return "", nil
	}
	repo, ok := imageRepository(im.Image)
	if !ok {
		return "", nil
	}
	iv, found, err := s.o.Store.ImageVersionOf(ctx, repo, im.Digest, im.ProductID)
	if err != nil || !found || !s.validHit(iv) {
		return "", err
	}
	return iv.Version, nil
}

// validHit reports whether iv is a hit that still passes its product's tag rule, unchanged by it. The rule can change
// under a stored answer (the watchlist's majors for that product id); an answer failing it counts as never given.
func (s *Service) validHit(iv store.ImageVersion) bool {
	if iv.Version == "" {
		return false
	}
	valid, _, ok := s.o.Mapper.TagRule(iv.ProductID)
	if !ok {
		return false
	}
	v, ok := valid(iv.Version)
	return ok && v == iv.Version
}

// applyDigestVersions gives every image awaiting its digest's version the stored answer, when there is one.
func (s *Service) applyDigestVersions(ctx context.Context, images []store.HostImage) error {
	for i := range images {
		v, err := s.digestVersion(ctx, images[i])
		if err != nil {
			return err
		}
		if v != "" {
			images[i].Version, images[i].VersionSource = v, SourceDigest
		}
	}
	return nil
}

// wakeResolver asks the worker for a pass; a pass already asked for covers this one.
func (s *Service) wakeResolver() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// runResolver runs a pass on every wake-up until ctx ends. Lookups are sequential and never part of a report
// request.
func (s *Service) runResolver(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
			s.resolvePass(ctx)
		}
	}
}

// resolvePass asks the registry about up to resolvePerPass pending digests, one at a time. Errors are logged.
func (s *Service) resolvePass(ctx context.Context) {
	if s.o.Resolver == nil {
		return
	}
	pending, err := s.pendingDigests(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.o.Log.Error("pending image digests", logging.Err(err))
		}
		return
	}
	for _, p := range pending[:min(len(pending), resolvePerPass)] {
		if ctx.Err() != nil {
			return
		}
		if err := s.resolveOne(ctx, p); err != nil && ctx.Err() == nil {
			s.o.Log.Error("store image version", "repository", p.repository, logging.Err(err))
		}
	}
}

// pendingDigests is the distinct (repository, digest, product) of the stored images awaiting their digest's version
// that are due, sorted: never asked for that product (a stored hit failing the product's rule counts as never
// asked); a miss with older versions left, after resolveContinue (the search goes on where it stopped); a miss whose
// search was exhausted, after resolveRetry (from the newest version on).
func (s *Service) pendingDigests(ctx context.Context) ([]pendingDigest, error) {
	images, err := s.o.Store.HostImages(ctx, 0)
	if err != nil {
		return nil, err
	}
	ivs, err := s.o.Store.ImageVersions(ctx)
	if err != nil {
		return nil, err
	}
	answered := make(map[[3]string]store.ImageVersion, len(ivs))
	for _, iv := range ivs {
		answered[[3]string{iv.Repository, iv.Digest, iv.ProductID}] = iv
	}
	now := s.o.Now()
	seen := map[pendingDigest]bool{}
	var out []pendingDigest
	for _, im := range images {
		if !awaitsDigest(im) {
			continue
		}
		repo, ok := imageRepository(im.Image)
		if !ok {
			continue
		}
		if _, _, ok := s.o.Mapper.TagRule(im.ProductID); !ok {
			continue
		}
		skip := 0
		if iv, ok := answered[[3]string{repo, im.Digest, im.ProductID}]; ok {
			switch {
			case iv.Version != "":
				if s.validHit(iv) {
					continue
				}
			case iv.Searched > 0:
				if now.Sub(iv.CheckedAt) < resolveContinue {
					continue
				}
				skip = iv.Searched
			case now.Sub(iv.CheckedAt) < resolveRetry:
				continue
			}
		}
		p := pendingDigest{repository: repo, digest: im.Digest, productID: im.ProductID, skip: skip}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b pendingDigest) int {
		return cmp.Or(cmp.Compare(a.repository, b.repository), cmp.Compare(a.digest, b.digest),
			cmp.Compare(a.productID, b.productID))
	})
	return out, nil
}

// resolveOne asks the registry about one digest for p's product, from p.skip on, and stores the answer, replacing
// that product's stored one. A miss with older versions left records how far the search got (searched), so it goes
// on after resolveContinue; one that ran out of versions or reached resolveMaxSearched starts over after
// resolveRetry. A failed lookup is logged and stored as a miss that keeps the progress it had: asked again after
// resolveContinue when the search had progress, after resolveRetry when it had none, never on every pass. A hit goes
// to every image of that repository, digest and product still without a version, and the running versions follow.
func (s *Service) resolveOne(ctx context.Context, p pendingDigest) error {
	valid, less, ok := s.o.Mapper.TagRule(p.productID)
	if !ok {
		return nil
	}
	rctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	version, next, err := s.o.Resolver.Resolve(rctx, p.repository, p.digest, p.skip, valid, less)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err() // shutting down: no answer to store
		}
		host, _, _ := strings.Cut(p.repository, "/")
		s.o.Log.Warn("registry lookup failed", "registry", host, "repository", p.repository, logging.Err(err))
		// No answer (a truncated tag list, a rate limit): the search keeps its progress and is asked again later,
		// from where it stood; it is neither exhausted nor started over.
		version, next = "", p.skip
	}
	if version != "" {
		next = 0
		if v, ok := valid(version); !ok || v != version {
			version = "" // the resolver must answer with a version valid gave it
		}
	}
	searched := 0
	if version == "" && next >= p.skip && next > 0 && next < resolveMaxSearched {
		searched = next
	}
	now := s.o.Now()
	iv := store.ImageVersion{Repository: p.repository, Digest: p.digest, ProductID: p.productID, Version: version,
		Searched: searched, CheckedAt: now}
	var hits []store.HostImage
	full := false
	if version != "" {
		if hits, err = s.digestImages(ctx, p, version); err != nil {
			return err
		}
		if len(hits) > 0 {
			rvs, err := s.o.Store.Running(ctx, p.productID)
			if err != nil {
				return err
			}
			full = len(rvs) == 0
		}
	}
	changed, err := s.o.Store.PutImageVersion(ctx, iv, hits, now, now.Add(-s.o.DropAfter))
	if err != nil {
		return err
	}
	if len(hits) > 0 {
		s.o.Log.Info("image version from registry", "repository", p.repository, "version", version,
			"containers", len(hits))
		s.notify(changed, full)
	}
	return nil
}

// digestImages is the stored images of p awaiting their digest's version, each given version.
func (s *Service) digestImages(ctx context.Context, p pendingDigest, version string) ([]store.HostImage, error) {
	images, err := s.o.Store.HostImages(ctx, 0)
	if err != nil {
		return nil, err
	}
	var out []store.HostImage
	for _, im := range images {
		if !awaitsDigest(im) || im.ProductID != p.productID || im.Digest != p.digest {
			continue
		}
		if repo, ok := imageRepository(im.Image); !ok || repo != p.repository {
			continue
		}
		im.Version, im.VersionSource = version, SourceDigest
		out = append(out, im)
	}
	return out, nil
}
