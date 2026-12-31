package poll

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/radar/internal/patch"
	"github.com/trick77/radar/internal/registry"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/source/repofile"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
)

// labelVersion is the image config label naming a release's version.
const labelVersion = "org.opencontainers.image.version"

// imageRelease reads the contents of prod's newest release, the image its tag latest points at, when a reported digest
// is another one: the judge then tells a vuln that release no longer has from one still to be fixed. Not the highest
// version tag: ship pushes that before the scan and the signature, latest only once the release is out. A release that
// cannot be read completely leaves the one read before; its digest is asked again with retry only (the slow pass).
// Only then does the registry source hear of it too: a success in every fast pass would end the failure streak of a
// scan or release that is read in the slow one. scans are the product's.
func (p *Poller) imageRelease(ctx context.Context, ps *pass, prod store.Product, rows []store.ReportedImage,
	scans map[string]store.ImageScan, retry bool) error {
	read := false
	for _, sc := range scans {
		read = read || sc.SBOMStatus == scanOK
	}
	if len(rows) == 0 || !read {
		return nil // nothing to compare a release with; the scan tells what is wrong
	}
	st, repository := p.o.Store, rows[0].Repository
	digest, err := p.o.Sources.LatestImage(ctx, repository)
	if err != nil {
		return p.releaseUnread(ctx, ps, repository, retry, err)
	}
	p.loginWorks(repository)
	if retry {
		ps.succeed(SrcRegistry)
	}
	if digest == "" || !slices.ContainsFunc(rows, func(r store.ReportedImage) bool { return r.Digest != digest }) {
		return st.DeleteImageRelease(ctx, prod.ID) // no such tag, or it runs everywhere
	}
	have, ok, err := st.ImageRelease(ctx, prod.ID)
	if err != nil {
		return err
	}
	told := p.releaseTried[prod.ID] == digest
	if ok && have.Digest == digest || told && !retry {
		return nil
	}
	p.releaseTried[prod.ID] = digest
	c, err := p.o.Sources.InspectImage(ctx, repository, digest, ociArch(rows[0].Arch))
	if err != nil {
		return p.releaseUnread(ctx, ps, repository, retry, err)
	}
	version := c.Labels[labelVersion]
	pkgs, err := p.releasePackages(ctx, c)
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case err == nil && !vercmp.Valid(patch.Scheme(prod.Kind), version):
		err = fmt.Errorf("label %s is no version: %q", labelVersion, version)
	}
	if err != nil {
		if !told {
			p.o.Log.Warn("newest release not read", "repository", repository, "digest", digest, logging.Err(err))
		}
		return nil
	}
	delete(p.releaseTried, prod.ID)
	return st.PutImageRelease(ctx, store.ImageRelease{ProductID: prod.ID, Digest: digest, Version: version,
		Packages: pkgs, ReadAt: ps.now})
}

// releasePackages is every package bundled in the image c: those of its SBOM and of package-lock.json at its commit.
func (p *Poller) releasePackages(ctx context.Context, c ImageContent) ([]store.Bundled, error) {
	if c.SBOMErr != nil {
		return nil, c.SBOMErr
	}
	if !c.HasSBOM {
		return nil, errors.New("no SBOM attestation")
	}
	repo, ok := repofile.Repo(c.Labels[labelSource])
	revision := strings.TrimSpace(c.Labels[labelRevision])
	if !ok || revision == "" {
		return nil, fmt.Errorf("labels %s and %s name no commit on GitHub", labelSource, labelRevision)
	}
	npm, _, err := p.o.Sources.NPMPackages(ctx, repo, revision)
	if err != nil {
		return nil, err
	}
	return append(sbomBundled(c, repo), npmBundled(npm)...), nil
}

// releaseUnread notes err, why the registry did not tell a release of repository. With retry it fails the registry
// source, a login it wants included: the scan had it, so it is lost, and nobody else would tell, a digest scanned once
// is not read again. Only the end of ctx is returned.
func (p *Poller) releaseUnread(ctx context.Context, ps *pass, repository string, retry bool, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, ErrNotOwnImage) {
		return nil
	}
	if errors.Is(err, registry.ErrLoginRequired) {
		err = fmt.Errorf("%s: %s", repository, p.loginRefused(err, repository))
	}
	if retry {
		ps.fail(SrcRegistry, err)
	}
	return nil
}

// leftInRelease is the vulns the package pkg still has, or may have, in rel, an own image's newest release: a finding of
// any other vuln on it is closed by deploying rel. upstream says whether the finding's copy is only in programs copied
// from upstream (store.Bundled.Upstream). The image's own repo and upstream fix their copies apart, so a vuln in a copy
// of the other kind does not count when the running version has it there too (others): that is a finding of its own. It
// counts when not: the copy changed its kind, a library shared with an upstream program no longer is or became so.
// known is false when the release has the package under another ecosystem (Debian:12 → Debian:13): the advisories
// stored for the running image say nothing about it.
func leftInRelease(idx recordIndex, rel store.ImageRelease, pkg source.PackageRef, upstream bool,
	others map[string]bool) (left map[string]bool, known bool) {
	left = map[string]bool{}
	kind := func(ecosystem string) string { k, _, _ := strings.Cut(ecosystem, ":"); return k }
	for _, b := range rel.Packages {
		if b.Name != pkg.Name || kind(b.Ecosystem) != kind(pkg.Ecosystem) {
			continue
		}
		if b.Ecosystem != pkg.Ecosystem {
			return nil, false
		}
		same := (b.Upstream != "") == upstream
		for vulnID := range judgeScheme(idx, []source.PackageRef{pkg}, b.Version, true) {
			if same || !others[vulnID] {
				left[vulnID] = true
			}
		}
	}
	return left, true
}
