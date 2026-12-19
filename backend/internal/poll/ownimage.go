package poll

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/radar/internal/sbom"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/source/osv"
	"github.com/trick77/radar/internal/source/repofile"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
)

// States of an image_scan part.
const (
	scanOK      = "ok"
	scanMissing = "missing" // sbom: the image carries no SBOM attestation
	scanNone    = "none"    // npm: ship.yaml names no ui
	scanError   = "error"
)

// The image config labels a scan reads.
const (
	labelSource   = "org.opencontainers.image.source"
	labelRevision = "org.opencontainers.image.revision"
)

// maxReason caps the error text stored with a failed part, in runes.
const maxReason = 300

// ownImages scans the reported digests of every own-image product (scanImage), prunes the scans and bundled
// component versions of digests and versions no host reports any more, fetches the bundled advisories (every fast
// pass; in a slow pass only when a scan changed the content) and records per product whether its scan is complete
// (imageOK). retry is the slow pass: parts that failed are read again.
func (p *Poller) ownImages(ctx context.Context, ps *pass, retry bool) error {
	st := p.o.Store
	prods, err := st.Products(ctx)
	if err != nil {
		return err
	}
	var images []store.Product
	for _, prod := range prods {
		if prod.Kind == store.KindImage {
			images = append(images, prod)
		}
	}
	if len(images) == 0 {
		return nil
	}
	reported, err := st.ReportedOwnImages(ctx)
	if err != nil {
		return err
	}
	byProduct := map[string][]store.ReportedImage{}
	for _, r := range reported {
		byProduct[r.ProductID] = append(byProduct[r.ProductID], r)
	}
	content := false
	scans := map[string]map[string]store.ImageScan{}
	for _, prod := range images {
		got, changed, err := p.scanProduct(ctx, ps, prod, byProduct[prod.ID], retry)
		if err != nil {
			return err
		}
		scans[prod.ID] = got
		content = content || changed
	}
	if content {
		ps.changed = true
	}
	if !retry || content {
		if p.bundledOK, err = p.ingestBundled(ctx, ps, images); err != nil {
			return err
		}
	}
	for _, prod := range images {
		p.imageOK[prod.ID] = p.bundledOK && scanned(byProduct[prod.ID], scans[prod.ID])
		p.noteIngest(prod)
	}
	return nil
}

// scanProduct scans the reported digests of one own-image product that have a version and returns its scans by
// digest afterwards. With digests reported, the scans of other digests and the bundled component versions of
// versions none of them carries go; a product no host reports right now keeps its state.
func (p *Poller) scanProduct(ctx context.Context, ps *pass, prod store.Product, rows []store.ReportedImage,
	retry bool) (map[string]store.ImageScan, bool, error) {
	st := p.o.Store
	stored, err := st.ImageScans(ctx, prod.ID)
	if err != nil {
		return nil, false, err
	}
	have := make(map[string]store.ImageScan, len(stored))
	for _, sc := range stored {
		have[sc.Digest] = sc
	}
	changed := false
	for _, r := range rows {
		if r.Version == "" {
			continue // the version is not known yet: nothing to file the content under
		}
		var prev *store.ImageScan
		if sc, ok := have[r.Digest]; ok {
			prev = &sc
		}
		sc, c, err := p.scanImage(ctx, ps, r, prev, retry)
		if err != nil {
			return nil, false, err
		}
		have[r.Digest] = sc
		changed = changed || c
	}
	if len(rows) == 0 {
		return have, changed, nil
	}
	var digests, versions []string
	for _, r := range rows {
		digests = append(digests, r.Digest)
		if r.Version != "" {
			versions = append(versions, r.Version)
		}
	}
	for d := range have {
		if !slices.Contains(digests, d) {
			delete(have, d)
			changed = true
		}
	}
	if err := st.PruneImageScans(ctx, prod.ID, digests); err != nil {
		return nil, false, err
	}
	cvs, err := st.ComponentVersions(ctx, prod.ID)
	if err != nil {
		return nil, false, err
	}
	if slices.ContainsFunc(cvs, func(cv store.ComponentVersion) bool { return !slices.Contains(versions, cv.Running) }) {
		if err := st.PruneBundled(ctx, prod.ID, versions); err != nil {
			return nil, false, err
		}
		changed = true
	}
	return have, changed, nil
}

// due reports whether a part in state status is read in this pass: never tried, or failed and retry.
func due(status string, retry bool) bool {
	switch status {
	case "":
		return true
	case scanMissing, scanError:
		return retry
	}
	return false
}

// scanImage reads the parts of one reported digest that are due: both when it has no scan or its version changed,
// else in the slow pass the failed ones. The SBOM part reads the image config too (labels: repo, revision); the npm
// part reads package-lock.json at the revision. A part that fails leaves the components stored by the other part
// and by an earlier read alone. changed is true when components or the scan's state changed.
func (p *Poller) scanImage(ctx context.Context, ps *pass, r store.ReportedImage, prev *store.ImageScan,
	retry bool) (sc store.ImageScan, changed bool, err error) {
	st := p.o.Store
	sc = store.ImageScan{ProductID: r.ProductID, Digest: r.Digest, Version: r.Version}
	readSBOM, readNPM := true, true
	if prev != nil && prev.Version == r.Version {
		sc = *prev
		readSBOM, readNPM = due(sc.SBOMStatus, retry), due(sc.NPMStatus, retry)
	}
	if !readSBOM && !readNPM {
		return sc, false, nil
	}
	now := ps.now
	repoReason := "no GitHub repo in label " + labelSource
	if readSBOM {
		sc.SBOMAt = &now
		c, err := p.o.Sources.InspectImage(ctx, r.Repository, r.Digest, ociArch(r.Arch))
		switch {
		case err != nil && ctx.Err() != nil:
			return sc, false, ctx.Err()
		case err != nil:
			if !errors.Is(err, ErrNotOwnImage) {
				ps.fail(SrcRegistry, err)
			}
			sc.SBOMStatus, sc.SBOMError = scanError, reason(err)
			if readNPM { // an npm part read before keeps its state
				sc.NPMStatus, sc.NPMAt, sc.NPMError = scanError, &now, "image config unreadable"
				readNPM = false
			}
		default:
			ps.succeed(SrcRegistry)
			sc.Repo, sc.Revision = "", strings.TrimSpace(c.Labels[labelRevision])
			if label := c.Labels[labelSource]; label != "" {
				repoReason = "label " + labelSource + " is no GitHub repo: " + label
			}
			if repo, ok := repofile.Repo(c.Labels[labelSource]); ok {
				sc.Repo = repo
				if err := st.SetProductRepo(ctx, r.ProductID, repo); err != nil {
					return sc, false, err
				}
			}
			switch {
			case c.SBOMErr != nil:
				sc.SBOMStatus, sc.SBOMError = scanError, reason(c.SBOMErr)
			case !c.HasSBOM:
				sc.SBOMStatus, sc.SBOMError = scanMissing, ""
			default:
				if err := st.SetBundled(ctx, r.ProductID, r.Version, store.PartSBOM, sbomBundled(c.Packages)); err != nil {
					return sc, false, err
				}
				sc.SBOMStatus, sc.SBOMError, changed = scanOK, "", true
			}
		}
	}
	if readNPM {
		sc.NPMAt = &now
		switch {
		case sc.Repo == "":
			sc.NPMStatus, sc.NPMError = scanError, reason(errors.New(repoReason))
		case sc.Revision == "":
			sc.NPMStatus, sc.NPMError = scanError, "no label "+labelRevision
		default:
			pkgs, hasUI, err := p.o.Sources.NPMPackages(ctx, sc.Repo, sc.Revision)
			switch {
			case err != nil && ctx.Err() != nil:
				return sc, false, ctx.Err()
			case err != nil:
				sc.NPMStatus, sc.NPMError = scanError, reason(err)
			case !hasUI:
				if err := st.SetBundled(ctx, r.ProductID, r.Version, store.PartNPM, nil); err != nil {
					return sc, false, err
				}
				sc.NPMStatus, sc.NPMError, changed = scanNone, "", true
			default:
				if err := st.SetBundled(ctx, r.ProductID, r.Version, store.PartNPM, npmBundled(pkgs)); err != nil {
					return sc, false, err
				}
				sc.NPMStatus, sc.NPMError, changed = scanOK, "", true
			}
		}
	}
	if err := st.PutImageScan(ctx, sc); err != nil {
		return sc, false, err
	}
	if prev == nil || stateDiffers(*prev, sc) {
		changed = true
	}
	return sc, changed, nil
}

// stateDiffers reports whether two scans differ in anything but the times of their attempts.
func stateDiffers(a, b store.ImageScan) bool {
	a.SBOMAt, a.NPMAt, b.SBOMAt, b.NPMAt = nil, nil, nil, nil
	return a != b
}

// scanned reports whether every reported digest with a version has a scan of that version with both parts in a
// state, and there is one at least.
func scanned(rows []store.ReportedImage, scans map[string]store.ImageScan) bool {
	n := 0
	for _, r := range rows {
		if r.Version == "" {
			continue
		}
		sc, ok := scans[r.Digest]
		if !ok || sc.Version != r.Version || sc.SBOMStatus == "" || sc.NPMStatus == "" {
			return false
		}
		n++
	}
	return n > 0
}

// reason is err's text on one line, at most maxReason runes.
func reason(err error) string {
	s := strings.Join(strings.Fields(err.Error()), " ")
	if r := []rune(s); len(r) > maxReason {
		s = string(r[:maxReason-1]) + "…"
	}
	return s
}

// ociArch maps a host's reported architecture to its OCI platform name; "" stays "" (Inspect takes amd64).
func ociArch(arch string) string {
	a := strings.ToLower(strings.TrimSpace(arch))
	switch a {
	case "x86_64", "x86-64", "x64":
		return "amd64"
	case "aarch64", "armv8", "armv8l":
		return "arm64"
	case "armv7l", "armv7", "armv6l", "armhf":
		return "arm"
	case "i386", "i486", "i586", "i686", "x86":
		return "386"
	}
	return a
}

// sbomBundled maps an SBOM's packages to bundled components: a Go module (or "stdlib") by its path, a Debian source
// package as "deb:<name>". A name listed at several versions (two binaries built with different module versions)
// keeps its lowest: a component has one version per running version.
func sbomBundled(pkgs []sbom.Package) []store.Bundled {
	var out []store.Bundled
	at := map[string]int{}
	for _, pk := range pkgs {
		var comp string
		switch {
		case pk.Ecosystem == "Go":
			comp = pk.Name
		case strings.HasPrefix(pk.Ecosystem, "Debian:"):
			comp = "deb:" + pk.Name
		default:
			continue
		}
		b := store.Bundled{Component: comp, Ecosystem: pk.Ecosystem, Name: pk.Name, Version: pk.Version}
		i, seen := at[comp]
		if !seen {
			at[comp] = len(out)
			out = append(out, b)
			continue
		}
		if cur := out[i]; cur.Ecosystem == b.Ecosystem && bundledLower(b.Ecosystem, b.Version, cur.Version) {
			out[i] = b
		}
	}
	return out
}

// bundledLower reports whether version a sorts below b under ecosystem's bundled scheme; an unparsable one sorts
// above every parsable one, two unparsable ones by text.
func bundledLower(ecosystem, a, b string) bool {
	sc, ok := vercmp.ForBundled(ecosystem)
	if !ok {
		return a < b
	}
	va, vb := vercmp.Valid(sc, a), vercmp.Valid(sc, b)
	switch {
	case va && vb:
		return lower(sc, a, b)
	case va != vb:
		return va
	}
	return a < b
}

// npmBundled maps a lockfile's packages to bundled components "npm:<name>". A lockfile holds one package at several
// versions (nested node_modules), a component one version per running version: the lowest is "npm:<name>", every
// further one its own "npm:<name>@<version>", so none goes unjudged.
func npmBundled(pkgs []repofile.Package) []store.Bundled {
	byName := map[string][]string{}
	var names []string
	for _, pk := range pkgs {
		if _, ok := byName[pk.Name]; !ok {
			names = append(names, pk.Name)
		}
		if !slices.Contains(byName[pk.Name], pk.Version) {
			byName[pk.Name] = append(byName[pk.Name], pk.Version)
		}
	}
	var out []store.Bundled
	for _, name := range names {
		vs := byName[name]
		slices.SortFunc(vs, func(a, b string) int {
			switch {
			case bundledLower("npm", a, b):
				return -1
			case bundledLower("npm", b, a):
				return 1
			}
			return cmp.Compare(a, b)
		})
		for i, v := range vs {
			comp := "npm:" + name
			if i > 0 {
				comp += "@" + v
			}
			out = append(out, store.Bundled{Component: comp, Ecosystem: "npm", Name: name, Version: v})
		}
	}
	return out
}

// ingestBundled asks OSV once about every (package, version) bundled in the own images and stores the advisories
// it returns; ok is false when the batch failed (the source failure is recorded).
func (p *Poller) ingestBundled(ctx context.Context, ps *pass, images []store.Product) (ok bool, err error) {
	seen := map[osv.Query]bool{}
	var qs []osv.Query
	for _, prod := range images {
		targets, err := p.targets(ctx, prod)
		if err != nil {
			return false, err
		}
		pkgOf := map[string]source.PackageRef{}
		for _, t := range targets {
			if !isBundled(t) || len(t.Packages) == 0 {
				continue
			}
			if _, known := vercmp.ForBundled(t.Packages[0].Ecosystem); known {
				pkgOf[t.Component.Name] = t.Packages[0]
			}
		}
		cvs, err := p.o.Store.ComponentVersions(ctx, prod.ID)
		if err != nil {
			return false, err
		}
		for _, cv := range cvs {
			pkg, ok := pkgOf[cv.Component]
			if !ok || cv.Version == "" {
				continue
			}
			q := osv.Query{Package: pkg, Version: cv.Version}
			if !seen[q] {
				seen[q] = true
				qs = append(qs, q)
			}
		}
	}
	if len(qs) == 0 {
		return true, nil
	}
	slices.SortFunc(qs, func(a, b osv.Query) int {
		return cmp.Or(cmp.Compare(a.Package.Ecosystem, b.Package.Ecosystem), cmp.Compare(a.Package.Name, b.Package.Name),
			cmp.Compare(a.Version, b.Version))
	})
	have, err := p.osvKnown(ctx)
	if err != nil {
		return false, err
	}
	advs, ferr := p.o.Sources.BundledAdvisories(ctx, qs, have)
	if ferr != nil && ctx.Err() != nil {
		return false, ctx.Err()
	}
	for _, a := range advs {
		_, changed, err := p.o.Store.UpsertAdvisory(ctx, a, ps.now)
		if err != nil {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			p.o.Log.Warn("advisory not stored", "source", SrcOSV, "id", a.ID, logging.Err(err))
			continue
		}
		ps.changed = ps.changed || changed
	}
	if ferr != nil {
		ps.fail(SrcOSV, ferr)
		return false, nil
	}
	ps.succeed(SrcOSV)
	return true, nil
}

// osvKnown is what the store holds of every OSV record, by OSV id, for BundledAdvisories.
func (p *Poller) osvKnown(ctx context.Context) (map[string]KnownRecord, error) {
	ids, err := p.o.Store.VulnIDs(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]KnownRecord{}
	for _, id := range ids {
		recs, err := p.o.Store.Records(ctx, id)
		if err != nil {
			return nil, err
		}
		for _, r := range recs {
			if r.Source != SrcOSV {
				continue
			}
			k := KnownRecord{Modified: r.Modified, Packages: map[source.PackageRef]bool{}}
			for _, af := range r.Affected {
				k.Packages[af.Package] = true
			}
			out[r.SourceID] = k
		}
	}
	return out, nil
}
