package poll

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/radar/internal/registry"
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
// component versions of digests and versions no host reports any more (scanProduct), reads each one's newest release
// (imageRelease), fetches the bundled advisories (every fast pass; in a slow pass only when a scan changed the content)
// and records per product whether its scan is complete (imageOK). retry is the slow pass: parts that failed are read
// again.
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
		if err := p.imageRelease(ctx, ps, prod, byProduct[prod.ID], got, retry); err != nil {
			return err
		}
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
// digest afterwards. A product no host reports right now, or whose reported digests all lack a version, keeps its
// state. Otherwise the scans of other digests go, and the bundled component versions of versions none of them
// carries go, per part, once every reported version has that part stored (partsStored): until then the contents of
// the version before stay, and the judge hands its findings over to the new version instead of resolving them and
// raising them again.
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
	cvs, err := st.ComponentVersions(ctx, prod.ID)
	if err != nil {
		return nil, false, err
	}
	withRows := map[string]bool{}
	for _, cv := range cvs {
		withRows[cv.Running] = true
	}
	changed := false
	var digests, versions []string
	for _, r := range rows {
		digests = append(digests, r.Digest)
		if r.Version == "" {
			continue // the version is not known yet: nothing to file the content under
		}
		versions = append(versions, r.Version)
		var prev *store.ImageScan
		// A scan that read the SBOM of a version no component is stored for any more is read again.
		if sc, ok := have[r.Digest]; ok && (sc.Version != r.Version || sc.SBOMStatus != scanOK || withRows[r.Version]) {
			prev = &sc
		}
		sc, c, err := p.scanImage(ctx, ps, r, prev, retry)
		if err != nil {
			return nil, false, err
		}
		have[r.Digest] = sc
		changed = changed || c
		if sc.SBOMStatus == scanOK {
			withRows[r.Version] = true
		}
	}
	if len(versions) == 0 {
		return have, changed, nil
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
	c, err := p.pruneBundled(ctx, prod.ID, versions, slices.Collect(maps.Values(have)))
	return have, changed || c, err
}

// pruneBundled drops the bundled component versions of versions not in versions (the reported ones), per part and
// only once every reported version has that part stored: PruneBundled when both parts are, else the stale versions
// of the one part that is. pruned is true when there was something to drop.
func (p *Poller) pruneBundled(ctx context.Context, productID string, versions []string,
	scans []store.ImageScan) (pruned bool, err error) {
	st := p.o.Store
	cvs, err := st.ComponentVersions(ctx, productID)
	if err != nil {
		return false, err
	}
	stale := map[string][]string{} // part → versions
	for _, cv := range cvs {
		part := bundledPart(cv.Component)
		if !slices.Contains(versions, cv.Running) && !slices.Contains(stale[part], cv.Running) {
			stale[part] = append(stale[part], cv.Running)
		}
	}
	sbomOK, npmOK := true, true
	for _, v := range versions {
		s, n := partsStored(scans, v)
		sbomOK, npmOK = sbomOK && s, npmOK && n
	}
	switch {
	case len(stale) == 0:
		return false, nil
	case sbomOK && npmOK:
		return true, st.PruneBundled(ctx, productID, versions)
	}
	ok := map[string]bool{store.PartSBOM: sbomOK, store.PartNPM: npmOK}
	for _, part := range []string{store.PartSBOM, store.PartNPM} {
		if !ok[part] {
			continue
		}
		for _, v := range stale[part] {
			if err := st.SetBundled(ctx, productID, v, part, nil); err != nil {
				return pruned, err
			}
			pruned = true
		}
	}
	return pruned, nil
}

// bundledPart is the image_scan part a bundled component comes from: store.PartNPM for "npm:" names.
func bundledPart(component string) string {
	if strings.HasPrefix(component, "npm:") {
		return store.PartNPM
	}
	return store.PartSBOM
}

// partsStored reports per part whether a scan of version stored its contents: the SBOM read (ok), package-lock.json
// read or not needed (ok, none). A part in error, missing or not tried yet stored nothing for version.
func partsStored(scans []store.ImageScan, version string) (sbom, npm bool) {
	for _, sc := range scans {
		if sc.Version != version {
			continue
		}
		sbom = sbom || sc.SBOMStatus == scanOK
		npm = npm || sc.NPMStatus == scanOK || sc.NPMStatus == scanNone
	}
	return sbom, npm
}

// bundledHold is, for an own-image product, which of its findings the judge neither produces nor resolves in this
// run, by running version and component: those of a running version whose part (bundledPart) is not stored yet
// (partsStored), and those of a version no longer running while a running version lacks that part or while every
// reported digest of the product lacks a version. Held findings stay as they are, so once the contents are stored
// the judge hands them over to the new version (predecessors). nil for any other product.
func (p *Poller) bundledHold(ctx context.Context, prod store.Product) (func(running, component string) bool, error) {
	if prod.Kind != store.KindImage {
		return nil, nil
	}
	st := p.o.Store
	running, err := p.runningVersions(ctx, prod.ID)
	if err != nil {
		return nil, err
	}
	scans, err := st.ImageScans(ctx, prod.ID)
	if err != nil {
		return nil, err
	}
	reported, err := st.ReportedOwnImages(ctx)
	if err != nil {
		return nil, err
	}
	digests, versioned := 0, false
	for _, r := range reported {
		if r.ProductID == prod.ID {
			digests++
			versioned = versioned || r.Version != ""
		}
	}
	unknown := digests > 0 && !versioned
	type key struct{ running, part string }
	ready := map[key]bool{}
	all := map[string]bool{store.PartSBOM: true, store.PartNPM: true}
	for _, v := range running {
		s, n := partsStored(scans, v)
		ready[key{v, store.PartSBOM}], ready[key{v, store.PartNPM}] = s, n
		all[store.PartSBOM], all[store.PartNPM] = all[store.PartSBOM] && s, all[store.PartNPM] && n
	}
	return func(run, component string) bool {
		part := bundledPart(component)
		if slices.Contains(running, run) {
			return !ready[key{run, part}]
		}
		return unknown || !all[part]
	}, nil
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
// and by an earlier read alone. An image outside own_images and one whose registry wants a login fail their own scan
// only, any other inspect error the registry source too. An SBOM that is stale (ImageScan.SBOMStale) is read again in
// the slow pass; until that succeeds its contents stay valid. changed is true when components or the scan's state
// changed.
func (p *Poller) scanImage(ctx context.Context, ps *pass, r store.ReportedImage, prev *store.ImageScan,
	retry bool) (sc store.ImageScan, changed bool, err error) {
	st := p.o.Store
	sc = store.ImageScan{ProductID: r.ProductID, Digest: r.Digest, Version: r.Version}
	readSBOM, readNPM, refresh := true, true, false
	if prev != nil && prev.Version == r.Version {
		sc = *prev
		refresh = retry && sc.SBOMStatus == scanOK && sc.SBOMStale
		readSBOM, readNPM = refresh || due(sc.SBOMStatus, retry), due(sc.NPMStatus, retry)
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
			sc.SBOMStatus, sc.SBOMError = scanError, reason(err)
			switch {
			case errors.Is(err, registry.ErrLoginRequired):
				// The registry answered: a failure streak here would hide those of the other images, and one from
				// before ends.
				ps.succeed(SrcRegistry)
				sc.SBOMError = p.loginRefused(err, r.Repository)
			case !errors.Is(err, ErrNotOwnImage):
				ps.fail(SrcRegistry, err)
			}
			if readNPM { // an npm part read before keeps its state
				sc.NPMStatus, sc.NPMAt, sc.NPMError = scanError, &now, "image config unreadable"
				readNPM = false
			}
		default:
			ps.succeed(SrcRegistry)
			p.loginWorks(r.Repository)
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
				if err := st.SetBundled(ctx, r.ProductID, r.Version, store.PartSBOM, sbomBundled(c, sc.Repo)); err != nil {
					return sc, false, err
				}
				sc.SBOMStatus, sc.SBOMError, sc.SBOMStale, changed = scanOK, "", false, true
			}
		}
		if refresh && sc.SBOMStatus != scanOK {
			sc.SBOMStatus, sc.SBOMAt, sc.SBOMError = prev.SBOMStatus, prev.SBOMAt, prev.SBOMError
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

// loginRefused logs the registry.ErrLoginRequired err of repository (warnLogin) and returns what to do about it.
func (p *Poller) loginRefused(err error, repository string) string {
	host, _, _ := strings.Cut(repository, "/")
	if errors.Is(err, registry.ErrLoginRejected) {
		p.warnLogin("registry login rejected", repository, host)
		return "login for " + host + " rejected: check BACKEND_REGISTRY_AUTH"
	}
	p.warnLogin("registry login required", repository, host)
	return "login required: set BACKEND_REGISTRY_AUTH for " + host
}

// warnLogin logs msg, what is wrong with the login for repository at the registry on host, unless it was the last
// warning about repository and no inspect of it succeeded since.
func (p *Poller) warnLogin(msg, repository, host string) {
	p.loginMu.Lock()
	repeated := p.loginWarned[repository] == msg
	p.loginWarned[repository] = msg
	p.loginMu.Unlock()
	if !repeated {
		p.o.Log.Warn(msg, "repository", repository, "registry", host)
	}
}

// loginWorks forgets the warning about repository, so a login lost later is logged again.
func (p *Poller) loginWorks(repository string) {
	p.loginMu.Lock()
	defer p.loginMu.Unlock()
	delete(p.loginWarned, repository)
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

// sbomBundled maps the packages of c's SBOM to bundled components: a Go module (or "stdlib") by its path, a Debian
// source package as "deb:<name>"; a package at several versions (two binaries built with different module versions)
// gets a component per version (copies). repo is the image's GitHub repo, "" when unknown. Its owner tells the image's
// own programs from those of upstream (upstreamPrograms); in an image without a single own one the module paths tell
// nothing (a fork, a vanity path), so all count as own. A foreign tool compiled in the own Containerfile looks like a
// copied one: the SBOM does not tell the two apart.
func sbomBundled(c ImageContent, repo string) []store.Bundled {
	owner, _, _ := strings.Cut(repo, "/")
	own := false
	for _, programs := range c.Programs {
		own = own || slices.ContainsFunc(programs, func(p sbom.Program) bool { return p.Main != "" && ownModule(p.Main, owner) })
	}
	if !own {
		owner = ""
	}
	var all []store.Bundled
	for _, pk := range c.Packages {
		var comp string
		switch {
		case pk.Ecosystem == "Go":
			comp = pk.Name
		case strings.HasPrefix(pk.Ecosystem, "Debian:"):
			comp = "deb:" + pk.Name
		default:
			continue
		}
		all = append(all, store.Bundled{Component: comp, Ecosystem: pk.Ecosystem, Name: pk.Name, Version: pk.Version,
			Upstream: upstreamPrograms(pk.Name, c.Programs[pk], owner)})
	}
	return copies(all)
}

// upstreamPrograms names the programs the Go package name is compiled into, sorted and joined by ", ", when every one
// is copied ready-built from upstream: only their maker's next build can raise the package. "" when the repo can raise
// it itself: one program is owner's or not known, or name is a program's main module, whose version the repo picks. Also
// "" without an owner.
func upstreamPrograms(name string, programs []sbom.Program, owner string) string {
	if owner == "" {
		return ""
	}
	var names []string
	for _, p := range programs {
		if p.Path == "" || p.Main == "" || p.Main == name || ownModule(p.Main, owner) {
			return ""
		}
		names = append(names, path.Base(p.Path))
	}
	slices.Sort(names)
	return strings.Join(slices.Compact(names), ", ")
}

// ownModule reports whether the main module main is owner's: under github.com/<owner>/, or a name without a host.
func ownModule(main, owner string) bool {
	host, rest, _ := strings.Cut(main, "/")
	o, _, _ := strings.Cut(rest, "/")
	return !strings.Contains(host, ".") || host == "github.com" && strings.EqualFold(o, owner)
}

// copies names the components of one package found at several versions in one image, the same rule for every
// ecosystem: sorted ascending under the bundled scheme, the first keeps its plain name, every further one is
// "<name>#2", "<name>#3", …. The name does not carry the version, so bumping one copy keeps its findings and mutes.
// Copies only in upstream's programs come after the image's own: by version alone the two would swap names when upstream
// overtakes, and a mute on what nobody here can fix would silence the own copy.
// Repeated (ecosystem, version) pairs collapse; components come in the order their plain names first appear.
func copies(all []store.Bundled) []store.Bundled {
	byComp := map[string][]store.Bundled{}
	var names []string
	for _, b := range all {
		cur, ok := byComp[b.Component]
		if !ok {
			names = append(names, b.Component)
		}
		if !slices.ContainsFunc(cur, func(c store.Bundled) bool { return c.Ecosystem == b.Ecosystem && c.Version == b.Version }) {
			byComp[b.Component] = append(cur, b)
		}
	}
	var out []store.Bundled
	for _, name := range names {
		bs := byComp[name]
		slices.SortFunc(bs, func(a, b store.Bundled) int {
			switch {
			case a.Ecosystem != b.Ecosystem:
				return cmp.Compare(a.Ecosystem, b.Ecosystem)
			case (a.Upstream == "") != (b.Upstream == ""):
				if a.Upstream == "" {
					return -1
				}
				return 1
			case bundledLower(a.Ecosystem, a.Version, b.Version):
				return -1
			case bundledLower(a.Ecosystem, b.Version, a.Version):
				return 1
			}
			return cmp.Compare(a.Version, b.Version)
		})
		for i, b := range bs {
			if i > 0 {
				b.Component = name + "#" + strconv.Itoa(i+1)
			}
			out = append(out, b)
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

// npmBundled maps a lockfile's packages to bundled components "npm:<name>"; a package at several versions (nested
// node_modules) gets a component per version (copies).
func npmBundled(pkgs []repofile.Package) []store.Bundled {
	all := make([]store.Bundled, 0, len(pkgs))
	for _, pk := range pkgs {
		all = append(all, store.Bundled{Component: "npm:" + pk.Name, Ecosystem: "npm", Name: pk.Name, Version: pk.Version})
	}
	return copies(all)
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
			p.o.Log.Warn("advisory not stored", "source", SrcOSV, "advisory", a.ID, logging.Err(err))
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

// osvKnown is what the store holds of every OSV record, by OSV id, for BundledAdvisories. A package whose stored
// entry the stored record no longer converts to (osv.Convert's rules changed since) is Stale, so the record is read
// again and the entry goes.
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
			if r.Source != SrcOSV || r.TextOnly {
				continue
			}
			k := KnownRecord{Modified: r.Modified, Packages: map[source.PackageRef]bool{},
				Stale: map[source.PackageRef]bool{}, Affected: r.Affected,
				Withdrawn: r.Withdrawn}
			for _, af := range r.Affected {
				k.Packages[af.Package] = true
				if _, ok, err := osv.Convert(r.Raw, af.Package); err == nil && !ok {
					k.Stale[af.Package] = true
				}
			}
			out[r.SourceID] = k
		}
	}
	return out, nil
}
