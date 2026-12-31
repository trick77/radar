// Package patch decides whether a finding can be patched today: whether a stable release carries its fix. It is
// derived from the stored releases on every read and never stored on the finding, so it flips by itself once a
// stable fix release appears.
package patch

import (
	"context"
	"slices"

	"github.com/trick77/radar/internal/level"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
	"github.com/trick77/radar/internal/watch"
)

// ActionNoFix is the action of a now or soon finding without a stable release to patch to.
const ActionNoFix = "nofix"

// Action is what a finding asks for: its stored level, except a now or soon finding that cannot be patched, which
// is ActionNoFix. Watch stays watch either way.
func Action(level string, patchable bool) string {
	if !patchable && (level == store.LevelNow || level == store.LevelSoon) {
		return ActionNoFix
	}
	return level
}

// ActionRank orders actions: watch 1, nofix 2, soon 3, now 4, anything else 0.
func ActionRank(action string) int {
	switch action {
	case store.LevelWatch:
		return 1
	case ActionNoFix:
		return 2
	case store.LevelSoon:
		return 3
	case store.LevelNow:
		return 4
	default:
		return 0
	}
}

// Urgency ranks f, whose action is action, for the order findings are listed and told in: now 6, what is to be shielded
// 5, soon 4, what is exploited but not verified to affect the running version 3, any other nofix 2, watch 1, else 0.
func Urgency(action string, f store.Finding) int {
	switch {
	case action == store.LevelNow:
		return 6
	case shielded(action, f):
		return 5
	case action == store.LevelSoon:
		return 4
	case action == ActionNoFix && exploited(f):
		return 3
	default:
		return ActionRank(action)
	}
}

// exploited reports whether f has a trigger that tells of exploitation.
func exploited(f store.Finding) bool { return slices.ContainsFunc(f.Triggers, level.Exploited) }

// shielded is Product.Shield of f, whose action is action.
func shielded(action string, f store.Finding) bool {
	return action == ActionNoFix && f.Level == store.LevelNow && f.Verdict != store.VerdictUnknown && exploited(f)
}

// Scheme is the version scheme of a product kind's releases.
func Scheme(kind string) vercmp.Scheme {
	if kind == store.KindImage {
		// An own image's versions are its release tags, semver.
		return vercmp.Semver
	}
	switch watch.Kind(kind) {
	case watch.KindPyPI:
		return vercmp.PEP440
	case watch.KindMavenBoot:
		return vercmp.Maven
	case watch.KindJDK:
		return vercmp.JDK
	case watch.KindGo:
		// Go module versions are semver with a "v" prefix, which Dotted reads.
		return vercmp.Dotted
	case watch.KindGitHub:
		// GitHub release tags are stored without their prefix ("v5.0.0.3041" → "5.0.0.3041").
		return vercmp.Dotted
	default:
		return vercmp.Dotted
	}
}

// Stable is the releases that count as "latest": not pre-release, not yanked, not without an image (watchlist
// registry), parsable; ascending.
func Stable(sc vercmp.Scheme, rels []store.Release) []string {
	var vs []string
	for _, r := range rels {
		if r.Prerelease || r.Yanked || r.NoImage || vercmp.Prerelease(sc, r.Version) {
			continue
		}
		vs = append(vs, r.Version)
	}
	sorted, _ := vercmp.Sort(sc, vs)
	return sorted
}

// Product is what patchability needs of a product: its self component and that component's stable releases.
type Product struct {
	Scheme vercmp.Scheme
	// Bundled marks an own image (kind image): every component is a package bundled in it, without a release list;
	// a finding is patchable when the image's newest release no longer has it (store.Finding.Deploy), or its fixed
	// version is known, and that version is its release, unless the package is only in programs copied from upstream
	// (store.Finding.Upstream).
	Bundled bool
	// Self is the self component's name, "" without one.
	Self string
	// Stable is Stable of the self component's releases.
	Stable []string
	// Libs is LibSchemes of the components' packages: the version schemes of the components other than the self one.
	Libs map[string]vercmp.Scheme
	// pre is the self component's pre-releases that are not yanked.
	pre []string
	// noImage is the self component's releases that would be stable but have no image (watchlist registry),
	// ascending.
	noImage []string
	// known is false when no release of the self component is stored at all.
	known bool
}

// New is the Product of a self component self with releases rels under sc.
func New(sc vercmp.Scheme, self string, rels []store.Release) Product {
	p := Product{Scheme: sc, Self: self, Stable: Stable(sc, rels), known: len(rels) > 0}
	var noImage []string
	for _, r := range rels {
		pre := r.Prerelease || vercmp.Prerelease(sc, r.Version)
		switch {
		case !r.Yanked && pre:
			p.pre = append(p.pre, r.Version)
		case !r.Yanked && r.NoImage:
			noImage = append(noImage, r.Version)
		}
	}
	p.noImage, _ = vercmp.Sort(sc, noImage)
	return p
}

// LibSchemes is each component's version scheme by its first package of a known ecosystem; a component without one is
// left out.
func LibSchemes(pkgs map[string][]store.ComponentPackage) map[string]vercmp.Scheme {
	out := map[string]vercmp.Scheme{}
	for name, ps := range pkgs {
		for _, pk := range ps {
			if sc, ok := vercmp.ForEcosystem(pk.Ecosystem); ok {
				out[name] = sc
				break
			}
		}
	}
	return out
}

// installed is the version of f's component in use and its scheme: the running version for the self component, the
// component's own for any other; the scheme is "" when it is not known.
func (p Product) installed(f store.Finding) (sc vercmp.Scheme, version string) {
	if p.Self != "" && f.Component == p.Self {
		return p.Scheme, f.Running
	}
	return p.Libs[f.Component], f.Version
}

// Reasons a now or soon finding has no stable fix (its action is ActionNoFix).
const (
	// ReasonPrerelease: the fix is out as a pre-release only (or the fixed version is a pre-release).
	ReasonPrerelease = "prerelease"
	// ReasonOlderLine: the fix shipped on an older line only (fixed version at or below the running one), and no
	// newer release is known to be unaffected.
	ReasonOlderLine = "older-line"
	// ReasonNoImage: a stable release carries the fix, but the product's image repository (watchlist registry) has no
	// tag for it yet; NoImageRelease names it.
	ReasonNoImage = "noimage"
	// ReasonUpstream: the fix is out, but the package is only in programs an own image copies ready-built from
	// upstream: it comes with their maker's next build. store.Finding.Upstream names them.
	ReasonUpstream = "upstream"
	// ReasonUnknown: no fixed version is known, or no release carrying it is stored yet.
	ReasonUnknown = "unknown"
)

// Reason is why f, a finding whose action is ActionNoFix, has no stable fix.
func (p Product) Reason(f store.Finding) string {
	if p.Bundled && f.FixedIn != "" && f.Upstream != "" {
		return ReasonUpstream
	}
	sc, _ := p.installed(f)
	if f.FixedIn == "" || !vercmp.Valid(sc, f.FixedIn) {
		return ReasonUnknown
	}
	if p.FixedBelow(f) {
		return ReasonOlderLine
	}
	if p.NoImageRelease(f) != "" {
		return ReasonNoImage
	}
	if vercmp.Prerelease(sc, f.FixedIn) {
		return ReasonPrerelease
	}
	if f.Component != p.Self {
		return ReasonUnknown // the pre-releases below are the self component's
	}
	for _, v := range p.pre {
		if c, err := vercmp.Compare(p.Scheme, v, f.FixedIn); err == nil && c >= 0 {
			return ReasonPrerelease
		}
	}
	return ReasonUnknown
}

// ForProduct is the Product of p before its self component is read: its scheme, and Bundled for an own image.
func ForProduct(p store.Product) Product {
	return Product{Scheme: Scheme(p.Kind), Bundled: p.Kind == store.KindImage}
}

// Load reads a product's self component with its releases and the version schemes of the others.
func Load(ctx context.Context, st *store.Store, p store.Product) (Product, error) {
	if p.Kind == store.KindImage {
		return ForProduct(p), nil
	}
	sc := Scheme(p.Kind)
	comps, err := st.Components(ctx, p.ID)
	if err != nil {
		return Product{}, err
	}
	pkgs, err := st.ProductPackages(ctx, p.ID)
	if err != nil {
		return Product{}, err
	}
	out := Product{Scheme: sc}
	for _, c := range comps {
		if c.Role != store.RoleSelf {
			continue
		}
		rels, err := st.Releases(ctx, p.ID, c.Name)
		if err != nil {
			return Product{}, err
		}
		out = New(sc, c.Name, rels)
		break
	}
	out.Libs = LibSchemes(pkgs)
	return out, nil
}

// Patchable reports whether there is something to install for f, that is whether Target finds a version; the alerts and
// the API both go by it.
func (p Product) Patchable(f store.Finding) bool { return p.Target(f) != "" }

// Target is the version of f's component to install for f, "" when there is none; without a fixed version there never
// is, but for an own image whose newest release dropped the package. Release decides for an own image and where the
// self component's releases are known. Else (a library, whose fixed
// version is no product release, or a product without stored releases) it is the fixed version the advisory names,
// unless that is a pre-release, at or below the installed one or does not parse. Where the scheme is not known nothing
// can be ordered: any fixed version but the installed one counts, or the fix of such a library would never be told.
func (p Product) Target(f store.Finding) string {
	if p.Bundled {
		return p.Release(f)
	}
	if f.FixedIn == "" {
		return ""
	}
	if p.Self != "" && f.Component == p.Self && p.known {
		return p.Release(f)
	}
	sc, installed := p.installed(f)
	if sc == "" {
		if f.FixedIn == installed {
			return ""
		}
		return f.FixedIn
	}
	if !vercmp.Valid(sc, f.FixedIn) || vercmp.Prerelease(sc, f.FixedIn) || p.FixedBelow(f) {
		return ""
	}
	return f.FixedIn
}

// Shield reports whether f's product is to be taken offline or shielded: f is now, there is evidence of exploitation
// and nothing to install, and an advisory says that the running version is affected. One whose verdict is unknown is no
// solid ground for that.
func (p Product) Shield(f store.Finding) bool { return shielded(Action(f.Level, p.Patchable(f)), f) }

// FixedBelow reports whether f's fixed version is at or below the installed one: the fix shipped on an older line
// only. False when either does not parse.
func (p Product) FixedBelow(f store.Finding) bool {
	sc, installed := p.installed(f)
	c, err := vercmp.Compare(sc, f.FixedIn, installed)
	return err == nil && c <= 0
}

// Release is the stable release of the self component that fixes f: the lowest one above f's running version (when
// that parses) and at or above f's fixed version. "" when there is none, f has no fixed version or it does not
// parse, and when it cannot be decided (f is not of the self component, no self release is stored). Also "" when the
// fix shipped on an older line only (FixedBelow): a newer release is no evidence of a fix, and neither is f's clean
// version (its check ignores f's own vuln). Once upstream fixes the running line, the advisory's fixed version moves
// above the running one and the search below applies. Of an own image (Bundled) it is the release that is only to be
// deployed (store.Finding.Deploy), else f's fixed version, "" when only upstream can build it in (ReasonUpstream).
func (p Product) Release(f store.Finding) string {
	if p.Bundled {
		switch {
		case f.Deploy != "":
			return f.Deploy
		case f.Upstream != "":
			return ""
		}
		return f.FixedIn
	}
	if p.Self == "" || f.Component != p.Self || !p.known {
		return ""
	}
	return p.lowestFix(p.Stable, f)
}

// NoImageRelease is the release Release would pick for f if the releases without an image (watchlist registry)
// counted as stable: the fix is out, its image is not. "" when there is none, and whenever Release finds one.
func (p Product) NoImageRelease(f store.Finding) string {
	if p.Self == "" || f.Component != p.Self || !p.known || len(p.noImage) == 0 || p.Release(f) != "" {
		return ""
	}
	return p.lowestFix(p.noImage, f)
}

// lowestFix is the lowest of vs (ascending) above f's running version (when that parses) and at or above f's fixed
// version; "" when f has no fixed version, it does not parse, or the fix shipped on an older line only.
func (p Product) lowestFix(vs []string, f store.Finding) string {
	if f.FixedIn == "" || !vercmp.Valid(p.Scheme, f.FixedIn) || p.FixedBelow(f) {
		return ""
	}
	runningOK := vercmp.Valid(p.Scheme, f.Running)
	for _, v := range vs {
		if c, err := vercmp.Compare(p.Scheme, v, f.FixedIn); err != nil || c < 0 {
			continue
		}
		if runningOK {
			if c, err := vercmp.Compare(p.Scheme, v, f.Running); err != nil || c <= 0 {
				continue
			}
		}
		return v
	}
	return ""
}
