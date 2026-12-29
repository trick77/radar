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
	// a finding is patchable when its fixed version is known, and that version is its release.
	Bundled bool
	// Self is the self component's name, "" without one.
	Self string
	// Stable is Stable of the self component's releases.
	Stable []string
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
	// ReasonUnknown: no fixed version is known, or no release carrying it is stored yet.
	ReasonUnknown = "unknown"
)

// Reason is why f, a finding whose action is ActionNoFix, has no stable fix.
func (p Product) Reason(f store.Finding) string {
	if f.FixedIn == "" || !vercmp.Valid(p.Scheme, f.FixedIn) {
		return ReasonUnknown
	}
	if p.FixedBelow(f) {
		return ReasonOlderLine
	}
	if p.NoImageRelease(f) != "" {
		return ReasonNoImage
	}
	if vercmp.Prerelease(p.Scheme, f.FixedIn) {
		return ReasonPrerelease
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

// Load reads a product's self component and its releases.
func Load(ctx context.Context, st *store.Store, p store.Product) (Product, error) {
	if p.Kind == store.KindImage {
		return ForProduct(p), nil
	}
	sc := Scheme(p.Kind)
	comps, err := st.Components(ctx, p.ID)
	if err != nil {
		return Product{}, err
	}
	for _, c := range comps {
		if c.Role != store.RoleSelf {
			continue
		}
		rels, err := st.Releases(ctx, p.ID, c.Name)
		if err != nil {
			return Product{}, err
		}
		return New(sc, c.Name, rels), nil
	}
	return Product{Scheme: sc}, nil
}

// Patchable reports whether there is something to install for f; the alerts and the API both go by it. Without a fixed
// version there never is. With one, a finding of another component than the self one (a managed library, whose fixed
// version is a component version, not a product release) or of a product whose self releases are not known at all is
// patchable, as nothing tells otherwise, and so is one of an own image (Bundled): the judge stores a fixed version only
// above the component's version. A self finding is patchable when Release finds a version.
func (p Product) Patchable(f store.Finding) bool {
	if f.FixedIn == "" {
		return false
	}
	if p.Bundled || p.Self == "" || f.Component != p.Self || !p.known {
		return true
	}
	return p.Release(f) != ""
}

// Target is the version of f's component to install for f: Release, else, when no release list decides, the fixed
// version the advisory names; that one may be a pre-release or on an older line and is no target then, nor when it
// does not parse. sc is the scheme of the component's versions, the product's own for the self component. "" when there
// is none.
func (p Product) Target(f store.Finding, sc vercmp.Scheme) string {
	if !p.Patchable(f) {
		return ""
	}
	if v := p.Release(f); v != "" {
		return v
	}
	if !vercmp.Valid(sc, f.FixedIn) || vercmp.Prerelease(sc, f.FixedIn) {
		return ""
	}
	if f.Component == p.Self {
		if p.FixedBelow(f) {
			return ""
		}
	} else if c, err := vercmp.Compare(sc, f.FixedIn, f.Version); err == nil && c <= 0 {
		return ""
	}
	return f.FixedIn
}

// Shield reports whether f's product is to be taken offline or shielded: f is now, there is evidence of exploitation
// and nothing to install.
func (p Product) Shield(f store.Finding) bool {
	return f.Level == store.LevelNow && !p.Patchable(f) && slices.ContainsFunc(f.Triggers, level.Exploited)
}

// FixedBelow reports whether f's fixed version is at or below its running version: the fix shipped on an older
// line only. False when either does not parse.
func (p Product) FixedBelow(f store.Finding) bool {
	c, err := vercmp.Compare(p.Scheme, f.FixedIn, f.Running)
	return err == nil && c <= 0
}

// Release is the stable release of the self component that fixes f: the lowest one above f's running version (when
// that parses) and at or above f's fixed version. "" when there is none, f has no fixed version or it does not
// parse, and when it cannot be decided (f is not of the self component, no self release is stored). Also "" when the
// fix shipped on an older line only (FixedBelow): a newer release is no evidence of a fix, and neither is f's clean
// version (its check ignores f's own vuln). Once upstream fixes the running line, the advisory's fixed version moves
// above the running one and the search below applies. Of an own image (Bundled) it is f's fixed version.
func (p Product) Release(f store.Finding) string {
	if p.Bundled {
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
