// Package poll is the engine: it polls every source on its interval, stores what comes back, judges each running
// version against each vulnerability, sets the action level and records findings, activity and daily snapshots.
package poll

import (
	"context"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/watch"
)

// Default intervals.
const (
	DefaultFast  = 15 * time.Minute
	DefaultSlow  = time.Hour
	DefaultDaily = 24 * time.Hour
)

// Names of the non-advisory sources in source_state.
const (
	SrcKEV       = "kev"
	SrcEPSS      = "epss"
	SrcNuclei    = "nuclei"
	SrcRedHat    = "redhat"
	SrcEOL       = "endoflife"
	SrcBOM       = "maven-bom"
	SrcAdvisory  = "advisories" // an Advisories failure not attributed to one source
	nvdFirstBack = 120 * 24 * time.Hour
)

// releaseSource names the release source of a product kind in source_state.
func releaseSource(kind string) string {
	switch watch.Kind(kind) {
	case watch.KindPyPI:
		return "pypi"
	case watch.KindMavenBoot:
		return "maven"
	case watch.KindJDK:
		return "adoptium"
	case watch.KindPHP:
		return "php.net"
	case watch.KindPackagist:
		return "packagist"
	case watch.KindWordPress:
		return "wordpress.org"
	case watch.KindGo:
		return "goproxy"
	case watch.KindGitHub:
		return "github"
	}
	return "releases"
}

// Options configures a Poller. Zero intervals take the defaults: Fast 15m (advisories from osv/ghsa/openjdk/wpvuln,
// releases), Slow 1h (KEV, nuclei, NVD), Daily 24h (EPSS, Red Hat, cycles, snapshot).
type Options struct {
	Store   *store.Store
	Sources Sources
	// Network is where the threat feeds and announced networks come from; nil = the network entries are not checked.
	Network NetworkSources
	// Resolver looks up the watched domains; nil = net.DefaultResolver.
	Resolver Resolver
	Log      *slog.Logger

	Fast, Slow, Daily time.Duration

	Now func() time.Time
	// OnChange is called after a pass that changed findings, signals or releases (the API's event stream hooks in
	// here); may be nil.
	OnChange func()
	// AfterPass is called at the end of every pass, after OnChange (the alerter hooks in here); may be nil.
	AfterPass func(ctx context.Context)
	// KickFloor is the least time between two kicked passes; zero takes DefaultKickFloor. Unauthenticated GitHub
	// allows 60 requests an hour, and a rolling upgrade would otherwise run one pass per host.
	KickFloor time.Duration
}

// DefaultKickFloor is the KickFloor a zero Options.KickFloor takes.
const DefaultKickFloor = 5 * time.Minute

// Poller runs the passes. Passes never overlap.
type Poller struct {
	o  Options
	mu sync.Mutex
	// fastOK and slowOK record per product whether its latest fast (resp. NVD) advisory fetch fully succeeded;
	// the baseline waits for both.
	fastOK, slowOK map[string]bool
	// seq numbers the steps the baseline waits for, in this process: ingestAt is the step at which a product's
	// advisories were first complete (keyed by product id; by product id NUL name for a component added to a
	// baselined product, from its first judge with complete advisories), slowAt and dailyAt the latest steps at
	// which the slow (KEV, nuclei) and the daily (EPSS, Red Hat) signal feeds completed. In memory: after a restart
	// Run's fast → slow → daily runs the sequence again.
	seq, slowAt, dailyAt int64
	ingestAt             map[string]int64
	// imageOK records per own-image product whether every reported digest with a version has both parts of its
	// content scan in a state and the latest bundled-advisory batch succeeded (ownimage.go); in memory like the rest.
	imageOK map[string]bool
	// bundledOK is whether the latest bundled-advisory batch succeeded.
	bundledOK bool
	// textNext is when a CVE whose text lookup gave nothing is asked about again (text.go); in memory, a restart
	// asks once more.
	textNext map[string]time.Time
	// kick wakes Run for a kicked pass; one slot, so kicks coalesce. kickFull, under kickMu, asks for all three
	// passes and stays set until a kicked pass serves it.
	kick     chan struct{}
	kickMu   sync.Mutex
	kickFull bool
	// announced is the last read of the archive of announced networks (network.go).
	announced announced
	// loginWarned, under loginMu, holds per own-image repository the warning last logged about its registry login,
	// missing or rejected (ownimage.go): the scan is retried every slow pass, the same warning is not repeated, the
	// other one is logged. A repository goes once an inspect of it succeeds; one no host reports any more stays, so
	// the map is bounded by the own images seen. In memory, a restart warns once more.
	loginMu     sync.Mutex
	loginWarned map[string]string
	// releaseTried holds per own-image product the digest of a newest release that could not be read
	// (imagerelease.go): only the slow pass asks for it again. In memory, a restart asks once more.
	releaseTried map[string]string
}

// New returns a Poller with o's zero fields defaulted.
func New(o Options) *Poller {
	if o.Fast <= 0 {
		o.Fast = DefaultFast
	}
	if o.Slow <= 0 {
		o.Slow = DefaultSlow
	}
	if o.Daily <= 0 {
		o.Daily = DefaultDaily
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.KickFloor <= 0 {
		o.KickFloor = DefaultKickFloor
	}
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	return &Poller{o: o, fastOK: map[string]bool{}, slowOK: map[string]bool{}, ingestAt: map[string]int64{},
		imageOK: map[string]bool{}, textNext: map[string]time.Time{}, kick: make(chan struct{}, 1),
		loginWarned: map[string]string{}, releaseTried: map[string]string{}}
}

// Kick asks for an early pass because a running version changed outside a pass: a fast pass, or all three when
// full (a product got its first running version and should not wait a day for its baseline). It never blocks and
// coalesces; kicked passes keep KickFloor apart, a kick inside the floor is deferred, never dropped.
//
// A judge alone would not do: per-version sources (the Boot BOM, WordPress core) are fetched in the fast pass.
func (p *Poller) Kick(full bool) {
	if full {
		p.kickMu.Lock()
		p.kickFull = true
		p.kickMu.Unlock()
	}
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// kicked runs the passes a kick asked for, without downloading threat feeds.
func (p *Poller) kicked(ctx context.Context) {
	p.kickMu.Lock()
	full := p.kickFull
	p.kickFull = false
	p.kickMu.Unlock()
	p.logged(ctx, "fast", p.PassFast)
	if full {
		p.logged(ctx, "slow", func(ctx context.Context) error { return p.passSlow(ctx, fetchNone) })
		p.logged(ctx, "daily", func(ctx context.Context) error { return p.passDaily(ctx, fetchNone) })
	}
}

// Run does one full scan at once (fast → slow → daily; the daily pass's judge then sets the baselines, as the signal
// feeds have all completed by then), then follows the intervals until ctx ends. Passes never overlap. A pass error is
// logged; Run returns nil when ctx ends.
func (p *Poller) Run(ctx context.Context) error {
	// The first scan serves every kick made before it.
	select {
	case <-p.kick:
	default:
	}
	p.kickMu.Lock()
	p.kickFull = false
	p.kickMu.Unlock()
	p.logged(ctx, "fast", p.PassFast)
	p.logged(ctx, "slow", p.PassSlow)
	p.logged(ctx, "daily", p.PassDaily)
	fast, slow, daily := time.NewTicker(p.o.Fast), time.NewTicker(p.o.Slow), time.NewTicker(p.o.Daily)
	defer fast.Stop()
	defer slow.Stop()
	defer daily.Stop()
	// The floor is wall time apart (monotonic), whatever Options.Now says: it paces requests upstream.
	var (
		lastKicked time.Time
		deferred   *time.Timer
		deferredC  <-chan time.Time
	)
	serve := func() {
		select { // a kick still queued is served by this pass, which reads kickFull after it
		case <-p.kick:
		default:
		}
		deferred, deferredC = nil, nil
		p.kicked(ctx)
		// Stamped at the end: a kick queued during a pass longer than the floor still waits the floor out.
		lastKicked = time.Now()
	}
	defer func() {
		if deferred != nil {
			deferred.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-p.kick:
			if deferred != nil {
				continue // already waiting out the floor; the deferred pass serves this kick too
			}
			if wait := p.o.KickFloor - time.Since(lastKicked); !lastKicked.IsZero() && wait > 0 {
				deferred = time.NewTimer(wait)
				deferredC = deferred.C
				continue
			}
			serve()
		case <-deferredC:
			serve()
		case <-fast.C:
			p.logged(ctx, "fast", p.PassFast)
		case <-slow.C:
			p.logged(ctx, "slow", p.PassSlow)
		case <-daily.C:
			p.logged(ctx, "daily", p.PassDaily)
		}
	}
}

func (p *Poller) logged(ctx context.Context, name string, pass func(context.Context) error) {
	if ctx.Err() != nil {
		return
	}
	if err := pass(ctx); err != nil && ctx.Err() == nil {
		p.o.Log.Error("poll pass failed", "pass", name, logging.Err(err))
	}
}

// pass is the bookkeeping of one pass.
type pass struct {
	p       *Poller
	now     time.Time
	changed bool
	ok      map[string]bool
	failed  map[string]error
	cursor  map[string]string
	// signals and vulns cache the judge's lookups for the pass.
	signals map[string]store.Signal
	vulns   map[string]store.Vuln
}

func (p *Poller) begin() *pass {
	return &pass{p: p, now: p.o.Now(), ok: map[string]bool{}, failed: map[string]error{}, cursor: map[string]string{},
		signals: map[string]store.Signal{}, vulns: map[string]store.Vuln{}}
}

// fail records a source failure of the pass; the first error per source is the one stored.
func (ps *pass) fail(src string, err error) {
	ps.p.o.Log.Warn("source failed", "source", src, logging.Err(err))
	if _, seen := ps.failed[src]; !seen {
		ps.failed[src] = err
	}
}

// succeed records a source success of the pass.
func (ps *pass) succeed(src string) { ps.ok[src] = true }

// done reports whether a source succeeded in the pass without a failure.
func (ps *pass) done(src string) bool { return ps.ok[src] && ps.failed[src] == nil }

// activity appends to the feed and marks the pass changed.
func (ps *pass) activity(ctx context.Context, kind, productID, vulnID, text string) error {
	ps.changed = true
	return ps.p.o.Store.AddActivity(ctx, store.Activity{At: ps.now, Kind: kind, ProductID: productID, VulnID: vulnID,
		Text: text})
}

// finish stores the pass's source states (a failure streak's first failure goes to the activity feed) and calls
// OnChange when the pass changed anything, then AfterPass.
func (ps *pass) finish(ctx context.Context) error {
	st := ps.p.o.Store
	names := make([]string, 0, len(ps.failed))
	for n := range ps.failed {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		prev, err := st.SourceState(ctx, n)
		if err != nil {
			return err
		}
		text := ps.failed[n].Error()
		if err := st.SourceFailed(ctx, n, ps.now, text); err != nil {
			return err
		}
		streakStarts := prev.LastErr == nil || prev.LastOK != nil && !prev.LastOK.Before(*prev.LastErr)
		if streakStarts {
			// A source's own error may start with its name already ("registry ghcr.io: …").
			if !strings.HasPrefix(text, n+":") && !strings.HasPrefix(text, n+" ") {
				text = n + ": " + text
			}
			if err := ps.activity(ctx, "source-error", "", "", text); err != nil {
				return err
			}
		}
	}
	for n := range ps.ok {
		if _, bad := ps.failed[n]; bad {
			continue
		}
		if err := st.SourceOK(ctx, n, ps.now, ps.cursor[n]); err != nil {
			return err
		}
	}
	if ps.changed && ps.p.o.OnChange != nil {
		ps.p.o.OnChange()
	}
	if ps.p.o.AfterPass != nil {
		ps.p.o.AfterPass(ctx)
	}
	return nil
}

// PassFast scans the own images not read yet and fetches their bundled advisories, fetches the fast advisory
// sources and the releases of every product (and the Boot BOMs), then judges and marks the running versions it
// ingested as judged, except those whose Boot BOM fetch failed. No other pass marks: the per-version sources are
// fetched only here. Then it looks up the text of CVEs nothing describes. Last it resolves the network entries and checks them against the threat feeds already cached.
func (p *Poller) PassFast(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	ps := p.begin()
	// Read before the ingest: a version appearing during the pass may have missed it and waits for the next one.
	pending, err := p.unjudgedImages(ctx)
	if err != nil {
		return err
	}
	if err := p.ownImages(ctx, ps, false); err != nil {
		return err
	}
	prods, err := p.o.Store.Products(ctx)
	if err != nil {
		return err
	}
	for _, prod := range prods {
		if prod.Kind != store.KindImage {
			if pending[prod.ID], err = p.unjudged(ctx, prod.ID); err != nil {
				return err
			}
		}
		targets, err := p.targets(ctx, prod)
		if err != nil {
			return err
		}
		ok, err := p.ingestAdvisories(ctx, ps, prod, targets, time.Time{})
		if err != nil {
			return err
		}
		p.fastOK[prod.ID] = ok
		p.noteIngest(prod)
		if err := p.ingestReleases(ctx, ps, prod, targets); err != nil {
			return err
		}
		if prod.Kind == string(watch.KindMavenBoot) {
			failed, err := p.ingestBoot(ctx, ps, prod, targets)
			if err != nil {
				return err
			}
			pending[prod.ID] = slices.DeleteFunc(pending[prod.ID], func(v string) bool {
				return slices.Contains(failed, v)
			})
		}
	}
	if err := p.judgeAll(ctx, ps); err != nil {
		return err
	}
	for _, prod := range prods {
		versions := pending[prod.ID]
		if len(versions) == 0 || !p.fastOK[prod.ID] || prod.Kind == store.KindImage && !p.imageOK[prod.ID] {
			continue
		}
		if err := p.o.Store.MarkJudged(ctx, prod.ID, versions, ps.now); err != nil {
			return err
		}
		ps.changed = true
	}
	// After the judge, which opens the findings, and before the alerts, which carry the text.
	if err := p.ingestTexts(ctx, ps); err != nil {
		return err
	}
	if err := p.network(ctx, ps, fetchNone); err != nil {
		return err
	}
	return ps.finish(ctx)
}

// unjudged lists a product's running versions no fast pass has judged yet.
func (p *Poller) unjudged(ctx context.Context, productID string) ([]string, error) {
	rs, err := p.o.Store.Running(ctx, productID)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range rs {
		if r.JudgedAt == nil {
			out = append(out, r.Version)
		}
	}
	return out, nil
}

// unjudgedImages is unjudged for every own-image product, by product id: their contents are read (ownImages) before
// the pass reaches the products.
func (p *Poller) unjudgedImages(ctx context.Context) (map[string][]string, error) {
	prods, err := p.o.Store.Products(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, prod := range prods {
		if prod.Kind != store.KindImage {
			continue
		}
		if out[prod.ID], err = p.unjudged(ctx, prod.ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// PassSlow retries the own-image scans that failed, fetches NVD, then refreshes KEV and nuclei (after NVD, so the
// vulns NVD brought in get their flags in the same pass), then judges. Last it refreshes the threat feeds that are due
// and checks the network entries.
func (p *Poller) PassSlow(ctx context.Context) error { return p.passSlow(ctx, fetchAll) }

func (p *Poller) passSlow(ctx context.Context, fetch networkFetch) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	ps := p.begin()
	if err := p.ownImages(ctx, ps, true); err != nil {
		return err
	}
	if err := p.ingestNVD(ctx, ps); err != nil {
		return err
	}
	if err := p.ingestExploitSignals(ctx, ps); err != nil {
		return err
	}
	if ps.done(SrcKEV) && ps.done(SrcNuclei) {
		p.seq++
		p.slowAt = p.seq
	}
	if err := p.judgeAll(ctx, ps); err != nil {
		return err
	}
	if err := p.network(ctx, ps, fetch); err != nil {
		return err
	}
	return ps.finish(ctx)
}

// PassDaily refreshes EPSS, Red Hat and the release cycles, judges and takes the day's snapshot. Last it refreshes
// Spamhaus DROP and the announced networks if due and checks the network entries.
func (p *Poller) PassDaily(ctx context.Context) error { return p.passDaily(ctx, fetchInfo) }

func (p *Poller) passDaily(ctx context.Context, fetch networkFetch) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	ps := p.begin()
	if err := p.ingestEPSS(ctx, ps); err != nil {
		return err
	}
	if err := p.ingestRedHat(ctx, ps); err != nil {
		return err
	}
	if ps.done(SrcEPSS) && ps.ok[SrcRedHat] { // a Red Hat pass counts whatever its lookups gave
		p.seq++
		p.dailyAt = p.seq
	}
	if err := p.ingestCycles(ctx, ps); err != nil {
		return err
	}
	if err := p.judgeAll(ctx, ps); err != nil {
		return err
	}
	if err := p.o.Store.PutSnapshot(ctx, ps.now.UTC().Format(time.DateOnly)); err != nil {
		return err
	}
	ps.changed = true
	if err := p.network(ctx, ps, fetch); err != nil {
		return err
	}
	return ps.finish(ctx)
}
