package poll

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/trick77/radar/internal/netgrid"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/source/asblocks"
	"github.com/trick77/radar/internal/source/ipfeed"
	"github.com/trick77/radar/internal/store"
)

// SrcASBlocks names the archive of announced networks in source_state; a threat feed goes by its own name.
const SrcASBlocks = "as-ip-blocks"

const (
	maxDomainAddrs = 16
	lookupTimeout  = 10 * time.Second
	lookupParallel = 8
	// archiveTimeout is for the 17 MB archive of announced networks.
	archiveTimeout = 5 * time.Minute
	// listingSlack makes a block list due a little before its interval is over: the slow pass runs at that same
	// interval, and one starting a moment early would otherwise leave the list for another full interval.
	listingSlack = 5 * time.Minute
)

// NetworkSources is what the network step reads: the threat feeds and the announced networks. The refreshes download
// only what is missing or old enough; the other methods only read the files already there.
type NetworkSources interface {
	Feeds() []ipfeed.Feed
	RefreshFeed(ctx context.Context, f ipfeed.Feed, now time.Time) (bool, error)
	// LoadFeed fails with ipfeed.ErrNotFetched when the feed has no file yet.
	LoadFeed(f ipfeed.Feed) ([]ipfeed.Entry, error)
	RefreshNetworks(ctx context.Context, now time.Time) (bool, error)
	// MatchNetworks returns the announced networks overlapping a subject; asblocks.ErrNotFetched without an archive.
	MatchNetworks(subjects []netip.Prefix) ([]asblocks.Network, error)
}

// Resolver looks up a domain's addresses; *net.Resolver is one.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type networkSources struct {
	feeds  ipfeed.Cache
	blocks asblocks.Source
}

// NewNetworkSources returns the real sources, keeping their downloads in dir.
func NewNetworkSources(dir string) NetworkSources {
	return networkSources{
		feeds: ipfeed.Cache{HTTP: source.NewClient(nil), Dir: dir},
		blocks: asblocks.Source{HTTP: source.NewClient(&http.Client{Timeout: archiveTimeout}),
			Dir: dir},
	}
}

func (s networkSources) Feeds() []ipfeed.Feed { return ipfeed.Feeds() }

func (s networkSources) RefreshFeed(ctx context.Context, f ipfeed.Feed, now time.Time) (bool, error) {
	return s.feeds.Refresh(ctx, f, now)
}

func (s networkSources) LoadFeed(f ipfeed.Feed) ([]ipfeed.Entry, error) { return s.feeds.Load(f) }

func (s networkSources) RefreshNetworks(ctx context.Context, now time.Time) (bool, error) {
	return s.blocks.Refresh(ctx, now)
}

func (s networkSources) MatchNetworks(subjects []netip.Prefix) ([]asblocks.Network, error) {
	return s.blocks.Match(subjects)
}

// announced remembers the last read of the archive, which takes seconds: it is read again only for other subjects or
// a new archive.
type announced struct {
	ok       bool
	subjects []netip.Prefix
	networks []asblocks.Network
}

// watchedNet is a watched address (as a /32 or /128) or subnet.
type watchedNet struct {
	prefix netip.Prefix
	// text is the subject as stored with the entries.
	text string
	// drops are the SBL ids stored with it, one per entry leading to it.
	drops []string
	// entries are the entries leading to it.
	entries []store.NetEntry
}

// feedMatch is a feed entry that lists a watched subject or a part of it.
type feedMatch struct {
	feed  string
	entry ipfeed.Entry
	w     watchedNet
}

// netHit is why a feed lists a subject; bits is the length of the feed entry's prefix.
type netHit struct {
	detail string
	bits   int
}

// networkFetch says what a pass may download for the network step.
type networkFetch int

const (
	fetchNone networkFetch = iota
	// fetchInfo is Spamhaus DROP and the archive of announced networks.
	fetchInfo
	fetchAll
)

// network checks the operator's own addresses against the threat feeds. The downloads are gated by the age of the
// cached files, whatever the pass.
func (p *Poller) network(ctx context.Context, ps *pass, fetch networkFetch) error {
	if p.o.Network == nil {
		return nil
	}
	if err := p.refreshNetwork(ctx, ps, fetch); err != nil {
		return err
	}
	if err := p.resolveEntries(ctx, ps); err != nil {
		return err
	}
	watched, err := p.watchedNets(ctx)
	if err != nil {
		return err
	}
	return p.matchNetwork(ctx, ps, watched)
}

// refreshNetwork downloads what is due. Slow passes ask for everything, not only the block lists: a daily pass alone
// would skip a whole day whenever it starts a moment before the 24 hours are over.
func (p *Poller) refreshNetwork(ctx context.Context, ps *pass, fetch networkFetch) error {
	if fetch == fetchNone {
		return nil
	}
	note := func(src string, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			ps.fail(src, err)
		} else {
			ps.succeed(src)
		}
		return nil
	}
	for _, f := range p.o.Network.Feeds() {
		if f.Kind == ipfeed.Listing {
			if fetch != fetchAll {
				continue
			}
			f.Interval -= listingSlack
		}
		_, err := p.o.Network.RefreshFeed(ctx, f, ps.now)
		if err := note(f.Name, err); err != nil {
			return err
		}
	}
	replaced, err := p.o.Network.RefreshNetworks(ctx, ps.now)
	if replaced {
		p.announced.ok = false
	}
	return note(SrcASBlocks, err)
}

// resolveEntries sets the addresses every entry leads to. A domain that does not resolve keeps its last ones, an
// address missing from an answer stays for store.NetAddressGrace.
func (p *Poller) resolveEntries(ctx context.Context, ps *pass) error {
	entries, err := p.o.Store.NetEntries(ctx)
	if err != nil {
		return err
	}
	type result struct {
		addrs []string
		err   error
	}
	var (
		results = make([]result, len(entries))
		slots   = make(chan struct{}, lookupParallel)
		wg      sync.WaitGroup
	)
	for i, e := range entries {
		if e.Kind != store.NetKindDomain {
			results[i].addrs = []string{e.Value}
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			results[i].addrs, results[i].err = p.lookup(ctx, e.Value)
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	for i, e := range entries {
		if err := results[i].err; err != nil {
			if err := p.o.Store.SetNetEntryError(ctx, e.ID, e.Value, err.Error()); err != nil {
				return err
			}
			ps.changed = ps.changed || e.Error != err.Error()
			continue
		}
		changed, err := p.o.Store.SetNetEntryAddresses(ctx, e.ID, e.Value, results[i].addrs, ps.now)
		if err != nil {
			return err
		}
		ps.changed = ps.changed || changed || e.Error != ""
	}
	return nil
}

// lookup returns the public addresses of a domain, at most maxDomainAddrs; none is an error.
func (p *Poller) lookup(ctx context.Context, domain string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	// Rooted: without the dot a search suffix of resolv.conf can answer for a domain that is gone.
	ips, err := p.o.Resolver.LookupNetIP(ctx, "ip", domain+".")
	if err != nil {
		return nil, err
	}
	var public []netip.Addr
	for _, ip := range ips {
		if ip = ip.Unmap(); publicAddr(ip) {
			public = append(public, ip)
		}
	}
	if len(public) == 0 {
		return nil, fmt.Errorf("%s has no public address", domain)
	}
	slices.SortFunc(public, netip.Addr.Compare)
	public = slices.Compact(public)
	var out []string
	for _, ip := range public[:min(len(public), maxDomainAddrs)] {
		out = append(out, ip.String())
	}
	return out, nil
}

// nonPublic are the ranges netip has no predicate for.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("240.0.0.0/4"),
}

func publicAddr(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!slices.ContainsFunc(nonPublic, func(r netip.Prefix) bool { return r.Contains(ip) })
}

// watchedNets lists what the entries lead to now, each subject once, by subject.
func (p *Poller) watchedNets(ctx context.Context) ([]watchedNet, error) {
	entries, err := p.o.Store.NetEntries(ctx)
	if err != nil {
		return nil, err
	}
	byText := map[string]watchedNet{}
	for _, e := range entries {
		for _, a := range e.Addresses {
			prefix, err := parseSubject(a.Address)
			if err != nil {
				p.o.Log.Warn("network entry leads to no address", "entry", e.Value, "address", a.Address)
				continue
			}
			w := byText[a.Address]
			w.prefix, w.text, w.drops = prefix, a.Address, append(w.drops, a.DropID)
			w.entries = append(w.entries, e)
			byText[a.Address] = w
		}
	}
	var out []watchedNet
	for _, text := range slices.Sorted(maps.Keys(byText)) {
		out = append(out, byText[text])
	}
	return out, nil
}

// parseSubject reads an address or CIDR; an address becomes a /32 or /128.
func parseSubject(text string) (netip.Prefix, error) {
	if !strings.Contains(text, "/") {
		ip, err := netip.ParseAddr(text)
		if err != nil {
			return netip.Prefix{}, err
		}
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(text)
	return prefix.Masked(), err
}

// subjectText is the form a listing's subject is stored in: a single address without its length.
func subjectText(prefix netip.Prefix) string {
	if prefix.IsSingleIP() {
		return prefix.Addr().String()
	}
	return prefix.String()
}

// within reports whether inner lies in outer or equals it.
func within(inner, outer netip.Prefix) bool {
	return inner.Bits() >= outer.Bits() && outer.Contains(inner.Addr())
}

// loadFeed reads a feed's cached file; ok is false when it cannot be used, and says nothing about any address then.
func (p *Poller) loadFeed(ps *pass, f ipfeed.Feed) (entries []ipfeed.Entry, ok bool) {
	entries, err := p.o.Network.LoadFeed(f)
	if errors.Is(err, ipfeed.ErrNotFetched) {
		return nil, false
	}
	// A file cut short by a crash would delist everything.
	if err == nil && len(entries) < f.MinEntries {
		err = fmt.Errorf("cached file has only %d entries, want at least %d", len(entries), f.MinEntries)
	}
	if err != nil {
		ps.fail(f.Name, err)
		return nil, false
	}
	return entries, true
}

// matchNetwork checks the watched subjects against the cached files and updates listings, DROP marks and the
// announced networks.
func (p *Poller) matchNetwork(ctx context.Context, ps *pass, watched []watchedNet) error {
	networks, known := p.announcedNetworks(ps, watched)
	inside := make([]map[netip.Prefix]bool, len(networks)) // the distinct block list entries in each network
	for i := range inside {
		inside[i] = map[netip.Prefix]bool{}
	}
	hoods := hoodsOf(watched)
	var (
		drops    []ipfeed.Entry
		allDrops = true
		matches  []feedMatch
		loaded   = map[string]bool{}
		// allLists is false when a block list could not be read: the counts are too low then.
		allLists = true
	)
	for _, f := range p.o.Network.Feeds() {
		if len(watched) == 0 {
			break
		}
		entries, ok := p.loadFeed(ps, f)
		if f.Kind != ipfeed.Listing {
			// Network information: kept apart from the hits, it never makes a listing.
			drops, allDrops = append(drops, entries...), allDrops && ok
			continue
		}
		if !ok {
			allLists = false
			continue
		}
		loaded[f.Name] = true
		for _, e := range entries {
			for i, n := range networks {
				if within(e.Prefix, n.Prefix) {
					inside[i][e.Prefix] = true
				}
			}
			ours := false
			for _, w := range watched {
				if e.Prefix.Overlaps(w.prefix) {
					matches = append(matches, feedMatch{f.Name, e, w})
					ours = true
				}
			}
			if ours {
				continue
			}
			for _, h := range hoods {
				if within(e.Prefix, h.prefix) {
					h.near[e.Prefix] = true
				}
			}
		}
	}
	// Archive and feeds took seconds: an entry deleted meanwhile must not get a listing.
	still, err := p.watchedNets(ctx)
	if err != nil {
		return err
	}
	if err := p.updateListings(ctx, ps, still, hitsOf(matches, still), loaded); err != nil {
		return err
	}
	if len(loaded) > 0 {
		if err := p.markChecked(ctx, ps, watched); err != nil {
			return err
		}
		if err := p.markNear(ctx, ps, watched, hoods); err != nil {
			return err
		}
	}
	if err := p.markDrops(ctx, ps, watched, drops, allDrops); err != nil {
		return err
	}
	if !known {
		return nil
	}
	if len(loaded) == 0 {
		inside = nil
	}
	return p.putNetworks(ctx, ps, networks, inside, drops, allDrops, allLists)
}

// hood is the neighbourhood of a watched subject with the feed entries of others found in it.
type hood struct {
	// text is the watched subject.
	text   string
	prefix netip.Prefix
	near   map[netip.Prefix]bool
}

// hoodsOf are the neighbourhoods of the watched subjects that have one.
func hoodsOf(watched []watchedNet) []hood {
	var out []hood
	for _, w := range watched {
		if prefix, ok := netgrid.Hood(w.prefix); ok {
			out = append(out, hood{text: w.text, prefix: prefix, near: map[netip.Prefix]bool{}})
		}
	}
	return out
}

// markNear stores how many feed entries of others are around each watched subject, none for one without a
// neighbourhood. Display only: no activity, no listing.
func (p *Poller) markNear(ctx context.Context, ps *pass, watched []watchedNet, hoods []hood) error {
	counts := map[string]int{}
	for _, h := range hoods {
		counts[h.text] = len(h.near)
	}
	for _, w := range watched {
		var near *int
		if n, ok := counts[w.text]; ok {
			near = &n
		}
		changed, err := p.o.Store.SetNetAddressNear(ctx, w.text, near)
		if err != nil {
			return err
		}
		ps.changed = ps.changed || changed
	}
	return nil
}

// markChecked records that the entries leading to the subjects were matched against a feed.
func (p *Poller) markChecked(ctx context.Context, ps *pass, watched []watchedNet) error {
	var ids []int64
	for _, w := range watched {
		for _, e := range w.entries {
			ids = append(ids, e.ID)
			ps.changed = ps.changed || e.LastChecked == nil
		}
	}
	return p.o.Store.SetNetEntriesChecked(ctx, ids, ps.now)
}

// hitsOf is what the feeds list of the subjects in watched, by subject and feed.
func hitsOf(matches []feedMatch, watched []watchedNet) map[string]map[string]netHit {
	texts := map[string]bool{}
	for _, w := range watched {
		texts[w.text] = true
	}
	hits := map[string]map[string]netHit{}
	for _, m := range matches {
		if texts[m.w.text] {
			addHit(hits, m.feed, m.entry, m.w)
		}
	}
	return hits
}

// addHit notes e when it lists w or a part of it. Of several entries for one subject the most specific counts.
func addHit(hits map[string]map[string]netHit, feed string, e ipfeed.Entry, w watchedNet) {
	var subject string
	h := netHit{detail: e.Detail, bits: e.Prefix.Bits()}
	switch {
	case within(e.Prefix, w.prefix):
		subject = subjectText(e.Prefix)
	case within(w.prefix, e.Prefix):
		subject = subjectText(w.prefix)
		h.detail = e.Prefix.String()
		if e.Detail != "" {
			h.detail = e.Detail + ", " + h.detail
		}
	default:
		return
	}
	if hits[subject] == nil {
		hits[subject] = map[string]netHit{}
	}
	if old, ok := hits[subject][feed]; !ok || h.bits > old.bits {
		hits[subject][feed] = h
	}
}

// updateListings stores the hits and closes what is over: a loaded feed that no longer has the subject, a subject
// nothing watches any more.
func (p *Poller) updateListings(ctx context.Context, ps *pass, watched []watchedNet,
	hits map[string]map[string]netHit, loaded map[string]bool) error {
	st := p.o.Store
	listings, err := st.NetListings(ctx, store.NetListingQuery{})
	if err != nil {
		return err
	}
	open := map[string]store.NetListing{}
	for _, l := range listings {
		open[l.Subject] = l
	}
	// Before the drops: a subject moving from one feed to another stays one listing.
	for _, subject := range slices.Sorted(maps.Keys(hits)) {
		for _, feed := range slices.Sorted(maps.Keys(hits[subject])) {
			detail := hits[subject][feed].detail
			_, newListing, newFeed, err := st.PutNetListingFeed(ctx, subject, feed, detail, ps.now)
			if err != nil {
				return err
			}
			switch {
			case newListing:
				err = ps.activity(ctx, "listing-new", "", "", subject+" listed on "+feed)
			case newFeed:
				err = ps.activity(ctx, "listing-feed", "", "", subject+" also listed on "+feed)
			case !slices.ContainsFunc(open[subject].Feeds, func(f store.NetListingFeed) bool {
				return f.Feed == feed && f.Detail == detail && f.GoneAt == nil
			}):
				ps.changed = true
			}
			if err != nil {
				return err
			}
		}
	}
	for _, l := range listings {
		if err := p.closeListing(ctx, ps, l, watched, hits[l.Subject], loaded); err != nil {
			return err
		}
	}
	return nil
}

// closeListing takes the feeds off an open listing that no longer have its subject, and resolves one nothing watches.
func (p *Poller) closeListing(ctx context.Context, ps *pass, l store.NetListing, watched []watchedNet,
	hits map[string]netHit, loaded map[string]bool) error {
	prefix, err := parseSubject(l.Subject)
	if err != nil || !slices.ContainsFunc(watched, func(w watchedNet) bool { return within(prefix, w.prefix) }) {
		if err := p.o.Store.ResolveNetListing(ctx, l.ID, ps.now); err != nil {
			return err
		}
		return ps.activity(ctx, "listing-resolved", "", "", l.Subject+" no longer watched")
	}
	for _, f := range l.Feeds {
		if _, hit := hits[f.Feed]; hit || f.GoneAt != nil || !loaded[f.Feed] {
			continue
		}
		resolved, err := p.o.Store.DropNetListingFeed(ctx, l.ID, f.Feed, ps.now)
		if err != nil {
			return err
		}
		ps.changed = true
		if resolved {
			if err := ps.activity(ctx, "listing-resolved", "", "", l.Subject+" no longer listed"); err != nil {
				return err
			}
		}
	}
	return nil
}

// dropID is the SBL id of the most specific DROP prefix containing prefix, empty when there is none. With partly, one
// inside prefix counts too.
func dropID(drops []ipfeed.Entry, prefix netip.Prefix, partly bool) string {
	id, bits := "", -1
	for _, d := range drops {
		if d.Detail != "" && d.Prefix.Bits() > bits &&
			(within(prefix, d.Prefix) || partly && within(d.Prefix, prefix)) {
			id, bits = d.Detail, d.Prefix.Bits()
		}
	}
	return id
}

// markDrops sets the SBL id shown on the watched subjects. With a DROP list missing (all false) no mark is cleared.
func (p *Poller) markDrops(ctx context.Context, ps *pass, watched []watchedNet, drops []ipfeed.Entry, all bool) error {
	for _, w := range watched {
		id := dropID(drops, w.prefix, true)
		if id == "" && !all || !slices.ContainsFunc(w.drops, func(had string) bool { return had != id }) {
			continue
		}
		if err := p.o.Store.SetNetAddressDrop(ctx, w.text, id); err != nil {
			return err
		}
		ps.changed = true
	}
	return nil
}

// announcedNetworks returns the network around each watched subject, each once; known is false when there is no
// archive to tell.
func (p *Poller) announcedNetworks(ps *pass, watched []watchedNet) (networks []asblocks.Network, known bool) {
	if len(watched) == 0 {
		return nil, true
	}
	subjects := make([]netip.Prefix, 0, len(watched))
	for _, w := range watched {
		subjects = append(subjects, w.prefix)
	}
	if !p.announced.ok || !slices.Equal(p.announced.subjects, subjects) {
		found, err := p.o.Network.MatchNetworks(subjects)
		if err != nil {
			if !errors.Is(err, asblocks.ErrNotFetched) {
				ps.fail(SrcASBlocks, err)
			}
			return nil, false
		}
		p.announced = announced{ok: true, subjects: subjects, networks: found}
	}
	seen := map[netip.Prefix]bool{}
	for _, s := range subjects {
		if n, ok := asblocks.Best(p.announced.networks, s); ok && !seen[n.Prefix] {
			seen[n.Prefix] = true
			networks = append(networks, n)
		}
	}
	return networks, true
}

// putNetworks stores the announced networks with what is listed inside them; inside is nil when no block list could be
// read: the counts before stay. With every block list read (allLists) the counts also become those of the day: one
// list missing would draw a dip into the trend that never was. Display only: no activity, no listing.
func (p *Poller) putNetworks(ctx context.Context, ps *pass, networks []asblocks.Network,
	inside []map[netip.Prefix]bool, drops []ipfeed.Entry, allDrops, allLists bool) error {
	st := p.o.Store
	stored, err := st.NetNetworks(ctx)
	if err != nil {
		return err
	}
	listings, err := st.NetListings(ctx, store.NetListingQuery{})
	if err != nil {
		return err
	}
	own := map[string]bool{}
	for _, l := range listings {
		own[l.Subject] = true
	}
	var rows []store.NetNetwork
	for i, n := range networks {
		row := store.NetNetwork{Prefix: n.Prefix.String(), ASN: int64(n.ASN), ASName: n.Name, Listed: -1,
			DropID: dropID(drops, n.Prefix, false)}
		if inside != nil {
			row.Listed, row.Partial = len(inside[i]), !allLists
			row.Cells = make([]int, netgrid.Cells(n.Prefix))
			for e := range inside[i] {
				row.Cells[netgrid.Cell(n.Prefix, e.Addr())]++
				if own[subjectText(e)] {
					row.Own++
				}
			}
		}
		for _, s := range stored {
			if s.Prefix != row.Prefix {
				continue
			}
			if inside == nil {
				row.Listed, row.Own, row.Cells, row.Partial = s.Listed, s.Own, s.Cells, s.Partial
			}
			if row.DropID == "" && !allDrops {
				row.DropID = s.DropID
			}
		}
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b store.NetNetwork) int { return cmp.Compare(a.Prefix, b.Prefix) })
	// Also with nothing changed: a quiet day is a day of the trend.
	if inside != nil && allLists {
		if err := st.PutNetNetworkDays(ctx, rows, ps.now); err != nil {
			return err
		}
	}
	if slices.EqualFunc(rows, stored, sameNetwork) {
		return nil
	}
	ps.changed = true
	return st.PutNetNetworks(ctx, rows)
}

func sameNetwork(a, b store.NetNetwork) bool {
	return a.Prefix == b.Prefix && a.ASN == b.ASN && a.ASName == b.ASName && a.Listed == b.Listed && a.Own == b.Own &&
		a.DropID == b.DropID && a.Partial == b.Partial && slices.Equal(a.Cells, b.Cells)
}
