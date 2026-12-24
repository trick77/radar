package poll

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/radar/internal/alert"
	"github.com/trick77/radar/internal/source/asblocks"
	"github.com/trick77/radar/internal/source/ipfeed"
	"github.com/trick77/radar/internal/store"
)

// fakeNet is a NetworkSources and a Resolver answering from maps.
type fakeNet struct {
	mu         sync.Mutex
	entries    map[string][]ipfeed.Entry // by feed; a missing one was never fetched
	loadErr    map[string]error
	refreshErr map[string]error // by feed name or SrcASBlocks
	refreshed  map[string]int   // calls, by the same names
	intervals  map[string]time.Duration
	networks   []asblocks.Network // nil = no archive
	matchErr   error
	matches    int
	replaced   bool // what RefreshNetworks answers
	hosts      map[string][]string
	suffix     string // a search suffix, tried for a name without the final dot
	onLoad     func() // called while a pass reads its feeds
	hostErr    error
	minEntries int
}

func (f *fakeNet) Feeds() []ipfeed.Feed {
	return []ipfeed.Feed{
		{Name: ipfeed.BlocklistDE, Interval: time.Hour, MinEntries: f.minEntries},
		{Name: ipfeed.IPsum, Interval: time.Hour, MinEntries: f.minEntries},
		{Name: ipfeed.DropV4, Kind: ipfeed.NetworkInfo, Interval: 24 * time.Hour},
	}
}

func (f *fakeNet) RefreshFeed(_ context.Context, feed ipfeed.Feed, _ time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refreshed[feed.Name]++
	f.intervals[feed.Name] = feed.Interval
	return false, f.refreshErr[feed.Name]
}

func (f *fakeNet) LoadFeed(feed ipfeed.Feed) ([]ipfeed.Entry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.onLoad != nil {
		f.onLoad()
	}
	if err := f.loadErr[feed.Name]; err != nil {
		return nil, err
	}
	es, ok := f.entries[feed.Name]
	if !ok {
		return nil, fmt.Errorf("%s: %w", feed.Name, ipfeed.ErrNotFetched)
	}
	return es, nil
}

func (f *fakeNet) RefreshNetworks(context.Context, time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refreshed[SrcASBlocks]++
	return f.replaced, f.refreshErr[SrcASBlocks]
}

func (f *fakeNet) MatchNetworks(subjects []netip.Prefix) ([]asblocks.Network, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.matches++
	if f.matchErr != nil {
		return nil, f.matchErr
	}
	if f.networks == nil {
		return nil, asblocks.ErrNotFetched
	}
	var out []asblocks.Network
	for _, n := range f.networks {
		if slices.ContainsFunc(subjects, n.Prefix.Overlaps) {
			out = append(out, n)
		}
	}
	return out, nil
}

func (f *fakeNet) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hostErr != nil {
		return nil, f.hostErr
	}
	name, rooted := strings.CutSuffix(host, ".")
	addrs := f.hosts[name]
	if len(addrs) == 0 && !rooted {
		addrs = f.hosts[name+f.suffix]
	}
	var out []netip.Addr
	for _, a := range addrs {
		out = append(out, netip.MustParseAddr(a))
	}
	return out, nil
}

// list makes the feed's cached file hold rows of "prefix" or "prefix|detail".
func (f *fakeNet) list(feed string, rows ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	es := []ipfeed.Entry{}
	for _, row := range rows {
		text, detail, _ := strings.Cut(row, "|")
		p, err := parseSubject(text)
		if err != nil {
			panic(err)
		}
		es = append(es, ipfeed.Entry{Prefix: p, Detail: detail})
	}
	f.entries[feed] = es
}

func (f *fakeNet) refreshes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.refreshed {
		n += c
	}
	return n
}

type netEnv struct {
	*env
	net *fakeNet
}

func newNetEnv(t *testing.T) *netEnv {
	t.Helper()
	e := &netEnv{env: newEnv(t), net: &fakeNet{entries: map[string][]ipfeed.Entry{}, loadErr: map[string]error{},
		refreshErr: map[string]error{}, refreshed: map[string]int{}, intervals: map[string]time.Duration{},
		hosts: map[string][]string{}}}
	e.p = New(Options{Store: e.st, Sources: e.src, Network: e.net, Resolver: e.net, Now: e.clk.Now,
		OnChange: func() { e.changes.Add(1) }})
	return e
}

func (e *netEnv) watch(t *testing.T, kind, value string) store.NetEntry {
	t.Helper()
	en, err := e.st.AddNetEntry(ctx, kind, value, "", e.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	return en
}

func (e *netEnv) entry(t *testing.T, id int64) store.NetEntry {
	t.Helper()
	en, ok, err := e.st.NetEntry(ctx, id)
	if err != nil || !ok {
		t.Fatalf("entry %d: %v, %v", id, ok, err)
	}
	return en
}

// open describes the open listings, by subject: "subject feed(detail) feed(detail)", gone feeds left out.
func (e *netEnv) open(t *testing.T) []string {
	t.Helper()
	ls, err := e.st.NetListings(ctx, store.NetListingQuery{})
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, l := range ls {
		s := l.Subject
		for _, f := range l.Feeds {
			if f.GoneAt == nil {
				s += " " + f.Feed + "(" + f.Detail + ")"
			}
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func (e *netEnv) wantOpen(t *testing.T, want ...string) {
	t.Helper()
	if got := e.open(t); !slices.Equal(got, want) {
		t.Errorf("open listings = %q, want %q", got, want)
	}
}

func (e *netEnv) wantActivity(t *testing.T, kind string, want ...string) {
	t.Helper()
	var got []string
	for _, a := range e.activity(t, kind) {
		got = append(got, a.Text)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("%s activity = %q, want %q", kind, got, want)
	}
}

func (e *netEnv) networks(t *testing.T) []store.NetNetwork {
	t.Helper()
	ns, err := e.st.NetNetworks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return ns
}

func TestNetwork_entriesOnOneAddressShareAListing(t *testing.T) {
	e := newNetEnv(t)
	e.watch(t, store.NetKindDomain, "www.example.org")
	e.watch(t, store.NetKindAddress, "203.0.113.7")
	e.net.hosts["www.example.org"] = []string{"::ffff:203.0.113.7", "10.0.0.1"}
	e.net.list(ipfeed.BlocklistDE, "203.0.113.7", "203.0.113.8")
	e.run(t, e.p.PassFast)
	e.wantOpen(t, "203.0.113.7 blocklist_de()")
	e.wantActivity(t, "listing-new", "203.0.113.7 listed on blocklist_de")

	// Nothing new: no event, no activity.
	before := e.changes.Load()
	e.run(t, e.p.PassFast)
	if got := e.changes.Load(); got != before {
		t.Errorf("%d changes from a pass that found nothing new", got-before)
	}
	e.wantActivity(t, "listing-new", "203.0.113.7 listed on blocklist_de")
}

func TestNetwork_subjects(t *testing.T) {
	for name, tc := range map[string]struct {
		kind, value, row string
		want             []string
	}{
		"address in a subnet": {store.NetKindSubnet, "203.0.113.0/24", "203.0.113.9|on 2 lists",
			[]string{"203.0.113.9 ipsum(on 2 lists)"}},
		"segment in a subnet": {store.NetKindSubnet, "203.0.113.0/24", "203.0.113.128/25",
			[]string{"203.0.113.128/25 ipsum()"}},
		"the subnet itself": {store.NetKindSubnet, "203.0.113.0/24", "203.0.113.0/24",
			[]string{"203.0.113.0/24 ipsum()"}},
		"prefix over a subnet": {store.NetKindSubnet, "203.0.113.0/24", "203.0.112.0/20|x",
			[]string{"203.0.113.0/24 ipsum(x, 203.0.112.0/20)"}},
		"prefix over an address": {store.NetKindAddress, "203.0.113.7", "203.0.113.0/24",
			[]string{"203.0.113.7 ipsum(203.0.113.0/24)"}},
		"IPv6 address in a subnet": {store.NetKindSubnet, "2001:db8::/32", "2001:db8::7",
			[]string{"2001:db8::7 ipsum()"}},
		"other address": {store.NetKindAddress, "203.0.113.7", "203.0.113.70", nil},
	} {
		t.Run(name, func(t *testing.T) {
			e := newNetEnv(t)
			e.watch(t, tc.kind, tc.value)
			e.net.list(ipfeed.IPsum, tc.row)
			e.run(t, e.p.PassFast)
			e.wantOpen(t, tc.want...)
		})
	}
}

func TestNetwork_mostSpecificEntryGivesTheDetail(t *testing.T) {
	e := newNetEnv(t)
	e.watch(t, store.NetKindAddress, "203.0.113.7")
	e.net.list(ipfeed.IPsum, "203.0.113.0/24", "203.0.113.7|on 3 lists", "203.0.112.0/20")
	e.run(t, e.p.PassFast)
	e.wantOpen(t, "203.0.113.7 ipsum(on 3 lists)")
}

func TestNetwork_feedsJoinAndLeave(t *testing.T) {
	e := newNetEnv(t)
	e.watch(t, store.NetKindAddress, "203.0.113.7")
	e.net.list(ipfeed.BlocklistDE, "203.0.113.7")
	e.net.list(ipfeed.IPsum, "198.51.100.1")
	e.run(t, e.p.PassFast)

	e.net.list(ipfeed.IPsum, "203.0.113.7|on 1 list")
	e.run(t, e.p.PassFast)
	e.wantOpen(t, "203.0.113.7 blocklist_de() ipsum(on 1 list)")
	e.wantActivity(t, "listing-feed", "203.0.113.7 also listed on ipsum")

	e.net.list(ipfeed.BlocklistDE, "198.51.100.1")
	e.run(t, e.p.PassFast)
	e.wantOpen(t, "203.0.113.7 ipsum(on 1 list)")
	e.wantActivity(t, "listing-resolved")

	// The feed coming back is no further feed, but the UI has to hear of it.
	before := e.changes.Load()
	e.net.list(ipfeed.BlocklistDE, "203.0.113.7")
	e.run(t, e.p.PassFast)
	e.wantActivity(t, "listing-feed", "203.0.113.7 also listed on ipsum")
	if e.changes.Load() == before {
		t.Error("no change reported for a returned feed")
	}

	e.net.list(ipfeed.BlocklistDE, "198.51.100.1")
	e.net.list(ipfeed.IPsum, "198.51.100.1")
	e.run(t, e.p.PassFast)
	e.wantOpen(t)
	e.wantActivity(t, "listing-resolved", "203.0.113.7 no longer listed")
}

func TestNetwork_unusableFeedDelistsNothing(t *testing.T) {
	e := newNetEnv(t)
	e.watch(t, store.NetKindAddress, "203.0.113.7")
	e.net.list(ipfeed.BlocklistDE, "203.0.113.7", "198.51.100.1")
	e.net.list(ipfeed.IPsum, "198.51.100.1", "198.51.100.2")
	e.run(t, e.p.PassFast)
	const listed = "203.0.113.7 blocklist_de()"

	e.net.loadErr[ipfeed.BlocklistDE] = errors.New("read error")
	e.run(t, e.p.PassFast)
	e.wantOpen(t, listed)
	if s := e.state(t, ipfeed.BlocklistDE); s.LastErr == nil {
		t.Error("the unreadable feed is not recorded as failed")
	}

	e.net.loadErr[ipfeed.BlocklistDE] = ipfeed.ErrNotFetched
	e.run(t, e.p.PassFast)
	e.wantOpen(t, listed)

	delete(e.net.loadErr, ipfeed.BlocklistDE)
	e.net.minEntries = 2
	e.net.list(ipfeed.BlocklistDE)
	e.run(t, e.p.PassFast)
	e.wantOpen(t, listed)

	// A failed download: the old file still counts, the source is failing.
	e.net.list(ipfeed.BlocklistDE, "203.0.113.7", "198.51.100.1")
	e.net.refreshErr[ipfeed.BlocklistDE] = errors.New("status 502")
	e.net.refreshErr[SrcASBlocks] = errors.New("status 503")
	e.run(t, e.p.PassSlow)
	e.wantOpen(t, listed)
	for _, src := range []string{ipfeed.BlocklistDE, SrcASBlocks} {
		if s := e.state(t, src); !strings.Contains(s.ErrText, "status 50") {
			t.Errorf("%s: error = %q", src, s.ErrText)
		}
	}
	if s := e.state(t, ipfeed.IPsum); s.LastOK == nil || s.LastErr != nil {
		t.Errorf("ipsum state = %+v, want ok", s)
	}
}

func TestNetwork_neighboursAndDropNeverList(t *testing.T) {
	e := newNetEnv(t)
	alerter := alert.New(alert.Options{Store: e.st, Now: e.clk.Now, Secret: []byte("secret")})
	e.p.o.AfterPass = func(ctx context.Context) {
		if err := alerter.Run(ctx); err != nil {
			t.Error(err)
		}
	}
	addr := e.watch(t, store.NetKindAddress, "203.0.113.7")
	subnet := e.watch(t, store.NetKindSubnet, "198.51.100.0/24")
	e.watch(t, store.NetKindAddress, "203.0.113.8") // in the same announced network as the first
	e.net.networks = []asblocks.Network{
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), ASN: 64500, Name: "Example Hosting"},
		{Prefix: netip.MustParsePrefix("203.0.0.0/16"), ASN: 64501, Name: "Upstream"},
		{Prefix: netip.MustParsePrefix("198.51.0.0/16"), ASN: 64502, Name: "Other"},
	}
	e.net.list(ipfeed.BlocklistDE, "203.0.113.50", "203.0.113.51", "198.51.7.7")
	e.net.list(ipfeed.IPsum, "203.0.113.50|on 4 lists")
	// SBL1 has the first network whole, SBL2 and SBL3 only parts of the other.
	e.net.list(ipfeed.DropV4, "203.0.112.0/23|SBL1", "198.51.100.0/25|SBL2", "198.51.7.0/24|SBL3")
	e.scan(t)

	e.wantOpen(t)
	e.wantActivity(t, "listing-new")
	if al, err := e.st.PendingAlerts(ctx); err != nil || len(al) != 0 {
		t.Errorf("alerts = %+v, %v, want none", al, err)
	}
	want := []store.NetNetwork{
		{Prefix: "198.51.0.0/16", ASN: 64502, ASName: "Other", Listed: 1, Cells: cells(1)},
		{Prefix: "203.0.113.0/24", ASN: 64500, ASName: "Example Hosting", Listed: 2, DropID: "SBL1",
			Cells: cells(12, 12)},
	}
	if got := e.networks(t); !reflect.DeepEqual(got, want) {
		t.Errorf("networks = %+v, want %+v", got, want)
	}
	for id, sbl := range map[int64]string{addr.ID: "SBL1", subnet.ID: "SBL2"} {
		if as := e.entry(t, id).Addresses; len(as) != 1 || as[0].DropID != sbl {
			t.Errorf("addresses = %+v, want DROP %s", as, sbl)
		}
	}
	if e.net.matches != 1 {
		t.Errorf("archive read %d times for the same subjects, want once", e.net.matches)
	}

	// An own address listed next to them does alert, and counts as own.
	e.net.list(ipfeed.BlocklistDE, "203.0.113.50", "203.0.113.7")
	e.run(t, e.p.PassFast)
	e.wantOpen(t, "203.0.113.7 blocklist_de()")
	l, _, err := e.st.OpenNetListing(ctx, "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	if al, err := e.st.AlertsForListing(ctx, l.ID); err != nil || len(al) != 1 {
		t.Errorf("alerts of the own listing = %+v, %v, want one", al, err)
	}
	if n := e.networks(t)[1]; n.Listed != 2 || n.Own != 1 {
		t.Errorf("network = %+v, want 2 listed, 1 own", n)
	}

	// Without the DROP file the marks stay, with an empty one they go.
	delete(e.net.entries, ipfeed.DropV4)
	e.run(t, e.p.PassFast)
	if a, n := e.entry(t, addr.ID).Addresses[0], e.networks(t)[1]; a.DropID != "SBL1" || n.DropID != "SBL1" {
		t.Errorf("DROP marks without the file = %q, %q, want SBL1", a.DropID, n.DropID)
	}
	e.net.list(ipfeed.DropV4)
	e.run(t, e.p.PassFast)
	if a, n := e.entry(t, addr.ID).Addresses[0], e.networks(t)[1]; a.DropID != "" || n.DropID != "" {
		t.Errorf("DROP marks = %q, %q, want none", a.DropID, n.DropID)
	}
}

func TestNetwork_archiveReads(t *testing.T) {
	e := newNetEnv(t)
	en := e.watch(t, store.NetKindAddress, "203.0.113.7")
	e.net.networks = []asblocks.Network{{Prefix: netip.MustParsePrefix("203.0.113.0/24"), ASN: 64500, Name: "A"}}
	e.run(t, e.p.PassFast)

	// Another subject needs the archive again; unreadable, the stored rows stay.
	e.watch(t, store.NetKindAddress, "198.51.100.1")
	e.net.matchErr = errors.New("damaged")
	e.run(t, e.p.PassFast)
	if got := e.networks(t); len(got) != 1 || e.net.matches != 2 {
		t.Errorf("networks = %+v after %d reads, want the stored one after 2", got, e.net.matches)
	}
	if s := e.state(t, SrcASBlocks); s.ErrText != "damaged" {
		t.Errorf("error = %q", s.ErrText)
	}
	e.net.matchErr = nil
	e.run(t, e.p.PassFast)

	// So does a new archive.
	e.net.replaced = true
	e.net.networks = []asblocks.Network{{Prefix: netip.MustParsePrefix("203.0.113.0/24"), ASN: 64500, Name: "B"}}
	e.run(t, e.p.PassDaily)
	if got := e.networks(t); len(got) != 1 || got[0].ASName != "B" || e.net.matches != 4 {
		t.Errorf("networks = %+v after %d reads, want B after 4", got, e.net.matches)
	}

	// Nothing watched, no networks.
	for _, x := range []int64{en.ID, en.ID + 1} {
		if _, err := e.st.DeleteNetEntry(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	e.run(t, e.p.PassFast)
	if got := e.networks(t); len(got) != 0 {
		t.Errorf("networks = %+v with nothing watched", got)
	}
}

func TestNetwork_domainMovesAndEntryDeleted(t *testing.T) {
	e := newNetEnv(t)
	en := e.watch(t, store.NetKindDomain, "www.example.org")
	e.net.hosts["www.example.org"] = []string{"203.0.113.7"}
	e.net.list(ipfeed.BlocklistDE, "203.0.113.7", "203.0.113.9")
	e.run(t, e.p.PassFast)
	e.wantOpen(t, "203.0.113.7 blocklist_de()")

	e.net.hosts["www.example.org"] = []string{"203.0.113.9"}
	e.run(t, e.p.PassFast)
	e.clk.add(store.NetAddressGrace)
	e.run(t, e.p.PassFast)
	e.wantOpen(t, "203.0.113.9 blocklist_de()")
	e.wantActivity(t, "listing-resolved", "203.0.113.7 no longer watched")
	if got := e.entry(t, en.ID); len(got.Earlier) != 1 || got.Earlier[0].Address != "203.0.113.7" {
		t.Errorf("earlier addresses = %+v", got.Earlier)
	}

	if _, err := e.st.DeleteNetEntry(ctx, en.ID); err != nil {
		t.Fatal(err)
	}
	e.run(t, e.p.PassFast)
	e.wantOpen(t)
}

// Every answer has only some of the addresses: the listing stays one episode.
func TestNetwork_rotatingAnswersKeepTheListing(t *testing.T) {
	e := newNetEnv(t)
	en := e.watch(t, store.NetKindDomain, "www.example.org")
	e.net.list(ipfeed.BlocklistDE, "203.0.113.7")
	for i := range 8 {
		e.net.hosts["www.example.org"] = []string{[]string{"203.0.113.7", "203.0.113.9"}[i%2]}
		e.run(t, e.p.PassFast)
		e.clk.add(store.NetAddressGrace / 3)
	}
	e.wantOpen(t, "203.0.113.7 blocklist_de()")
	e.wantActivity(t, "listing-new", "203.0.113.7 listed on blocklist_de")
	e.wantActivity(t, "listing-resolved")
	if got := e.entry(t, en.ID); len(got.Addresses) != 2 || len(got.Earlier) != 0 {
		t.Errorf("entry = %+v, want both addresses current", got)
	}
}

// The API deletes an entry while the pass reads the feeds: what only it led to is not listed.
func TestNetwork_entryDeletedDuringThePass(t *testing.T) {
	e := newNetEnv(t)
	gone := e.watch(t, store.NetKindAddress, "203.0.113.7")
	e.watch(t, store.NetKindAddress, "203.0.113.8")
	e.net.list(ipfeed.BlocklistDE, "203.0.113.7", "203.0.113.8")
	e.net.onLoad = func() {
		if _, err := e.st.DeleteNetEntry(ctx, gone.ID); err != nil {
			t.Error(err)
		}
	}
	e.run(t, e.p.PassFast)
	e.wantOpen(t, "203.0.113.8 blocklist_de()")
	e.wantActivity(t, "listing-new", "203.0.113.8 listed on blocklist_de")
}

// Without a block list nothing is known about a network: neither "none listed" nor a lower count than before.
func TestNetwork_countsNeedAFeed(t *testing.T) {
	e := newNetEnv(t)
	e.watch(t, store.NetKindAddress, "203.0.113.7")
	e.net.networks = []asblocks.Network{{Prefix: netip.MustParsePrefix("203.0.113.0/24"), ASN: 64500, Name: "Example"}}
	e.scan(t)
	want := store.NetNetwork{Prefix: "203.0.113.0/24", ASN: 64500, ASName: "Example", Listed: -1}
	check := func(when string) {
		t.Helper()
		if got := e.networks(t); !reflect.DeepEqual(got, []store.NetNetwork{want}) {
			t.Errorf("%s: networks = %+v, want %+v", when, got, want)
		}
	}
	check("before the first feed")

	e.net.list(ipfeed.IPsum, "203.0.113.7", "203.0.113.50")
	e.run(t, e.p.PassFast)
	// The other block list was never read: what the one has is a part of the count.
	want.Listed, want.Own, want.Cells, want.Partial = 2, 1, cells(1, 12), true
	check("with a feed")

	delete(e.net.entries, ipfeed.IPsum)
	e.run(t, e.p.PassFast)
	check("feeds gone")

	e.net.list(ipfeed.IPsum, "198.51.100.1")
	e.run(t, e.p.PassFast)
	want.Listed, want.Own, want.Cells = 0, 0, cells()
	check("nothing listed")

	// The other block list was never read: the counts are no day of the trend.
	if days, err := e.st.NetNetworkDays(ctx, ""); err != nil || len(days) != 0 {
		t.Errorf("days without every block list = %+v, %v, want none", days, err)
	}
}

// cells are the 64 parts of a network with one feed entry in each of at.
func cells(at ...int) []int {
	out := make([]int, 64)
	for _, i := range at {
		out[i]++
	}
	return out
}

// near is how many feed entries of others are around the entry's addresses.
func (e *netEnv) near(t *testing.T, id int64) []int {
	t.Helper()
	out := []int{}
	for _, a := range e.entry(t, id).Addresses {
		if a.Near == nil {
			out = append(out, -1)
		} else {
			out = append(out, *a.Near)
		}
	}
	return out
}

func TestNetwork_dayCountsAndNeighbourhood(t *testing.T) {
	e := newNetEnv(t)
	addr := e.watch(t, store.NetKindAddress, "203.0.118.47")
	narrow := e.watch(t, store.NetKindSubnet, "203.0.119.128/25")
	wide := e.watch(t, store.NetKindSubnet, "198.51.96.0/22")
	six := e.watch(t, store.NetKindAddress, "2001:db8:40::20")
	e.net.networks = []asblocks.Network{
		{Prefix: netip.MustParsePrefix("203.0.112.0/20"), ASN: 64500},
		{Prefix: netip.MustParsePrefix("198.51.96.0/19"), ASN: 64501},
	}
	// Around the address: two of others, one of them on both lists, and its own. Around the narrow subnet: one in
	// the other half of its /24; the one inside it is its own. The wide subnet has no neighbourhood.
	e.net.list(ipfeed.BlocklistDE, "203.0.118.47", "203.0.118.9", "203.0.118.200", "203.0.119.7", "203.0.119.130",
		"203.0.127.255", "198.51.97.1", "198.51.120.1", "2001:db8:40:1::9", "2001:db8:41::9")
	e.net.list(ipfeed.IPsum, "203.0.118.9")
	e.scan(t)

	for id, want := range map[int64]int{addr.ID: 2, narrow.ID: 1, wide.ID: -1, six.ID: 1} {
		if got := e.near(t, id); !slices.Equal(got, []int{want}) {
			t.Errorf("near of entry %d = %v, want %d", id, got, want)
		}
	}
	// A /20 is cut into parts of 64 addresses, a /19 into parts of 128.
	want := []store.NetNetwork{
		{Prefix: "198.51.96.0/19", ASN: 64501, Listed: 2, Own: 1, Cells: cells(2, 48)},
		{Prefix: "203.0.112.0/20", ASN: 64500, Listed: 6, Own: 2, Cells: cells(24, 24, 27, 28, 30, 63)},
	}
	if got := e.networks(t); !reflect.DeepEqual(got, want) {
		t.Errorf("networks = %+v, want %+v", got, want)
	}
	days := func() []string {
		t.Helper()
		ds, err := e.st.NetNetworkDays(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, d := range ds {
			if d.Prefix == "203.0.112.0/20" {
				out = append(out, fmt.Sprintf("%s %d/%d", d.Day, d.Listed, d.Own))
			}
		}
		return out
	}
	today := e.clk.Now().UTC().Format(time.DateOnly)
	if got := days(); !slices.Equal(got, []string{today + " 6/2"}) {
		t.Errorf("days = %q", got)
	}

	// A quiet day is a day too, though nothing changed and nothing is told.
	e.clk.add(24 * time.Hour)
	before := e.changes.Load()
	e.run(t, e.p.PassFast)
	tomorrow := e.clk.Now().UTC().Format(time.DateOnly)
	if got := days(); !slices.Equal(got, []string{today + " 6/2", tomorrow + " 6/2"}) {
		t.Errorf("days after a quiet day = %q", got)
	}
	if got := e.changes.Load(); got != before {
		t.Errorf("%d changes from a quiet day", got-before)
	}

	// The later count of a day replaces the earlier one.
	e.net.list(ipfeed.IPsum, "203.0.118.9", "203.0.113.1")
	e.run(t, e.p.PassFast)
	if got := days(); !slices.Equal(got, []string{today + " 6/2", tomorrow + " 7/2"}) {
		t.Errorf("days after a second count = %q", got)
	}

	// With a block list missing the networks show what the other has, the day keeps its full count, and the
	// neighbourhood follows the page.
	delete(e.net.entries, ipfeed.BlocklistDE)
	e.run(t, e.p.PassFast)
	if n := e.networks(t)[1]; n.Listed != 2 || !n.Partial {
		t.Errorf("network with one block list = %+v, want 2 listed, a part of the count", n)
	}
	if got := days(); !slices.Equal(got, []string{today + " 6/2", tomorrow + " 7/2"}) {
		t.Errorf("days with a block list missing = %q", got)
	}
	if got := e.near(t, addr.ID); !slices.Equal(got, []int{1}) {
		t.Errorf("near with one block list = %v, want 1", got)
	}

	// No block list at all says nothing: the neighbourhood stays.
	delete(e.net.entries, ipfeed.IPsum)
	e.run(t, e.p.PassFast)
	if got := e.near(t, addr.ID); !slices.Equal(got, []int{1}) {
		t.Errorf("near without a block list = %v, want 1", got)
	}
	if n := e.networks(t)[1]; n.Listed != 2 || !n.Partial {
		t.Errorf("network without a block list = %+v, want the part it had", n)
	}

	// With both back the count is whole again.
	e.net.list(ipfeed.BlocklistDE, "203.0.118.9")
	e.net.list(ipfeed.IPsum, "203.0.118.9")
	e.run(t, e.p.PassFast)
	if n := e.networks(t)[1]; n.Listed != 1 || n.Partial {
		t.Errorf("network with both block lists = %+v, want 1 listed, the whole count", n)
	}
}

func TestNetwork_lastCheckedNeedsAFeed(t *testing.T) {
	e := newNetEnv(t)
	addr := e.watch(t, store.NetKindAddress, "203.0.113.7")
	dead := e.watch(t, store.NetKindDomain, "gone.example.org")
	e.net.list(ipfeed.DropV4, "198.51.100.0/24|SBL1") // network information is no check
	e.run(t, e.p.PassFast)
	if got := e.entry(t, addr.ID).LastChecked; got != nil {
		t.Errorf("checked %v without a block list", got)
	}

	before := e.changes.Load()
	e.net.list(ipfeed.IPsum, "198.51.100.1")
	e.run(t, e.p.PassFast)
	first := e.clk.Now()
	if got := e.entry(t, addr.ID).LastChecked; got == nil || !got.Equal(first) {
		t.Errorf("checked = %v, want %v", got, first)
	}
	if e.changes.Load() == before {
		t.Error("no change reported for the first check")
	}
	if got := e.entry(t, dead.ID); got.LastChecked != nil || got.Error == "" {
		t.Errorf("domain without an address = %+v, want an error and no check", got)
	}

	// Feeds gone: the time of the last real check stays.
	delete(e.net.entries, ipfeed.IPsum)
	e.clk.add(time.Hour)
	e.run(t, e.p.PassFast)
	if got := e.entry(t, addr.ID).LastChecked; got == nil || !got.Equal(first) {
		t.Errorf("checked = %v, want still %v", got, first)
	}
}

func TestNetwork_searchSuffixDoesNotAnswer(t *testing.T) {
	e := newNetEnv(t)
	en := e.watch(t, store.NetKindDomain, "gone.example.org")
	e.net.suffix = ".corp.example"
	e.net.hosts["gone.example.org.corp.example"] = []string{"203.0.113.7"}
	e.run(t, e.p.PassFast)
	if got := e.entry(t, en.ID); len(got.Addresses) != 0 || got.Error == "" {
		t.Errorf("entry = %+v, want an error and no address", got)
	}
}

func TestNetwork_resolverErrorKeepsAddresses(t *testing.T) {
	e := newNetEnv(t)
	en := e.watch(t, store.NetKindDomain, "www.example.org")
	e.net.hosts["www.example.org"] = []string{"203.0.113.7"}
	e.net.list(ipfeed.BlocklistDE, "203.0.113.7")
	e.run(t, e.p.PassFast)

	check := func(wantErr string) {
		t.Helper()
		e.run(t, e.p.PassFast)
		got := e.entry(t, en.ID)
		if got.Error != wantErr || len(got.Addresses) != 1 || got.Addresses[0].Address != "203.0.113.7" ||
			got.LastChecked == nil || !got.LastChecked.Equal(e.clk.Now()) {
			t.Errorf("entry = %+v, want its address kept and error %q", got, wantErr)
		}
		e.wantOpen(t, "203.0.113.7 blocklist_de()")
	}
	e.net.hostErr = errors.New("no such host")
	check("no such host")
	e.net.hostErr = nil
	e.net.hosts["www.example.org"] = []string{"10.0.0.1", "127.0.0.1", "100.64.0.1", "fe80::1", "fd00::1"}
	check("www.example.org has no public address")
	e.net.hosts["www.example.org"] = []string{"203.0.113.7"}
	check("")
}

func TestNetwork_domainAddressesCapped(t *testing.T) {
	e := newNetEnv(t)
	en := e.watch(t, store.NetKindDomain, "cdn.example.org")
	for i := 40; i > 0; i-- {
		e.net.hosts["cdn.example.org"] = append(e.net.hosts["cdn.example.org"], fmt.Sprintf("203.0.113.%d", i))
	}
	e.run(t, e.p.PassFast)
	as := e.entry(t, en.ID).Addresses
	if len(as) != maxDomainAddrs || slices.ContainsFunc(as, func(a store.NetEntryAddress) bool {
		return a.Address == "203.0.113.17"
	}) {
		t.Errorf("addresses = %+v, want the first %d", as, maxDomainAddrs)
	}
}

// Only the timed slow and daily passes may download.
func TestNetwork_refreshes(t *testing.T) {
	e := newNetEnv(t)
	e.watch(t, store.NetKindAddress, "203.0.113.7")
	e.run(t, e.p.PassFast)
	e.p.Kick(true)
	e.p.kicked(ctx)
	if n := e.net.refreshes(); n != 0 {
		t.Errorf("%d refreshes from a fast and a fully kicked pass, want none", n)
	}
	if s := e.state(t, SrcKEV); s.LastOK == nil {
		t.Error("the full kick ran no slow pass")
	}
	e.run(t, e.p.PassSlow)
	e.run(t, e.p.PassDaily)
	for src, want := range map[string]int{ipfeed.BlocklistDE: 1, ipfeed.IPsum: 1, ipfeed.DropV4: 2, SrcASBlocks: 2} {
		if got := e.net.refreshed[src]; got != want {
			t.Errorf("%s: %d refreshes, want %d", src, got, want)
		}
	}
	if d, l := e.net.intervals[ipfeed.DropV4], e.net.intervals[ipfeed.IPsum]; d != 24*time.Hour || l >= time.Hour {
		t.Errorf("intervals: DROP %v, IPsum %v, want DROP's untouched and IPsum's a little shorter", d, l)
	}
}

func TestNetwork_runChecksEntriesAfterAKick(t *testing.T) {
	e := newNetEnv(t)
	passes := make(chan struct{}, 16)
	p := New(Options{Store: e.st, Sources: e.src, Network: e.net, Resolver: e.net, Now: e.clk.Now, Fast: time.Hour,
		Slow: time.Hour, Daily: time.Hour, KickFloor: time.Nanosecond,
		AfterPass: func(context.Context) { passes <- struct{}{} }})
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- p.Run(rctx) }()
	for range 3 {
		waittest.Recv(t, "the first scan", passes)
	}
	before := e.net.refreshes()
	e.net.list(ipfeed.BlocklistDE, "203.0.113.7")
	e.watch(t, store.NetKindAddress, "203.0.113.7")
	p.Kick(false)
	waittest.Recv(t, "the kicked pass", passes)
	e.wantOpen(t, "203.0.113.7 blocklist_de()")
	if got := e.net.refreshes(); got != before {
		t.Errorf("%d refreshes from the kicked pass, want none", got-before)
	}
	cancel()
	if err := waittest.Recv(t, "Run returning", done); err != nil {
		t.Errorf("Run = %v", err)
	}
}

// The real sources on an empty directory: nothing cached yet, nothing asked.
func TestNetworkSources(t *testing.T) {
	s := NewNetworkSources(t.TempDir())
	for _, f := range s.Feeds() {
		if _, err := s.LoadFeed(f); !errors.Is(err, ipfeed.ErrNotFetched) {
			t.Errorf("%s: err = %v, want ErrNotFetched", f.Name, err)
		}
	}
	if _, err := s.MatchNetworks(nil); !errors.Is(err, asblocks.ErrNotFetched) {
		t.Errorf("err = %v, want ErrNotFetched", err)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.RefreshFeed(stopped, s.Feeds()[0], time.Now()); !errors.Is(err, context.Canceled) {
		t.Errorf("RefreshFeed = %v, want canceled", err)
	}
	if _, err := s.RefreshNetworks(stopped, time.Now()); !errors.Is(err, context.Canceled) {
		t.Errorf("RefreshNetworks = %v, want canceled", err)
	}
}
