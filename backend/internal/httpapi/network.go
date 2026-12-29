package httpapi

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/radar/internal/alert"
	"github.com/trick77/radar/internal/netgrid"
	"github.com/trick77/radar/internal/source/ipfeed"
	"github.com/trick77/radar/internal/store"
)

const (
	// entryBodyLimit bounds the body that adds an entry.
	entryBodyLimit = 4 << 10
	// maxDomain is the longest domain, maxDomainLabel its longest label, in characters.
	maxDomain      = 253
	maxDomainLabel = 63
)

// The standings of a watched entry.
const (
	standingListed    = "listed"
	standingMuted     = "muted"
	standingUnchecked = "unchecked"
	standingClean     = "clean"
)

// standings is the order the overview shows them in.
var standings = []string{standingListed, standingMuted, standingUnchecked, standingClean}

// nonPublic are the ranges nobody lists an own public address in. The poller leaves the same ones out of a domain's
// addresses.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"), // IPv4 in IPv6
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// feedTitles are the feeds' names as the UI shows them, for the search.
var feedTitles = map[string]string{
	ipfeed.BlocklistDE:   "blocklist.de",
	ipfeed.CINS:          "CINS Army",
	ipfeed.IPsum:         "IPsum",
	ipfeed.ETCompromised: "Emerging Threats",
}

// entryRequest is the body of POST /api/v1/network/entries.
type entryRequest struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// v4First orders two addresses, networks or domains for the page: IPv4 before IPv6 (the owner's rule; as text 2001:…
// sorts before 203.…), then by address, the wider first. What does not parse, a domain, comes last, by name.
func v4First(x, y string) int {
	xp, xok := parseSubject(x)
	yp, yok := parseSubject(y)
	if !xok || !yok {
		return cmp.Or(cmp.Compare(btoi(!xok), btoi(!yok)), cmp.Compare(x, y))
	}
	return cmp.Or(xp.Addr().Compare(yp.Addr()), cmp.Compare(xp.Bits(), yp.Bits()))
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// sortListings puts the listings that opened last first, of those that opened together IPv4 before IPv6: one pass
// opens all it finds at the same time.
func sortListings(ls []store.NetListing) {
	slices.SortStableFunc(ls, func(x, y store.NetListing) int {
		return cmp.Or(y.FirstSeen.Compare(x.FirstSeen), v4First(x.Subject, y.Subject))
	})
}

// parseSubject reads an address or CIDR as a prefix without host bits, an address as one of its full length.
// IPv4 in IPv6 becomes IPv4; a zone is refused.
func parseSubject(text string) (netip.Prefix, bool) {
	if !strings.Contains(text, "/") {
		ip, err := netip.ParseAddr(text)
		if err != nil || ip.Zone() != "" {
			return netip.Prefix{}, false
		}
		ip = ip.Unmap()
		return netip.PrefixFrom(ip, ip.BitLen()), true
	}
	pfx, err := netip.ParsePrefix(text)
	if err != nil {
		return netip.Prefix{}, false
	}
	if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
		pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
	}
	return pfx.Masked(), true
}

// subjectText is the form subjects are stored in: a single address without its length.
func subjectText(pfx netip.Prefix) string {
	if pfx.IsSingleIP() {
		return pfx.Addr().String()
	}
	return pfx.String()
}

// within reports whether inner lies in outer or equals it.
func within(inner, outer netip.Prefix) bool {
	return inner.Bits() >= outer.Bits() && outer.Contains(inner.Addr())
}

// classify tells the kind of a value to watch and normalises it; the error is for the user.
func classify(value string) (kind, normal string, err error) {
	if value == "" {
		return "", "", errors.New("value is missing")
	}
	pfx, ok := parseSubject(value)
	switch {
	case !ok && strings.Contains(value, "/"):
		return "", "", fmt.Errorf("%q is not a valid subnet", value)
	case !ok:
		domain := strings.ToLower(strings.TrimSuffix(value, "."))
		if !validDomain(domain) {
			return "", "", fmt.Errorf("%q is not a valid address, domain or subnet", value)
		}
		return store.NetKindDomain, domain, nil
	case pfx.Bits() == 0:
		return "", "", errors.New("a subnet of prefix length 0 is every address")
	}
	kind = store.NetKindSubnet
	if pfx.IsSingleIP() {
		kind = store.NetKindAddress
	}
	if slices.ContainsFunc(nonPublic, pfx.Overlaps) {
		return "", "", fmt.Errorf("%s is not a public %s", subjectText(pfx), kind)
	}
	return kind, subjectText(pfx), nil
}

// validDomain reports whether d, in lower case, is a hostname of at least two labels. An all-digit last label is a
// mistyped address, not a domain.
func validDomain(d string) bool {
	labels := strings.Split(d, ".")
	if len(d) > maxDomain || len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > maxDomainLabel || l[0] == '-' || l[len(l)-1] == '-' ||
			strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// watchedNet is a watched subject with its prefix.
type watchedNet struct {
	store.NetWatched
	prefix netip.Prefix
}

// announcedNet is an announced network with its prefix.
type announcedNet struct {
	store.NetNetwork
	prefix netip.Prefix
}

// netReader builds the network rows of one request.
type netReader struct {
	secret  []byte
	entries []store.NetEntry
	// watched and networks are narrowest first.
	watched  []watchedNet
	networks []announcedNet
	mutes    map[string]store.NetMute
	// open are the open listings, newest first.
	open []ListingRow
	// What only the network page shows, read by history: every listing there ever was, the daily counts by prefix
	// and the time of the request.
	ever []store.NetListing
	days map[string][]NetworkDay
	now  time.Time
}

const (
	// pastDays is how far back an entry's stays on the feeds are shown.
	pastDays = 90
	// trendDays is how far back the count of an announced network is shown.
	trendDays = 30
)

// history reads what the network page shows beyond the present.
func (n *netReader) history(ctx context.Context, st *store.Store, now time.Time) error {
	n.now = now
	var err error
	if n.ever, err = st.NetListings(ctx, store.NetListingQuery{IncludeResolved: true}); err != nil {
		return err
	}
	days, err := st.NetNetworkDays(ctx, "")
	if err != nil {
		return err
	}
	// Of the days before the trend only the last: without it one day missing where the trend begins would leave
	// nothing to compare with.
	from := now.AddDate(0, 0, -trendDays).Format(time.DateOnly)
	n.days = map[string][]NetworkDay{}
	for _, d := range days {
		trend := n.days[d.Prefix]
		// The days come oldest first: one at or before the first day replaces the one before it.
		if len(trend) > 0 && d.Day <= from {
			trend = trend[:len(trend)-1]
		}
		n.days[d.Prefix] = append(trend, NetworkDay{Day: d.Day, Listed: d.Listed})
	}
	return nil
}

// stay is when e led to the subject of l while it was listed: until is nil while that lasts. ok is false when it never
// did. An address e no longer leads to counts for as long as it did.
func stay(e store.NetEntry, l store.NetListing) (until *time.Time, ok bool) {
	pfx, valid := parseSubject(l.Subject)
	if !valid {
		return nil, false
	}
	around := func(a store.NetEntryAddress) bool {
		apfx, ok := parseSubject(a.Address)
		return ok && within(pfx, apfx)
	}
	if slices.ContainsFunc(e.Addresses, around) {
		return l.ResolvedAt, true
	}
	for _, a := range e.Earlier {
		if !around(a) || l.FirstSeen.After(*a.Until) || l.ResolvedAt != nil && l.ResolvedAt.Before(a.FirstSeen) {
			continue
		}
		if until == nil || a.Until.After(*until) {
			until = a.Until
		}
	}
	if until == nil {
		return nil, false
	}
	if l.ResolvedAt != nil && l.ResolvedAt.Before(*until) {
		until = l.ResolvedAt
	}
	return until, true
}

func (a *api) netReader(ctx context.Context) (*netReader, error) {
	st := a.d.Store
	n := &netReader{secret: a.d.Secret}
	var err error
	if n.entries, err = st.NetEntries(ctx); err != nil {
		return nil, err
	}
	if n.watched, err = readWatched(ctx, st); err != nil {
		return nil, err
	}
	networks, err := st.NetNetworks(ctx)
	if err != nil {
		return nil, err
	}
	for _, nn := range networks {
		if pfx, ok := parseSubject(nn.Prefix); ok {
			n.networks = append(n.networks, announcedNet{nn, pfx})
		}
	}
	slices.SortStableFunc(n.networks, func(x, y announcedNet) int { return cmp.Compare(y.prefix.Bits(), x.prefix.Bits()) })
	if n.mutes, err = st.NetMutes(ctx); err != nil {
		return nil, err
	}
	open, err := st.NetListings(ctx, store.NetListingQuery{})
	if err != nil {
		return nil, err
	}
	sortListings(open)
	for _, l := range open {
		n.open = append(n.open, n.listingRow(l))
	}
	return n, nil
}

// readWatched reads the watched subjects, narrowest first.
func readWatched(ctx context.Context, st *store.Store) ([]watchedNet, error) {
	ws, err := st.NetWatched(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]watchedNet, 0, len(ws))
	for _, w := range ws {
		if pfx, ok := parseSubject(w.Subject); ok {
			out = append(out, watchedNet{w, pfx})
		}
	}
	slices.SortStableFunc(out, func(x, y watchedNet) int { return cmp.Compare(y.prefix.Bits(), x.prefix.Bits()) })
	return out, nil
}

// leading are the names and ids of the entries that lead to subject or watch a subnet around it, narrowest first and
// each once. A name is the entry's label, or else its value, and never subject itself: the same names a push has.
func (n *netReader) leading(subject string) (names []string, ids []int64) {
	names, ids = []string{}, []int64{}
	pfx, ok := parseSubject(subject)
	if !ok {
		return names, ids
	}
	for _, w := range n.watched {
		if !within(pfx, w.prefix) {
			continue
		}
		for _, e := range w.Entries {
			if !slices.Contains(ids, e.ID) {
				ids = append(ids, e.ID)
			}
			name := cmp.Or(strings.Join(strings.Fields(e.Label), " "), e.Value)
			if name != subject && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	return names, ids
}

// network is the most specific announced network around subject, nil when none is known.
func (n *netReader) network(subject string) *announcedNet {
	pfx, ok := parseSubject(subject)
	if !ok {
		return nil
	}
	for i := range n.networks {
		if within(pfx, n.networks[i].prefix) {
			return &n.networks[i]
		}
	}
	return nil
}

// currentFeeds names the feeds that list l now.
func currentFeeds(l store.NetListing) []string {
	out := []string{}
	for _, f := range l.Feeds {
		if f.GoneAt == nil {
			out = append(out, f.Feed)
		}
	}
	return out
}

// mute is the mute that silences l; ok is false when there is none or a feed it does not know lists l.
func (n *netReader) mute(l store.NetListing) (m store.NetMute, ok bool) {
	m, ok = n.mutes[l.Subject]
	if !ok || slices.ContainsFunc(currentFeeds(l), func(f string) bool { return !slices.Contains(m.Feeds, f) }) {
		return store.NetMute{}, false
	}
	return m, true
}

func listingFeeds(fs []store.NetListingFeed) []ListingFeed {
	out := make([]ListingFeed, 0, len(fs))
	for _, f := range fs {
		out = append(out, ListingFeed{Feed: f.Feed, Detail: f.Detail, FirstSeen: ts(f.FirstSeen),
			LastSeen: ts(f.LastSeen), GoneAt: tsPtr(f.GoneAt)})
	}
	return out
}

func (n *netReader) listingRow(l store.NetListing) ListingRow {
	row := ListingRow{ID: l.ID, Subject: l.Subject, Feeds: listingFeeds(l.Feeds), FirstSeen: ts(l.FirstSeen),
		LastSeen: ts(l.LastSeen), ResolvedAt: tsPtr(l.ResolvedAt)}
	row.Names, row.EntryIDs = n.leading(l.Subject)
	_, row.Muted = n.mute(l)
	if len(n.secret) > 0 {
		row.MuteToken = alert.ListingToken(n.secret, l.ID)
	}
	if nn := n.network(l.Subject); nn != nil {
		row.Network = &ListingNetwork{Prefix: nn.Prefix, ASN: nn.ASN, ASName: nn.ASName}
	}
	return row
}

// leadsInto reports whether nn is the most specific announced network around a current address of e.
func (n *netReader) leadsInto(e store.NetEntry, nn announcedNet) bool {
	return slices.ContainsFunc(e.Addresses, func(a store.NetEntryAddress) bool {
		best := n.network(a.Address)
		return best != nil && best.prefix == nn.prefix
	})
}

func (n *netReader) entryRow(e store.NetEntry) EntryRow {
	row := EntryRow{ID: e.ID, Kind: e.Kind, Value: e.Value, Label: e.Label, Error: e.Error,
		LastChecked: tsPtr(e.LastChecked), Addresses: []EntryAddress{}, Earlier: []EarlierAddress{},
		Listings: []ListingRow{}, Past: []PastListing{}}
	for _, a := range e.Addresses {
		addr := EntryAddress{Address: a.Address, Since: ts(a.FirstSeen), Drop: a.DropID}
		if nn := n.network(a.Address); nn != nil {
			addr.Network = nn.Prefix
		}
		if pfx, ok := parseSubject(a.Address); ok && a.Near != nil {
			if hood, ok := netgrid.Hood(pfx); ok {
				addr.Near, addr.Hood = a.Near, hood.String()
			}
		}
		row.Addresses = append(row.Addresses, addr)
	}
	slices.SortStableFunc(row.Addresses, func(x, y EntryAddress) int { return v4First(x.Address, y.Address) })
	n.past(e, &row)
	earlier := slices.Clone(e.Earlier)
	slices.SortStableFunc(earlier, func(x, y store.NetEntryAddress) int {
		return cmp.Or(y.Until.Compare(*x.Until), v4First(x.Address, y.Address))
	})
	for _, a := range earlier {
		row.Earlier = append(row.Earlier, EarlierAddress{Address: a.Address, From: ts(a.FirstSeen), Until: ts(*a.Until)})
	}
	for _, l := range n.open {
		if slices.Contains(l.EntryIDs, e.ID) {
			row.Listings = append(row.Listings, l)
		}
	}
	return row
}

// past fills in the stays of e on the feeds and since when it is clean.
func (n *netReader) past(e store.NetEntry, row *EntryRow) {
	from, clean, listed := n.now.AddDate(0, 0, -pastDays), e.CreatedAt, false
	for _, l := range n.ever {
		until, ok := stay(e, l)
		if !ok {
			continue
		}
		switch {
		case until == nil:
			listed = true
		case until.After(clean):
			clean = *until
		}
		if until == nil || !until.Before(from) {
			row.Past = append(row.Past, PastListing{From: ts(l.FirstSeen), Until: tsPtr(until)})
		}
	}
	slices.Reverse(row.Past) // the listings are newest first
	if !listed {
		row.CleanSince = tsOrNull(clean)
	}
}

func (n *netReader) networkRow(nn announcedNet) NetworkRow {
	row := NetworkRow{Prefix: nn.Prefix, ASN: nn.ASN, ASName: nn.ASName, Own: nn.Own, Drop: nn.DropID,
		Entries: []int64{}, First: nn.prefix.Addr().String(), Last: netgrid.Last(nn.prefix).String(),
		Cells: append([]int{}, nn.Cells...), Marks: []NetworkMark{}, Trend: append([]NetworkDay{}, n.days[nn.Prefix]...),
		Partial: nn.Partial, Inside: []string{}}
	if nn.Listed >= 0 {
		row.Listed = &nn.Listed
	}
	for _, other := range n.networks {
		if other.prefix != nn.prefix && within(nn.prefix, other.prefix) {
			row.Inside = append(row.Inside, other.Prefix)
		}
	}
	if nn.prefix.Addr().Is4() {
		size := int64(1) << (nn.prefix.Addr().BitLen() - nn.prefix.Bits())
		row.Size = &size
	}
	mark := func(subject string, listed bool) {
		best := n.network(subject)
		pfx, ok := parseSubject(subject)
		if !ok || best == nil || best.prefix != nn.prefix {
			return
		}
		m := NetworkMark{Listed: listed}
		if m.From, m.To = netgrid.Span(nn.prefix, pfx); !slices.Contains(row.Marks, m) {
			row.Marks = append(row.Marks, m)
		}
	}
	for _, e := range n.entries {
		if n.leadsInto(e, nn) {
			row.Entries = append(row.Entries, e.ID)
		}
		for _, a := range e.Addresses {
			mark(a.Address, false)
		}
	}
	for _, l := range n.open {
		if !l.Muted {
			mark(l.Subject, true)
		}
	}
	return row
}

// listings are the listings of the findings route, newest first; q (lower-case) narrows them by subject, name or feed.
func (n *netReader) listings(ls []store.NetListing, q string) []ListingRow {
	in := func(s string) bool { return strings.Contains(strings.ToLower(s), q) }
	out := []ListingRow{}
	sortListings(ls)
	for _, l := range ls {
		row := n.listingRow(l)
		if in(row.Subject) || slices.ContainsFunc(row.Names, in) ||
			slices.ContainsFunc(row.Feeds, func(f ListingFeed) bool { return in(f.Feed) || in(feedTitles[f.Feed]) }) {
			out = append(out, row)
		}
	}
	return out
}

// network answers GET /api/v1/network.
func (a *api) network(w http.ResponseWriter, r *http.Request) {
	n, err := a.netReader(r.Context())
	if err == nil {
		err = n.history(r.Context(), a.d.Store, a.now())
	}
	if err != nil {
		failed(w, r, err)
		return
	}
	out := NetworkList{Entries: []EntryRow{}, Networks: []NetworkRow{}}
	for _, e := range n.entries {
		out.Entries = append(out.Entries, n.entryRow(e))
	}
	for _, nn := range n.networks {
		out.Networks = append(out.Networks, n.networkRow(nn))
	}
	// The page puts the listed ones first and keeps this order within each group.
	slices.SortFunc(out.Entries, func(x, y EntryRow) int { return v4First(x.Value, y.Value) })
	slices.SortFunc(out.Networks, func(x, y NetworkRow) int { return v4First(x.Prefix, y.Prefix) })
	httpx.WriteJSON(w, http.StatusOK, out)
}

// watchedChanged tells the open pages and asks for a fast pass, which matches against the feeds already there.
func (a *api) watchedChanged() {
	a.d.Events.Publish()
	if a.d.Kick != nil {
		a.d.Kick(false)
	}
}

// postEntry answers POST /api/v1/network/entries: adds an address, a domain or a subnet to watch.
func (a *api) postEntry(w http.ResponseWriter, r *http.Request) {
	var req entryRequest
	if !httpx.DecodeJSON(w, r, &req, entryBodyLimit) {
		return
	}
	kind, value, err := classify(strings.TrimSpace(req.Value))
	if err != nil {
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, st, now := r.Context(), a.d.Store, a.now()
	e, err := st.AddNetEntry(ctx, kind, value, strings.TrimSpace(req.Label), now)
	if errors.Is(err, store.ErrNetEntryExists) {
		httpx.WriteError(w, http.StatusConflict, value+" is already watched")
		return
	}
	if err == nil && kind != store.NetKindDomain {
		_, err = st.SetNetEntryAddresses(ctx, e.ID, value, []string{value}, now)
	}
	if err != nil {
		failed(w, r, err)
		return
	}
	a.watchedChanged()
	n, err := a.netReader(ctx)
	if err == nil {
		err = n.history(ctx, st, now)
	}
	if err != nil {
		failed(w, r, err)
		return
	}
	for _, stored := range n.entries {
		if stored.ID == e.ID {
			e = stored
		}
	}
	httpx.WriteJSON(w, http.StatusCreated, n.entryRow(e))
}

// deleteEntry answers DELETE /api/v1/network/entries/{id}. Listings no other entry covers resolve with it.
func (a *api) deleteEntry(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		notFound(w)
		return
	}
	existed, err := a.d.Store.DeleteNetEntry(r.Context(), id)
	if err != nil {
		failed(w, r, err)
		return
	}
	if !existed {
		notFound(w)
		return
	}
	if err := a.resolveUnwatched(r.Context()); err != nil {
		failed(w, r, err)
		return
	}
	a.watchedChanged()
	w.WriteHeader(http.StatusNoContent)
}

// resolveUnwatched resolves the open listings of subjects nothing watches any more, with the activity entry the
// poller writes for them.
func (a *api) resolveUnwatched(ctx context.Context) error {
	st, now := a.d.Store, a.now()
	watched, err := readWatched(ctx, st)
	if err != nil {
		return err
	}
	open, err := st.NetListings(ctx, store.NetListingQuery{})
	if err != nil {
		return err
	}
	for _, l := range open {
		pfx, ok := parseSubject(l.Subject)
		if ok && slices.ContainsFunc(watched, func(w watchedNet) bool { return within(pfx, w.prefix) }) {
			continue
		}
		if err := st.ResolveNetListing(ctx, l.ID, now); err != nil {
			return err
		}
		if err := st.AddActivity(ctx, store.Activity{At: now, Kind: "listing-resolved",
			Text: l.Subject + " no longer watched"}); err != nil {
			return err
		}
	}
	return nil
}

// networkCounts is the overview's network part.
func (a *api) networkCounts(ctx context.Context) (NetworkCounts, error) {
	n, err := a.netReader(ctx)
	if err != nil {
		return NetworkCounts{}, err
	}
	out := NetworkCounts{Entries: len(n.entries), Listings: []ListingRow{}, Ended: []ListingRow{},
		Watched: []WatchedRow{}}
	out.Listings = append(out.Listings, n.open...)
	ended, err := a.d.Store.NetListings(ctx, store.NetListingQuery{IncludeResolved: true})
	if err != nil {
		return NetworkCounts{}, err
	}
	now := a.now()
	ended = slices.DeleteFunc(ended, func(l store.NetListing) bool {
		return l.ResolvedAt == nil || now.Sub(*l.ResolvedAt) > exposureWindow
	})
	slices.SortFunc(ended, func(a, b store.NetListing) int {
		return cmp.Or(b.ResolvedAt.Compare(*a.ResolvedAt), v4First(a.Subject, b.Subject), cmp.Compare(b.ID, a.ID))
	})
	for _, l := range ended {
		// Without an entry it ended because nothing watches it any more, not because the feeds dropped it.
		if row := n.listingRow(l); len(row.EntryIDs) > 0 {
			out.Ended = append(out.Ended, row)
		}
	}
	var oldest *time.Time
	for _, e := range n.entries {
		if c := e.LastChecked; c != nil && (oldest == nil || c.Before(*oldest)) {
			oldest = c
		}
		row := WatchedRow{ID: e.ID, Value: e.Value, Addresses: watchedAddresses(e, n.open)}
		row.Standing, row.Feeds = standing(e, n.open)
		if row.Standing == standingUnchecked {
			out.Unchecked++
		}
		out.Watched = append(out.Watched, row)
	}
	slices.SortFunc(out.Watched, func(a, b WatchedRow) int {
		return cmp.Or(cmp.Compare(slices.Index(standings, a.Standing), slices.Index(standings, b.Standing)),
			v4First(a.Value, b.Value))
	})
	out.LastChecked = tsPtr(oldest)
	return out, nil
}

// standing is how e stands given the open listings, and how many feeds still list it when it is listed.
func standing(e store.NetEntry, open []ListingRow) (string, int) {
	// A domain that leads nowhere has nothing that could be clean.
	unchecked := e.LastChecked == nil || e.Error != "" && len(e.Addresses) == 0
	return standingBy(open, unchecked, func(l ListingRow) bool { return slices.Contains(l.EntryIDs, e.ID) })
}

// watchedAddresses are the addresses the domain e leads to and how each stands; none for any other entry.
func watchedAddresses(e store.NetEntry, open []ListingRow) []WatchedAddress {
	out := []WatchedAddress{}
	if e.Kind != store.NetKindDomain {
		return out
	}
	for _, a := range e.Addresses {
		row := WatchedAddress{Address: a.Address}
		// One found since the last check was not in it.
		unchecked := e.LastChecked == nil || a.FirstSeen.After(*e.LastChecked)
		row.Standing, row.Feeds = standingBy(open, unchecked, func(l ListingRow) bool { return l.Subject == a.Address })
		out = append(out, row)
	}
	slices.SortFunc(out, func(x, y WatchedAddress) int { return v4First(x.Address, y.Address) })
	return out
}

// standingBy is the standing the open listings that are ours give; without one it is clean unless unchecked.
func standingBy(open []ListingRow, unchecked bool, ours func(ListingRow) bool) (string, int) {
	listed, muted := false, false
	feeds := map[string]bool{}
	for _, l := range open {
		if !ours(l) {
			continue
		}
		if l.Muted {
			muted = true
			continue
		}
		listed = true
		for _, f := range l.Feeds {
			if f.GoneAt == nil {
				feeds[f.Feed] = true
			}
		}
	}
	switch {
	case listed:
		return standingListed, len(feeds)
	case muted:
		return standingMuted, 0
	case unchecked:
		return standingUnchecked, 0
	}
	return standingClean, 0
}
