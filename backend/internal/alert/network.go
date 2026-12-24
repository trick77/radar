package alert

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/trick77/toolkit/notify"

	"github.com/trick77/radar/internal/source/ipfeed"
	"github.com/trick77/radar/internal/store"
)

// coveredByNetMute is the title of the row of a feed that listed a muted subject.
const coveredByNetMute = "muted"

// netGroupPrefix starts the dedup of a subnet's push: "netgroup:<subnet>:<id of its first listing>".
const netGroupPrefix = "netgroup:"

// maxNames caps the names in a title, in characters.
const maxNames = 160

// feedNames are the feeds' names for a person.
var feedNames = map[string]string{
	ipfeed.BlocklistDE:   "blocklist.de",
	ipfeed.CINS:          "CINS Army",
	ipfeed.IPsum:         "IPsum",
	ipfeed.ETCompromised: "Emerging Threats",
}

// feedName words a feed for a person; an unknown one keeps its own name.
func feedName(feed string) string {
	if n, ok := feedNames[feed]; ok {
		return n
	}
	return notify.Plain(feed, maxID)
}

// netListing is an open listing with the feeds that list it now.
type netListing struct {
	store.NetListing
	current []store.NetListingFeed
}

// network queues the pushes the open listings of the operator's own addresses call for: one when a listing is new,
// one per feed that joins it later. New listings inside one watched subnet share a push.
func (p *planner) network(ctx context.Context) error {
	open, err := p.st.NetListings(ctx, store.NetListingQuery{})
	if err != nil || len(open) == 0 {
		return err
	}
	watched, err := p.st.NetWatched(ctx)
	if err != nil {
		return err
	}
	mutes, err := p.st.NetMutes(ctx)
	if err != nil {
		return err
	}
	w := newWatchedNets(watched)
	slices.SortFunc(open, func(x, y store.NetListing) int { return cmp.Compare(x.ID, y.ID) })
	var first []netListing
	for _, nl := range open {
		l := netListing{NetListing: nl}
		for _, f := range nl.Feeds {
			if f.GoneAt == nil {
				l.current = append(l.current, f)
			}
		}
		if len(l.current) == 0 {
			continue
		}
		rows, err := p.st.AlertsForListing(ctx, l.ID)
		if err != nil {
			return err
		}
		if m, ok := mutes[l.Subject]; ok {
			err = p.mutedListing(ctx, w, l, m, rows)
		} else if len(rows) == 0 {
			first = append(first, l) // pushed below, with the others of its subnet
		} else {
			_, err = p.furtherFeeds(ctx, w, l, rows)
		}
		if err != nil {
			return err
		}
	}
	return p.firstListings(ctx, w, first)
}

// mutedListing handles a listing of a muted subject: the feeds of the mute are recorded as told, any other one
// pushes and ends the mute. That push is the subject's own, never part of a subnet's. A feed told before the mute that
// was away when it was set does not push: it joins the mute.
func (p *planner) mutedListing(ctx context.Context, w watchedNets, l netListing, m store.NetMute,
	rows []store.Alert) error {
	i := slices.IndexFunc(l.current, func(f store.NetListingFeed) bool { return !slices.Contains(m.Feeds, f.Feed) })
	if i >= 0 && len(rows) == 0 {
		if err := p.pushListing(ctx, w, l, l.current[i].Feed); err != nil {
			return err
		}
		return p.st.ClearNetMute(ctx, l.Subject)
	}
	feeds := slices.Clone(m.Feeds)
	for _, f := range l.current {
		if !slices.Contains(m.Feeds, f.Feed) {
			feeds = append(feeds, f.Feed)
			continue
		}
		row := p.listingRow(l, f.Feed, coveredByNetMute)
		if _, err := p.coverAlert(ctx, &row); err != nil {
			return err
		}
		rows = append(rows, row)
	}
	if i < 0 {
		return nil
	}
	pushed, err := p.furtherFeeds(ctx, w, l, rows)
	if err != nil {
		return err
	}
	if !pushed {
		m.Feeds = feeds
		return p.st.SetNetMute(ctx, m)
	}
	return p.st.ClearNetMute(ctx, l.Subject)
}

// furtherFeeds pushes each current feed without a row in rows, l's alert rows: a feed that left and returned within
// the listing has one. pushed reports whether there was any.
func (p *planner) furtherFeeds(ctx context.Context, w watchedNets, l netListing, rows []store.Alert) (pushed bool,
	err error) {
	for _, f := range l.current {
		al := p.listingRow(l, f.Feed, "")
		if slices.ContainsFunc(rows, func(r store.Alert) bool { return r.Dedup == al.Dedup }) {
			continue
		}
		al.Title, al.Body = furtherMessage(l, f.Feed, w.names(l.Subject), p.listingLinks(l))
		queued, err := p.queue(ctx, &al)
		if err != nil {
			return pushed, err
		}
		pushed = pushed || queued
	}
	return pushed, nil
}

// firstListings queues the first pushes of ls (by id): one per watched subnet holding several of them, else one per
// listing.
func (p *planner) firstListings(ctx context.Context, w watchedNets, ls []netListing) error {
	groups := map[string][]netListing{}
	for _, l := range ls {
		if sn, ok := w.widest(l.Subject); ok {
			groups[sn.Subject] = append(groups[sn.Subject], l)
		}
	}
	for _, l := range ls {
		sn, _ := w.widest(l.Subject)
		g := groups[sn.Subject]
		if len(g) < 2 {
			if err := p.pushListing(ctx, w, l, l.current[0].Feed); err != nil {
				return err
			}
			continue
		}
		if g[0].ID != l.ID {
			continue // told by the push of the group's first listing
		}
		title, body := netGroupMessage(sn, g, w, p.a.o.PublicURL)
		var rows []store.Alert
		for _, e := range g {
			for _, f := range e.current {
				rows = append(rows, p.listingRow(e, f.Feed, fmt.Sprintf(coveredByGroup, sn.Subject)))
			}
		}
		if _, err := p.queueSummary(ctx, &store.Alert{Dedup: fmt.Sprintf("%s%s:%d", netGroupPrefix, sn.Subject, l.ID),
			Level: store.LevelNow, Title: title, Body: body, CreatedAt: p.now, Covered: p.a.o.Sender == nil},
			rows); err != nil {
			return err
		}
	}
	return nil
}

// netResolved reports whether nothing an alert about network listings tells is open any more: its listing, or every
// listing a subnet's push covers. False for any other alert.
func netResolved(ctx context.Context, st *store.Store, al store.Alert) (bool, error) {
	if al.ListingID != 0 {
		l, ok, err := st.NetListing(ctx, al.ListingID)
		return !ok || l.ResolvedAt != nil, err
	}
	group, ok := strings.CutPrefix(al.Dedup, netGroupPrefix)
	if !ok {
		return false, nil
	}
	subnet := group[:strings.LastIndex(group, ":")] // an IPv6 subnet has colons of its own
	open, err := st.CoversOpenNetListing(ctx, fmt.Sprintf(coveredByGroup, subnet), al.CreatedAt)
	return !open, err
}

// pushListing queues a listing's first push as the row of feed, every other current feed covered by it.
func (p *planner) pushListing(ctx context.Context, w watchedNets, l netListing, feed string) error {
	al := p.listingRow(l, feed, "")
	al.Title, al.Body = listedMessage(l, w.names(l.Subject), p.listingLinks(l))
	al.Covered = p.a.o.Sender == nil
	var rows []store.Alert
	for _, f := range l.current {
		if f.Feed != feed {
			rows = append(rows, p.listingRow(l, f.Feed, fmt.Sprintf(coveredByPush, feedName(feed))))
		}
	}
	_, err := p.queueSummary(ctx, &al, rows)
	return err
}

// listingRow is the alert row of a feed on a listing.
func (p *planner) listingRow(l netListing, feed, title string) store.Alert {
	return store.Alert{ListingID: l.ID, Dedup: fmt.Sprintf("net:%d:%s", l.ID, feed), Level: store.LevelNow,
		Title: title, CreatedAt: p.now}
}

// listingLinks are the links of a listing's push; none without a public URL. A "/" in the subject is written "-":
// an encoded slash does not survive every reverse proxy.
func (p *planner) listingLinks(l netListing) links {
	base := p.a.o.PublicURL
	if base == "" {
		return links{}
	}
	return links{
		details: base + "/a/" + strings.ReplaceAll(l.Subject, "/", "-"),
		mute:    base + "/m/" + ListingToken(p.a.o.Secret, l.ID),
	}
}

// watchedNet is a watched subject with its prefix; an address is a prefix of its full length.
type watchedNet struct {
	store.NetWatched
	prefix netip.Prefix
	// subnet is true for a CIDR.
	subnet bool
}

// watchedNets are the watched subjects, narrowest first.
type watchedNets []watchedNet

func newWatchedNets(ws []store.NetWatched) watchedNets {
	out := make(watchedNets, 0, len(ws))
	for _, nw := range ws {
		if pfx, ok := subjectPrefix(nw.Subject); ok {
			out = append(out, watchedNet{nw, pfx, strings.Contains(nw.Subject, "/")})
		}
	}
	slices.SortStableFunc(out, func(x, y watchedNet) int { return cmp.Compare(y.prefix.Bits(), x.prefix.Bits()) })
	return out
}

// subjectPrefix parses a subject, an address or a CIDR.
func subjectPrefix(subject string) (netip.Prefix, bool) {
	if pfx, err := netip.ParsePrefix(subject); err == nil {
		return pfx, true
	}
	addr, err := netip.ParseAddr(subject)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

// leading are the watched subjects that are or contain subject, narrowest first.
func (w watchedNets) leading(subject string) []watchedNet {
	pfx, ok := subjectPrefix(subject)
	if !ok {
		return nil
	}
	var out []watchedNet
	for _, n := range w {
		if n.prefix.Bits() <= pfx.Bits() && n.prefix.Contains(pfx.Addr()) {
			out = append(out, n)
		}
	}
	return out
}

// widest is the widest watched subnet containing subject. Watched subnets can nest: by the widest one, any two
// subjects sharing a subnet land in the same group.
func (w watchedNets) widest(subject string) (watchedNet, bool) {
	in := w.leading(subject)
	if len(in) == 0 || !in[len(in)-1].subnet {
		return watchedNet{}, false
	}
	return in[len(in)-1], true
}

// names are the labels, or else values, of the entries leading to subject, each once, without subject itself.
func (w watchedNets) names(subject string) []string {
	var out []string
	for _, n := range w.leading(subject) {
		out = append(out, n.entryNames()...)
	}
	return distinctNames(out, subject)
}

// entryNames are the labels, or else values, of the entries of the watched subject itself.
func (n watchedNet) entryNames() []string {
	out := make([]string, 0, len(n.Entries))
	for _, e := range n.Entries {
		name := strings.Join(strings.Fields(e.Label), " ")
		if name == "" {
			name = e.Value
		}
		out = append(out, name)
	}
	return out
}

// distinctNames is names without doubles and without the subject they name.
func distinctNames(names []string, subject string) []string {
	var out []string
	for _, n := range names {
		if n != subject && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// inParens is names as " (a, b)", "" without any.
func inParens(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return " (" + clip(strings.Join(names, ", "), maxNames) + ")"
}

// feedList words feeds with their details, joined by commas.
func feedList(feeds []store.NetListingFeed) string {
	out := make([]string, 0, len(feeds))
	for _, f := range feeds {
		s := feedName(f.Feed)
		if d := notify.Plain(f.Detail, maxID); d != "" {
			s += " (" + d + ")"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

// listedMessage is a new listing's push: all feeds that list it.
func listedMessage(l netListing, names []string, ln links) (title, body string) {
	return netMessage("Address listed: "+l.Subject+inParens(names), []string{"Listed on: " + feedList(l.current)}, ln)
}

// furtherMessage is the push of a feed that joined an open listing.
func furtherMessage(l netListing, feed string, names []string, ln links) (title, body string) {
	var lines []string
	if len(names) > 0 {
		lines = append(lines, "Names: "+clip(strings.Join(names, ", "), maxNames))
	}
	lines = append(lines, "Listed on: "+feedList(l.current))
	return netMessage("Address also listed on "+feedName(feed)+": "+l.Subject, lines, ln)
}

// netMessage adds the links to lines and keeps title and body within maxText by clipping the title, never a link.
func netMessage(title string, lines []string, ln links) (string, string) {
	if ln.details != "" {
		lines = append(lines, "Details: "+ln.details)
	}
	if ln.mute != "" {
		lines = append(lines, "Mute: "+ln.mute)
	}
	body := strings.Join(lines, "\n")
	if over := runes(title) + runes(body) - maxText; over > 0 {
		title = clip(title, runes(title)-over)
	}
	return title, body
}

// netGroupMessage is the push of several new listings in the watched subnet sn: one line per address, dropped from
// the end when they do not fit, and a link to the network page. No mute link: a mute is per address.
func netGroupMessage(sn watchedNet, g []netListing, w watchedNets, publicURL string) (title, body string) {
	netNames := sn.entryNames()
	title = strconv.Itoa(len(g)) + " addresses listed in " + sn.Subject +
		inParens(distinctNames(netNames, sn.Subject))
	lines := make([]string, 0, len(g))
	for _, l := range g {
		names := slices.DeleteFunc(w.names(l.Subject), func(n string) bool {
			return slices.Contains(netNames, n) // in the title already
		})
		lines = append(lines, clip("- "+l.Subject+inParens(names)+": "+feedList(l.current), maxLine))
	}
	if publicURL == "" {
		return title, fitLines(title, lines)
	}
	tail := "\nDetails: " + publicURL + "/network"
	return title, fitLines(title+tail, lines) + tail
}
