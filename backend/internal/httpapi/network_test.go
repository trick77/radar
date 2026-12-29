package httpapi

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/trick77/radar/internal/alert"
	"github.com/trick77/radar/internal/source/ipfeed"
	"github.com/trick77/radar/internal/store"
)

// addEntry adds an entry through the API.
func (fx *fixture) addEntry(t *testing.T, value, label string) EntryRow {
	t.Helper()
	rec := fx.do(http.MethodPost, "/api/v1/network/entries", map[string]string{"value": value, "label": label})
	if rec.Code != http.StatusCreated {
		t.Fatalf("add %q = %d %s", value, rec.Code, rec.Body.String())
	}
	var e EntryRow
	decode(t, rec, &e)
	return e
}

// leadsTo makes e lead to addrs at at.
func (fx *fixture) leadsTo(t *testing.T, e EntryRow, at time.Time, addrs ...string) {
	t.Helper()
	_, err := fx.st.SetNetEntryAddresses(ctx, e.ID, e.Value, addrs, at)
	must(t, err)
}

// listed puts subject on feeds at at and returns its open listing.
func (fx *fixture) listed(t *testing.T, subject string, at time.Time, feeds ...string) store.NetListing {
	t.Helper()
	var l store.NetListing
	for _, f := range feeds {
		var err error
		l, _, _, err = fx.st.PutNetListingFeed(ctx, subject, f, "", at)
		must(t, err)
	}
	return l
}

func subjects(rows []ListingRow) []string {
	out := []string{}
	for _, r := range rows {
		out = append(out, r.Subject)
	}
	return out
}

func wantEqual(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %+v, want %+v", what, got, want)
	}
}

func TestNetworkAdd(t *testing.T) {
	for _, c := range []struct{ value, kind, normal string }{
		{" 203.0.113.10 ", "address", "203.0.113.10"},
		{"::ffff:203.0.113.10", "address", "203.0.113.10"},
		{"2001:DB8:0::1", "address", "2001:db8::1"},
		{"203.0.113.10/32", "address", "203.0.113.10"},
		{"2001:db8::1/128", "address", "2001:db8::1"},
		{"203.0.113.130/25", "subnet", "203.0.113.128/25"},
		{"198.51.0.0/16", "subnet", "198.51.0.0/16"},
		{"2001:db8:1::5/48", "subnet", "2001:db8:1::/48"},
		{"WWW.Example.org.", "domain", "www.example.org"},
	} {
		t.Run(c.value, func(t *testing.T) {
			fx := newFixture(t)
			changes, cancel, _ := fx.hub.h.Subscribe("")
			defer cancel()
			e := fx.addEntry(t, c.value, " Web ")
			if e.ID == 0 || e.Kind != c.kind || e.Value != c.normal || e.Label != "Web" {
				t.Errorf("entry = %+v", e)
			}
			want := []EntryAddress{{Address: c.normal, Since: ts(now)}}
			if c.kind == store.NetKindDomain {
				want = []EntryAddress{} // the pass resolves it
			}
			wantEqual(t, "addresses", e.Addresses, want)
			wantEqual(t, "kicks", fx.kicks, []bool{false})
			select {
			case <-changes:
			default:
				t.Error("no change published")
			}
		})
	}
}

func TestNetworkAdd_refusals(t *testing.T) {
	fx := newFixture(t)
	fx.addEntry(t, "203.0.113.10", "")
	fx.kicks = nil
	for _, c := range []struct {
		value  string
		status int
		msg    string
	}{
		{"", 400, "value is missing"},
		{"localhost", 400, `"localhost" is not a valid address, domain or subnet`},
		{"256.1.1.1", 400, `"256.1.1.1" is not a valid address, domain or subnet`},
		{"-a.example.org", 400, ""},
		{"a..example.org", 400, ""},
		{"a_b.example.org", 400, ""},
		{strings.Repeat("a", 64) + ".org", 400, ""},
		{strings.Repeat("abcdefg.", 32) + "org", 400, ""},
		{"2001:db8::1%eth0", 400, ""},
		{"203.0.113.0/33", 400, `"203.0.113.0/33" is not a valid subnet`},
		{"example.org/24", 400, ""},
		{"0.0.0.0/0", 400, "a subnet of prefix length 0 is every address"},
		{"::/0", 400, ""},
		{"10.1.2.3", 400, "10.1.2.3 is not a public address"},
		{"127.0.0.1", 400, ""},
		{"169.254.1.1", 400, ""},
		{"0.0.0.0", 400, ""},
		{"224.0.0.1", 400, ""},
		{"255.255.255.255", 400, ""},
		{"100.64.0.1", 400, "100.64.0.1 is not a public address"},
		{"::1", 400, ""},
		{"fd00::1", 400, ""},
		{"fe80::1", 400, ""},
		{"192.168.4.0/24", 400, "192.168.4.0/24 is not a public subnet"},
		{"::ffff:10.0.0.0/104", 400, "10.0.0.0/8 is not a public subnet"},
		{"172.0.0.0/8", 400, "172.0.0.0/8 is not a public subnet"}, // public base, private part
		{"100.0.0.0/8", 400, ""},
		{"203.0.113.10/32", 409, "203.0.113.10 is already watched"},
	} {
		t.Run(c.value, func(t *testing.T) {
			wantError(t, fx.do(http.MethodPost, "/api/v1/network/entries", map[string]string{"value": c.value}),
				c.status, c.msg)
		})
	}
	if es, err := fx.st.NetEntries(ctx); err != nil || len(es) != 1 || len(fx.kicks) != 0 {
		t.Errorf("entries = %+v %v, kicks = %v", es, err, fx.kicks)
	}
	wantError(t, fx.do(http.MethodPost, "/api/v1/network/entries",
		map[string]string{"value": "example.org", "label": strings.Repeat("x", entryBodyLimit)}),
		http.StatusRequestEntityTooLarge, "")
}

// Without a poller there is nothing to kick; the entries can be kept all the same. Nor is there a mute token without
// a secret.
func TestNetworkAdd_offline(t *testing.T) {
	fx := newFixture(t)
	fx.h = New(Deps{Log: quiet(), Dist: built, Store: fx.st, AdminToken: adminToken,
		Now: func() time.Time { return now }})
	fx.listed(t, "203.0.113.10", now, ipfeed.CINS)
	e := fx.addEntry(t, "203.0.113.10", "")
	if len(e.Listings) != 1 || e.Listings[0].MuteToken != "" {
		t.Errorf("listings = %+v", e.Listings)
	}
}

func TestNetworkDelete(t *testing.T) {
	fx := newFixture(t)
	addr := fx.addEntry(t, "203.0.113.10", "")
	fx.addEntry(t, "198.51.100.0/24", "")
	both := fx.addEntry(t, "198.51.100.7", "")
	only := fx.listed(t, "203.0.113.10", now, ipfeed.CINS)
	covered := fx.listed(t, "198.51.100.7", now, ipfeed.CINS)
	fx.kicks = nil

	del := func(id string) *httptest.ResponseRecorder {
		return fx.do(http.MethodDelete, "/api/v1/network/entries/"+id, nil)
	}
	wantError(t, del("999"), http.StatusNotFound, "not found")
	wantError(t, del("x"), http.StatusNotFound, "not found")
	wantEqual(t, "kicks", fx.kicks, []bool(nil))
	for _, e := range []EntryRow{addr, both} {
		if rec := del(strconv.FormatInt(e.ID, 10)); rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
			t.Fatalf("delete = %d %s", rec.Code, rec.Body.String())
		}
	}
	wantEqual(t, "kicks", fx.kicks, []bool{false, false})
	if l, _, err := fx.st.NetListing(ctx, only.ID); err != nil || l.ResolvedAt == nil || !l.ResolvedAt.Equal(now) {
		t.Errorf("listing of the deleted entry = %+v %v, want resolved", l, err)
	}
	if l, _, err := fx.st.NetListing(ctx, covered.ID); err != nil || l.ResolvedAt != nil {
		t.Errorf("listing in the subnet still watched = %+v %v, want open", l, err)
	}
	acts, err := fx.st.RecentActivity(ctx, 1)
	must(t, err)
	if len(acts) != 1 || acts[0].Kind != "listing-resolved" || acts[0].Text != "203.0.113.10 no longer watched" {
		t.Errorf("activity = %+v", acts)
	}
}

func TestNetworkList(t *testing.T) {
	fx := newFixture(t)
	if rec := fx.do(http.MethodGet, "/api/v1/network", nil); strings.TrimSpace(rec.Body.String()) !=
		`{"entries":[],"networks":[]}` {
		t.Errorf("empty = %s", rec.Body.String())
	}

	subnet := fx.addEntry(t, "203.0.113.0/24", "Office")
	domain := fx.addEntry(t, "www.example.org", "")
	// Watched for longer than the others: it has a past.
	day := func(back int) time.Time { return now.AddDate(0, 0, -back) }
	other, err := fx.st.AddNetEntry(ctx, store.NetKindAddress, "2001:db8::1", "", day(200))
	must(t, err)
	_, err = fx.st.SetNetEntryAddresses(ctx, other.ID, other.Value, []string{other.Value}, day(200))
	must(t, err)
	earlier := now.Add(-time.Hour - store.NetAddressGrace)
	fx.leadsTo(t, domain, earlier, "198.51.100.1")
	fx.leadsTo(t, domain, now.Add(-time.Hour), "203.0.113.10")
	must(t, fx.st.SetNetEntryError(ctx, domain.ID, domain.Value, "no such host"))
	must(t, fx.st.SetNetEntriesChecked(ctx, []int64{domain.ID}, now))
	must(t, fx.st.SetNetAddressDrop(ctx, "203.0.113.10", "SBL1"))
	cells := make([]int, 64)
	cells[16], cells[40] = 3, 4
	networks := []store.NetNetwork{
		{Prefix: "203.0.112.0/22", ASN: 64500, ASName: "EXAMPLE", Listed: 7, Own: 1, DropID: "SBL2", Cells: cells,
			Partial: true},
		{Prefix: "203.0.0.0/16", ASN: 64501, ASName: "WIDE", Listed: -1},
	}
	must(t, fx.st.PutNetNetworks(ctx, networks))
	// The day the trend begins has no count: the last one before it stands in, the ones before that are left out.
	for back, listed := range map[int]int{trendDays + 9: 9, trendDays + 2: 1, 7: 5, 0: 7} {
		networks[0].Listed = listed
		must(t, fx.st.PutNetNetworkDays(ctx, networks, day(back)))
	}
	for subject, near := range map[string]int{"203.0.113.10": 4, "203.0.113.0/24": 2, "2001:db8::1": 0} {
		_, err := fx.st.SetNetAddressNear(ctx, subject, &near)
		must(t, err)
	}
	// The other entry was listed twice and is clean since the second stay ended; the first is too long ago to show.
	for _, back := range []int{pastDays + 10, 10} {
		gone := fx.listed(t, "2001:db8::1", day(back), ipfeed.CINS)
		must(t, fx.st.ResolveNetListing(ctx, gone.ID, day(back-1)))
	}
	l := fx.listed(t, "203.0.113.10", now, ipfeed.CINS)
	fx.listed(t, "203.0.113.128/25", now.Add(-time.Hour), ipfeed.IPsum)

	var got NetworkList
	fx.getJSON(t, "/api/v1/network", &got)
	if len(got.Entries) != 3 {
		t.Fatalf("entries = %+v", got.Entries)
	}
	row := ListingRow{ID: l.ID, Subject: "203.0.113.10", Names: []string{"www.example.org", "Office"},
		EntryIDs: []int64{domain.ID, subnet.ID},
		Feeds:    []ListingFeed{{Feed: ipfeed.CINS, FirstSeen: ts(now), LastSeen: ts(now)}}, FirstSeen: ts(now),
		LastSeen: ts(now), MuteToken: alert.ListingToken(secret, l.ID),
		Network: &ListingNetwork{Prefix: "203.0.112.0/22", ASN: 64500, ASName: "EXAMPLE"}}
	checked := ts(now)
	wantEqual(t, "domain entry", got.Entries[2], EntryRow{ID: domain.ID, Kind: "domain", Value: "www.example.org",
		Addresses: []EntryAddress{{Address: "203.0.113.10", Since: ts(now.Add(-time.Hour)), Drop: "SBL1",
			Network: "203.0.112.0/22", Near: new(4), Hood: "203.0.113.0/24"}},
		Earlier: []EarlierAddress{{Address: "198.51.100.1", From: ts(earlier), Until: ts(earlier)}},
		Error:   "no such host", LastChecked: &checked, Listings: []ListingRow{row},
		Past: []PastListing{{From: ts(now)}}})
	if c := got.Entries[0].LastChecked; c != nil {
		t.Errorf("subnet checked %q, want nil: saving it is no check", *c)
	}
	wantEqual(t, "subnet listings", subjects(got.Entries[0].Listings), []string{"203.0.113.10", "203.0.113.128/25"})
	wantEqual(t, "subnet past", got.Entries[0].Past, []PastListing{{From: ts(now.Add(-time.Hour))}, {From: ts(now)}})
	wantEqual(t, "subnet address", got.Entries[0].Addresses[0].Hood, "203.0.113.0/24")
	wantEqual(t, "other listings", got.Entries[1].Listings, []ListingRow{})
	if got.Entries[1].ID != other.ID {
		t.Errorf("order = %+v", got.Entries)
	}
	wantEqual(t, "other past", got.Entries[1].Past, []PastListing{{From: ts(day(10)), Until: new(ts(day(9)))}})
	wantEqual(t, "other clean since", got.Entries[1].CleanSince, new(ts(day(9))))
	// No announced network is known around it, so it has a neighbourhood but no block.
	wantEqual(t, "other address", got.Entries[1].Addresses, []EntryAddress{{Address: "2001:db8::1", Since: ts(day(200)),
		Near: new(0), Hood: "2001:db8::/48"}})
	// Both networks contain the two entries: they stand in the narrowest only, and so do their marks: the subnet,
	// the domain's address in it, and the two listings.
	wantEqual(t, "networks", got.Networks, []NetworkRow{
		{Prefix: "203.0.0.0/16", ASN: 64501, ASName: "WIDE", Entries: []int64{}, First: "203.0.0.0",
			Last: "203.0.255.255", Size: new(int64(65536)), Cells: []int{}, Marks: []NetworkMark{},
			Trend: []NetworkDay{}, Inside: []string{}},
		{Prefix: "203.0.112.0/22", ASN: 64500, ASName: "EXAMPLE", Listed: new(7), Own: 1, Drop: "SBL2",
			Entries: []int64{subnet.ID, domain.ID}, First: "203.0.112.0", Last: "203.0.115.255",
			Size: new(int64(1024)), Cells: cells,
			Marks: []NetworkMark{{From: 16, To: 31}, {From: 16, To: 16}, {From: 16, To: 16, Listed: true},
				{From: 24, To: 31, Listed: true}},
			Trend: []NetworkDay{{Day: day(trendDays + 2).Format(time.DateOnly), Listed: 1},
				{Day: day(7).Format(time.DateOnly), Listed: 5}, {Day: now.Format(time.DateOnly), Listed: 7}},
			Partial: true, Inside: []string{"203.0.0.0/16"}},
	})

	// A muted listing is no mark, and a new entry is clean since it was added.
	must(t, fx.st.SetNetMute(ctx, store.NetMute{Subject: "203.0.113.10", MutedAt: now, Feeds: []string{ipfeed.CINS}}))
	fx.getJSON(t, "/api/v1/network", &got)
	wantEqual(t, "marks with a mute", got.Networks[1].Marks, []NetworkMark{{From: 16, To: 31}, {From: 16, To: 16},
		{From: 24, To: 31, Listed: true}})
	added := fx.addEntry(t, "198.51.100.9", "")
	wantEqual(t, "added clean since", added.CleanSince, new(ts(now)))
	wantEqual(t, "added past", added.Past, []PastListing{})
}

// A domain that moved away from a listed address was listed for as long as it led there: its new address makes it
// clean since then, not since it was added.
func TestNetworkList_pastOfAnEarlierAddress(t *testing.T) {
	fx := newFixture(t)
	day := func(back int) time.Time { return now.AddDate(0, 0, -back) }
	domain, err := fx.st.AddNetEntry(ctx, store.NetKindDomain, "www.example.org", "", day(200))
	must(t, err)
	leads := func(back int, addr string) {
		t.Helper()
		_, err := fx.st.SetNetEntryAddresses(ctx, domain.ID, domain.Value, []string{addr}, day(back))
		must(t, err)
	}
	leads(40, "203.0.113.10")
	gone := fx.listed(t, "203.0.113.10", day(30), ipfeed.CINS)
	leads(21, "203.0.113.10")
	leads(20, "198.51.100.1") // the old address ends where it was last seen
	must(t, fx.st.ResolveNetListing(ctx, gone.ID, day(20)))
	// Listed again when the domain no longer led there: somebody else's stay.
	fx.addEntry(t, "203.0.113.10", "")
	fx.listed(t, "203.0.113.10", day(5), ipfeed.CINS)

	var got NetworkList
	fx.getJSON(t, "/api/v1/network", &got)
	e := got.Entries[1]
	wantEqual(t, "listings", e.Listings, []ListingRow{})
	wantEqual(t, "past", e.Past, []PastListing{{From: ts(day(30)), Until: new(ts(day(21)))}})
	wantEqual(t, "clean since", e.CleanSince, new(ts(day(21))))
	// The address itself is listed now, and was while the domain led to it.
	wantEqual(t, "past of the address", got.Entries[0].Past, []PastListing{{From: ts(day(30)),
		Until: new(ts(day(20)))}, {From: ts(day(5))}})
	if got.Entries[0].CleanSince != nil {
		t.Errorf("address clean since %s, want nil: it is listed", *got.Entries[0].CleanSince)
	}
}

// IPv4 comes before IPv6, in a domain's addresses and in the networks: as text it is the other way round.
func TestNetworkList_v4First(t *testing.T) {
	fx := newFixture(t)
	domain := fx.addEntry(t, "www.example.org", "")
	fx.leadsTo(t, domain, now, "2001:db8::1", "203.0.113.10", "198.51.100.7", "2001:db8::")
	must(t, fx.st.PutNetNetworks(ctx, []store.NetNetwork{{Prefix: "2001:db8::/32", ASN: 64500, Listed: -1},
		{Prefix: "203.0.113.0/24", ASN: 64500, Listed: -1}, {Prefix: "198.51.100.0/24", ASN: 64500, Listed: -1},
		{Prefix: "198.51.100.0/22", ASN: 64500, Listed: -1}}))

	var got NetworkList
	fx.getJSON(t, "/api/v1/network", &got)
	var addrs, nets []string
	for _, a := range got.Entries[0].Addresses {
		addrs = append(addrs, a.Address)
	}
	for _, n := range got.Networks {
		nets = append(nets, n.Prefix)
	}
	wantEqual(t, "addresses", addrs, []string{"198.51.100.7", "203.0.113.10", "2001:db8::", "2001:db8::1"})
	wantEqual(t, "networks", nets, []string{"198.51.100.0/22", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"})
	if v4First("203.0.113.1", "nonsense") >= 0 || v4First("nonsense", "2001:db8::1") <= 0 || v4First("b", "a") <= 0 {
		t.Error("what does not parse comes last, by its text")
	}
}

func TestNetworkList_entriesV4First(t *testing.T) {
	fx := newFixture(t)
	for _, v := range []string{"www.example.org", "2001:db8:41::/48", "203.0.113.10", "2001:db8::1", "a.example.org",
		"203.0.113.9", "203.0.113.0/24", "198.51.100.7"} {
		fx.addEntry(t, v, "")
	}
	var got NetworkList
	fx.getJSON(t, "/api/v1/network", &got)
	var values []string
	for _, e := range got.Entries {
		values = append(values, e.Value)
	}
	wantEqual(t, "entries", values, []string{"198.51.100.7", "203.0.113.0/24", "203.0.113.9", "203.0.113.10",
		"2001:db8::1", "2001:db8:41::/48", "a.example.org", "www.example.org"})
}

// Lists by time keep the newest first; what one pass found together has IPv4 before IPv6, whichever it stored first.
func TestNetworkListings_v4FirstAtOneTime(t *testing.T) {
	fx := newFixture(t)
	domain := fx.addEntry(t, "www.example.org", "")
	all := []string{"198.51.100.7", "2001:db8::/64", "2001:db8::1", "203.0.113.10"}
	fx.leadsTo(t, domain, now.AddDate(0, 0, -9), "2001:db8:9::9", "203.0.113.99")
	fx.leadsTo(t, domain, now.AddDate(0, 0, -5), append(all, "2001:db8:5::5")...)
	for _, subject := range all {
		fx.listed(t, subject, now.AddDate(0, 0, -3), ipfeed.CINS)
	}
	fx.listed(t, "2001:db8:5::5", now.AddDate(0, 0, -2), ipfeed.CINS)

	want := []string{"2001:db8:5::5", "198.51.100.7", "203.0.113.10", "2001:db8::/64", "2001:db8::1"}
	var net NetworkList
	fx.getJSON(t, "/api/v1/network", &net)
	wantEqual(t, "of the entry", subjects(net.Entries[0].Listings), want)
	var earlier []string
	for _, a := range net.Entries[0].Earlier {
		earlier = append(earlier, a.Address)
	}
	wantEqual(t, "earlier addresses", earlier, []string{"203.0.113.99", "2001:db8:9::9"})
	var ov Overview
	fx.getJSON(t, "/api/v1/overview", &ov)
	wantEqual(t, "on the overview", subjects(ov.Network.Listings), want)
	var fl FindingList
	fx.getJSON(t, "/api/v1/findings", &fl)
	wantEqual(t, "among the findings", subjects(fl.Listings), want)

	open, err := fx.st.NetListings(ctx, store.NetListingQuery{})
	must(t, err)
	for _, l := range open {
		at := now.AddDate(0, 0, -1)
		if l.Subject == "2001:db8:5::5" {
			at = now
		}
		must(t, fx.st.ResolveNetListing(ctx, l.ID, at))
	}
	fx.getJSON(t, "/api/v1/overview", &ov)
	wantEqual(t, "ended", subjects(ov.Network.Ended), want)
	fx.getJSON(t, "/api/v1/findings?resolved=1", &fl)
	wantEqual(t, "resolved", subjects(fl.Listings), want)
}

// With nested announced networks each address counts for its narrowest one; a domain can still lead into several.
func TestNetworkList_nestedNetworks(t *testing.T) {
	fx := newFixture(t)
	inner := fx.addEntry(t, "203.0.113.10", "")
	outer := fx.addEntry(t, "203.0.7.7", "")
	wide := fx.addEntry(t, "203.0.112.0/21", "")
	domain := fx.addEntry(t, "www.example.org", "")
	fx.leadsTo(t, domain, now, "203.0.113.10", "203.0.7.8")
	must(t, fx.st.PutNetNetworks(ctx, []store.NetNetwork{
		{Prefix: "203.0.0.0/16", ASN: 64501},
		{Prefix: "203.0.112.0/22", ASN: 64500},
	}))
	var got NetworkList
	fx.getJSON(t, "/api/v1/network", &got)
	entries := map[string][]int64{}
	marks := map[string][]NetworkMark{}
	for _, n := range got.Networks {
		entries[n.Prefix], marks[n.Prefix] = n.Entries, n.Marks
	}
	wantEqual(t, "entries", entries, map[string][]int64{
		"203.0.0.0/16":   {outer.ID, wide.ID, domain.ID},
		"203.0.112.0/22": {inner.ID, domain.ID},
	})
	wantEqual(t, "marks", marks, map[string][]NetworkMark{
		"203.0.0.0/16":   {{From: 1, To: 1}, {From: 28, To: 29}},
		"203.0.112.0/22": {{From: 16, To: 16}},
	})
}

func TestNetworkFindings(t *testing.T) {
	fx := newFixture(t)
	fx.addEntry(t, "203.0.113.0/24", "Office")
	fx.addEntry(t, "198.51.100.1", "Mail")
	fx.listed(t, "203.0.113.10", now.Add(-time.Hour), ipfeed.BlocklistDE)
	fx.listed(t, "198.51.100.1", now, ipfeed.ETCompromised)
	done := fx.listed(t, "203.0.113.99", now.Add(-2*time.Hour), ipfeed.CINS)
	must(t, fx.st.ResolveNetListing(ctx, done.ID, now))

	office, mail, closed := "203.0.113.10", "198.51.100.1", "203.0.113.99"
	for _, c := range []struct {
		query    string
		findings int
		listings []string
	}{
		{"", 3, []string{mail, office}},
		{"type=vulnerability", 3, []string{}},
		{"type=listing", 0, []string{mail, office}},
		{"product=litellm", 2, []string{}},
		{"level=now", 1, []string{mail, office}},
		{"level=watch", 1, []string{}},
		{"q=203.0.113", 0, []string{office}},
		{"q=mail", 0, []string{mail}},
		{"q=blocklist_de", 0, []string{office}},
		{"q=emerging+threats", 0, []string{mail}},
		{"resolved=1", 4, []string{mail, office, closed}},
	} {
		var got FindingList
		fx.getJSON(t, "/api/v1/findings?"+c.query, &got)
		if got.Findings == nil || got.Listings == nil {
			t.Errorf("%q: null list", c.query)
		}
		if len(got.Findings) != c.findings || !reflect.DeepEqual(subjects(got.Listings), c.listings) {
			t.Errorf("%q = %d findings, listings %v, want %d, %v", c.query, len(got.Findings),
				subjects(got.Listings), c.findings, c.listings)
		}
	}
	wantError(t, fx.do(http.MethodGet, "/api/v1/findings?type=host", nil), http.StatusBadRequest,
		"type must be vulnerability or listing")
}

func TestNetworkOverview(t *testing.T) {
	fx := newFixture(t)
	fx.addEntry(t, "203.0.113.10", "")
	domain := fx.addEntry(t, "www.example.org", "")
	fx.leadsTo(t, domain, now, "203.0.113.10", "203.0.113.11")
	fx.listed(t, "203.0.113.10", now, ipfeed.CINS, ipfeed.IPsum)
	done := fx.listed(t, "203.0.113.11", now, ipfeed.CINS)
	must(t, fx.st.ResolveNetListing(ctx, done.ID, now))
	counts := func() NetworkCounts {
		t.Helper()
		var ov Overview
		fx.getJSON(t, "/api/v1/overview", &ov)
		return ov.Network
	}
	got := counts()
	if len(got.Listings) != 1 || got.Listings[0].Subject != "203.0.113.10" {
		t.Fatalf("listings = %+v", got.Listings)
	}
	// Both entries lead to the listed address: neither is merely unchecked.
	if got.Entries != 2 || got.Unchecked != 0 || got.LastChecked != nil {
		t.Errorf("listed = %+v", got)
	}

	// An entry never checked and a checked domain that leads nowhere are both not clean.
	fx.addEntry(t, "203.0.113.20", "")
	gone := fx.addEntry(t, "gone.example.org", "")
	early := now.Add(-3 * time.Hour)
	_, err := fx.st.DB().ExecContext(ctx, `UPDATE net_entry SET last_checked = ?, error = 'no such host' WHERE id = ?`,
		early.Unix(), gone.ID)
	must(t, err)
	_, err = fx.st.DB().ExecContext(ctx, `UPDATE net_entry SET last_checked = ? WHERE id = ?`, now.Unix(), domain.ID)
	must(t, err)
	got = counts()
	if got.Entries != 4 || got.Unchecked != 2 {
		t.Errorf("unchecked = %+v", got)
	}
	// The oldest check, so the page never claims a fresher one than every entry had.
	if got.LastChecked == nil || *got.LastChecked != ts(early) {
		t.Errorf("lastChecked = %v, want %s", got.LastChecked, ts(early))
	}
}

func TestNetworkOverview_watched(t *testing.T) {
	fx := newFixture(t)
	if rec := fx.do(http.MethodGet, "/api/v1/overview", nil); !strings.Contains(rec.Body.String(), `"watched":[]`) {
		t.Errorf("no entries = %s, want an empty list", rec.Body.String())
	}

	// Added in the reverse of the expected order.
	cleanDomain := fx.addEntry(t, "clean.example.org", "")
	cleanV6 := fx.addEntry(t, "2001:db8:41::/48", "")
	clean10 := fx.addEntry(t, "203.0.113.10", "")
	clean9 := fx.addEntry(t, "203.0.113.9", "")
	unchecked := fx.addEntry(t, "203.0.113.20", "")
	nowhere := fx.addEntry(t, "gone.example.org", "")
	muted := fx.addEntry(t, "198.51.100.7", "")
	domain := fx.addEntry(t, "www.example.org", "")
	address := fx.addEntry(t, "203.0.113.12", "")
	must(t, fx.st.SetNetEntriesChecked(ctx,
		[]int64{cleanDomain.ID, cleanV6.ID, clean10.ID, clean9.ID, nowhere.ID}, now))
	must(t, fx.st.SetNetEntryError(ctx, nowhere.ID, nowhere.Value, "no such host"))

	// CINS lists two addresses of the domain, IPsum left the second; the muted address adds no feed.
	fx.leadsTo(t, domain, now, "203.0.113.12", "203.0.113.11", "198.51.100.7")
	fx.listed(t, "203.0.113.12", now, ipfeed.CINS)
	second := fx.listed(t, "203.0.113.11", now, ipfeed.CINS, ipfeed.BlocklistDE, ipfeed.IPsum)
	_, err := fx.st.DropNetListingFeed(ctx, second.ID, ipfeed.IPsum, now)
	must(t, err)
	fx.listed(t, "198.51.100.7", now, ipfeed.ETCompromised)
	must(t, fx.st.SetNetMute(ctx, store.NetMute{Subject: "198.51.100.7", MutedAt: now,
		Feeds: []string{ipfeed.ETCompromised}}))

	var ov Overview
	fx.getJSON(t, "/api/v1/overview", &ov)
	none := []WatchedAddress{}
	wantEqual(t, "watched", ov.Network.Watched, []WatchedRow{
		{ID: address.ID, Value: "203.0.113.12", Standing: "listed", Feeds: 1, Addresses: none},
		// Never checked, yet known to be listed.
		{ID: domain.ID, Value: "www.example.org", Standing: "listed", Feeds: 2, Addresses: []WatchedAddress{
			{Address: "198.51.100.7", Standing: "muted"},
			{Address: "203.0.113.11", Standing: "listed", Feeds: 2},
			{Address: "203.0.113.12", Standing: "listed", Feeds: 1},
		}},
		{ID: muted.ID, Value: "198.51.100.7", Standing: "muted", Addresses: none},
		{ID: unchecked.ID, Value: "203.0.113.20", Standing: "unchecked", Addresses: none},
		{ID: nowhere.ID, Value: "gone.example.org", Standing: "unchecked", Addresses: none},
		{ID: clean9.ID, Value: "203.0.113.9", Standing: "clean", Addresses: none},
		{ID: clean10.ID, Value: "203.0.113.10", Standing: "clean", Addresses: none},
		{ID: cleanV6.ID, Value: "2001:db8:41::/48", Standing: "clean", Addresses: none},
		{ID: cleanDomain.ID, Value: "clean.example.org", Standing: "clean", Addresses: none},
	})
	wantEqual(t, "unchecked", ov.Network.Unchecked, 2)
}

// The addresses of a watched domain: IPv4 above IPv6, each with its own standing.
func TestNetworkOverview_addressesOfADomain(t *testing.T) {
	fx := newFixture(t)
	domain := fx.addEntry(t, "www.example.org", "")
	addresses := func() []WatchedAddress {
		t.Helper()
		var ov Overview
		fx.getJSON(t, "/api/v1/overview", &ov)
		return ov.Network.Watched[0].Addresses
	}
	wantEqual(t, "not resolved yet", addresses(), []WatchedAddress{})

	checked := now.Add(-time.Hour)
	fx.leadsTo(t, domain, checked, "2001:db8::1", "203.0.113.10", "2001:db8::", "198.51.100.7")
	wantEqual(t, "not checked yet", addresses()[0], WatchedAddress{Address: "198.51.100.7", Standing: "unchecked"})

	must(t, fx.st.SetNetEntriesChecked(ctx, []int64{domain.ID}, checked))
	fx.listed(t, "203.0.113.10", checked, ipfeed.CINS)
	// This one turned up after the check.
	fx.leadsTo(t, domain, now, "203.0.113.11")
	wantEqual(t, "addresses", addresses(), []WatchedAddress{
		{Address: "198.51.100.7", Standing: "clean"},
		{Address: "203.0.113.10", Standing: "listed", Feeds: 1},
		{Address: "203.0.113.11", Standing: "unchecked"},
		{Address: "2001:db8::", Standing: "clean"},
		{Address: "2001:db8::1", Standing: "clean"},
	})
}

func TestNetworkOverview_ended(t *testing.T) {
	fx := newFixture(t)
	fx.addEntry(t, "203.0.113.0/24", "")
	fx.listed(t, "203.0.113.1", now, ipfeed.CINS)
	if rec := fx.do(http.MethodGet, "/api/v1/overview", nil); !strings.Contains(rec.Body.String(), `"ended":[]`) {
		t.Errorf("only an open listing = %s, want an empty list", rec.Body.String())
	}

	ended := func(subject string, days int) {
		t.Helper()
		l := fx.listed(t, subject, now.AddDate(0, 0, -days-1), ipfeed.CINS)
		must(t, fx.st.ResolveNetListing(ctx, l.ID, now.AddDate(0, 0, -days)))
	}
	// The one that ended last is neither the first nor the last stored; two ended at the same time.
	ended("203.0.113.2", 10)
	ended("203.0.113.3", 3)
	ended("203.0.113.4", 10)
	ended("203.0.113.5", 26*7)
	ended("203.0.113.6", 27*7)

	var ov Overview
	fx.getJSON(t, "/api/v1/overview", &ov)
	wantEqual(t, "ended", subjects(ov.Network.Ended),
		[]string{"203.0.113.3", "203.0.113.2", "203.0.113.4", "203.0.113.5"})
	wantEqual(t, "open", subjects(ov.Network.Listings), []string{"203.0.113.1"})
	if at := ov.Network.Ended[0].ResolvedAt; at == nil || *at != ts(now.AddDate(0, 0, -3)) {
		t.Errorf("resolvedAt = %v, want %s", at, ts(now.AddDate(0, 0, -3)))
	}
}

func TestNetworkOverview_endedWithoutEntry(t *testing.T) {
	fx := newFixture(t)
	deleted := fx.addEntry(t, "203.0.113.10", "")
	domain := fx.addEntry(t, "www.example.org", "")
	fx.leadsTo(t, domain, now.AddDate(0, 0, -5), "198.51.100.7", "198.51.100.8")
	fx.listed(t, "203.0.113.10", now.AddDate(0, 0, -4), ipfeed.CINS)
	for _, subject := range []string{"198.51.100.7", "198.51.100.8"} {
		l := fx.listed(t, subject, now.AddDate(0, 0, -4), ipfeed.CINS)
		must(t, fx.st.ResolveNetListing(ctx, l.ID, now.AddDate(0, 0, -1)))
	}
	ended := func() []string {
		t.Helper()
		var ov Overview
		fx.getJSON(t, "/api/v1/overview", &ov)
		return subjects(ov.Network.Ended)
	}
	wantEqual(t, "ended", ended(), []string{"198.51.100.7", "198.51.100.8"})

	// The domain moves away from one address, the entry of the other listing is deleted.
	fx.leadsTo(t, domain, now, "198.51.100.8")
	rec := fx.do(http.MethodDelete, "/api/v1/network/entries/"+strconv.FormatInt(deleted.ID, 10), nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body.String())
	}
	wantEqual(t, "ended", ended(), []string{"198.51.100.8"})
}

func TestNetworkMute(t *testing.T) {
	fx := newFixture(t)
	fx.addEntry(t, "203.0.113.10", "Mail")
	l := fx.listed(t, "203.0.113.10", now, ipfeed.CINS, ipfeed.IPsum)
	_, err := fx.st.DropNetListingFeed(ctx, l.ID, ipfeed.IPsum, now)
	must(t, err)
	changes, cancel, _ := fx.hub.h.Subscribe("")
	defer cancel()
	path := "/api/v1/mute/" + alert.ListingToken(secret, l.ID)

	var st MuteState
	fx.getJSON(t, path, &st)
	if st.Kind != "listing" || st.Finding != nil || st.Subject != "203.0.113.10" || len(st.Feeds) != 2 || st.Muted {
		t.Errorf("before = %+v", st)
	}
	wantEqual(t, "names", st.Names, []string{"Mail"})
	if ms, err := fx.st.NetMutes(ctx); err != nil || len(ms) != 0 {
		t.Fatalf("GET muted: %+v %v", ms, err)
	}
	wantError(t, fx.do(http.MethodPost, path, map[string]string{"action": "snooze"}), http.StatusBadRequest,
		"action must be mute or unmute")

	post := func(path, action, note string) MuteState {
		t.Helper()
		rec := fx.do(http.MethodPost, path, map[string]string{"action": action, "note": note})
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", action, rec.Code, rec.Body.String())
		}
		var st MuteState
		decode(t, rec, &st)
		return st
	}
	activity := func(kind, text string) {
		t.Helper()
		acts, err := fx.st.RecentActivity(ctx, 1)
		must(t, err)
		if len(acts) != 1 || acts[0].Kind != kind || acts[0].Text != text {
			t.Errorf("activity = %+v, want %s %q", acts, kind, text)
		}
	}
	if st = post(path, "mute", " delisting asked "); !st.Muted || st.MutedAt == nil || st.Note != "delisting asked" {
		t.Errorf("muted = %+v", st)
	}
	activity("muted", "203.0.113.10 muted: delisting asked")
	select {
	case <-changes:
	default:
		t.Error("mute published no change")
	}
	m, _, err := fx.st.NetMute(ctx, "203.0.113.10")
	must(t, err)
	wantEqual(t, "muted feeds", m.Feeds, []string{ipfeed.CINS})
	var fl FindingList
	fx.getJSON(t, "/api/v1/findings?type=listing", &fl)
	if len(fl.Listings) != 1 || !fl.Listings[0].Muted {
		t.Errorf("listings = %+v, want muted", fl.Listings)
	}

	// The mute outlives the listing; the old link acts on the new one. A feed the mute does not know ends it.
	must(t, fx.st.ResolveNetListing(ctx, l.ID, now))
	fx.listed(t, "203.0.113.10", now.Add(time.Hour), ipfeed.CINS)
	st = MuteState{}
	fx.getJSON(t, path, &st)
	if !st.Muted || len(st.Feeds) != 1 {
		t.Errorf("relisted = %+v, want the open listing, muted", st)
	}
	fx.listed(t, "203.0.113.10", now.Add(time.Hour), ipfeed.BlocklistDE)
	st = MuteState{}
	fx.getJSON(t, path, &st)
	if st.Muted || st.MutedAt != nil || st.Note != "" {
		t.Errorf("further feed = %+v, want not muted", st)
	}

	post(path, "mute", "")
	if st = post(path, "unmute", ""); st.Muted {
		t.Errorf("unmuted = %+v", st)
	}
	activity("unmuted", "203.0.113.10 unmuted")
	if _, ok, err := fx.st.NetMute(ctx, "203.0.113.10"); err != nil || ok {
		t.Errorf("mute still stored: %v", err)
	}
}

// Muted once every feed let go of it: the mute knows the feeds of that episode.
func TestNetworkMute_delisted(t *testing.T) {
	fx := newFixture(t)
	fx.addEntry(t, "203.0.113.10", "")
	l := fx.listed(t, "203.0.113.10", now, ipfeed.CINS, ipfeed.IPsum)
	for _, f := range []string{ipfeed.CINS, ipfeed.IPsum} {
		_, err := fx.st.DropNetListingFeed(ctx, l.ID, f, now)
		must(t, err)
	}
	path := "/api/v1/mute/" + alert.ListingToken(secret, l.ID)
	if rec := fx.do(http.MethodPost, path, map[string]string{"action": "mute"}); rec.Code != http.StatusOK {
		t.Fatalf("mute = %d %s", rec.Code, rec.Body.String())
	}
	m, _, err := fx.st.NetMute(ctx, "203.0.113.10")
	must(t, err)
	wantEqual(t, "muted feeds", m.Feeds, []string{ipfeed.CINS, ipfeed.IPsum})
	fx.listed(t, "203.0.113.10", now.Add(time.Hour), ipfeed.IPsum)
	var st MuteState
	fx.getJSON(t, path, &st)
	if !st.Muted {
		t.Errorf("relisted by one of its feeds = %+v, want muted", st)
	}
}

func TestNetworkMute_tokens(t *testing.T) {
	fx := newFixture(t)
	l := fx.listed(t, "203.0.113.10", now, ipfeed.CINS)
	good := alert.ListingToken(secret, l.ID)
	flipped := "A"
	if strings.HasSuffix(good, "A") {
		flipped = "B"
	}
	for _, token := range []string{
		good[:len(good)-1] + flipped,
		alert.ListingToken([]byte("other-secret"), l.ID),
		alert.ListingToken(secret, 9999), // well signed, no such listing
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			wantError(t, fx.do(method, "/api/v1/mute/"+token, map[string]string{"action": "mute"}),
				http.StatusNotFound, "not found")
		}
	}
	// A finding's token still reaches the finding, also with the id of a listing.
	var st MuteState
	fx.getJSON(t, "/api/v1/mute/"+alert.Token(secret, fx.f1.ID), &st)
	if st.Kind != "finding" || st.Finding == nil || st.Finding.ID != fx.f1.ID || st.Names != nil || st.Feeds != nil {
		t.Errorf("finding state = %+v", st)
	}
}

func TestNetwork_storeFailureIs500(t *testing.T) {
	fx := newFixture(t)
	must(t, fx.st.Close())
	entry := map[string]string{"value": "203.0.113.10"}
	token := alert.ListingToken(secret, 1)
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/network"},
		{http.MethodPost, "/api/v1/network/entries"},
		{http.MethodDelete, "/api/v1/network/entries/1"},
		{http.MethodGet, "/api/v1/findings?type=listing"},
		{http.MethodGet, "/api/v1/mute/" + token},
	} {
		wantError(t, fx.do(c.method, c.path, entry), http.StatusInternalServerError, "internal error")
	}
}
