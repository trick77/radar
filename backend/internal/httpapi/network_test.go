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
	other := fx.addEntry(t, "2001:db8::1", "")
	earlier := now.Add(-time.Hour - store.NetAddressGrace)
	fx.leadsTo(t, domain, earlier, "198.51.100.1")
	fx.leadsTo(t, domain, now.Add(-time.Hour), "203.0.113.10")
	must(t, fx.st.SetNetEntryError(ctx, domain.ID, domain.Value, "no such host"))
	must(t, fx.st.SetNetEntriesChecked(ctx, []int64{domain.ID}, now))
	must(t, fx.st.SetNetAddressDrop(ctx, "203.0.113.10", "SBL1"))
	must(t, fx.st.PutNetNetworks(ctx, []store.NetNetwork{
		{Prefix: "203.0.112.0/22", ASN: 64500, ASName: "EXAMPLE", Listed: 7, Own: 1, DropID: "SBL2"},
		{Prefix: "203.0.0.0/16", ASN: 64501, ASName: "WIDE"},
	}))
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
	wantEqual(t, "domain entry", got.Entries[1], EntryRow{ID: domain.ID, Kind: "domain", Value: "www.example.org",
		Addresses: []EntryAddress{{Address: "203.0.113.10", Since: ts(now.Add(-time.Hour)), Drop: "SBL1"}},
		Earlier:   []EarlierAddress{{Address: "198.51.100.1", From: ts(earlier), Until: ts(earlier)}},
		Error:     "no such host", LastChecked: &checked, Listings: []ListingRow{row}})
	if c := got.Entries[0].LastChecked; c != nil {
		t.Errorf("subnet checked %q, want nil: saving it is no check", *c)
	}
	wantEqual(t, "subnet listings", subjects(got.Entries[0].Listings), []string{"203.0.113.10", "203.0.113.128/25"})
	wantEqual(t, "other listings", got.Entries[2].Listings, []ListingRow{})
	if got.Entries[2].ID != other.ID {
		t.Errorf("order = %+v", got.Entries)
	}
	// Both networks contain the two entries: they stand in the narrowest only.
	wantEqual(t, "networks", got.Networks, []NetworkRow{
		{Prefix: "203.0.0.0/16", ASN: 64501, ASName: "WIDE", Entries: []int64{}},
		{Prefix: "203.0.112.0/22", ASN: 64500, ASName: "EXAMPLE", Listed: 7, Own: 1, Drop: "SBL2",
			Entries: []int64{subnet.ID, domain.ID}},
	})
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
	wantEqual(t, "networks", got.Networks, []NetworkRow{
		{Prefix: "203.0.0.0/16", ASN: 64501, Entries: []int64{outer.ID, wide.ID, domain.ID}},
		{Prefix: "203.0.112.0/22", ASN: 64500, Entries: []int64{inner.ID, domain.ID}},
	})
}

func TestNetworkAddress(t *testing.T) {
	fx := newFixture(t)
	subnet := fx.addEntry(t, "203.0.113.0/24", "Office")
	addr := fx.addEntry(t, "203.0.113.1", "")
	must(t, fx.st.PutNetNetworks(ctx, []store.NetNetwork{{Prefix: "203.0.112.0/22", ASN: 64500, Listed: 3}}))
	old := fx.listed(t, "203.0.113.1", now.Add(-3*time.Hour), ipfeed.CINS)
	must(t, fx.st.ResolveNetListing(ctx, old.ID, now.Add(-2*time.Hour)))
	for i, a := range []store.Activity{
		{Kind: "listing-new", Text: "203.0.113.1 listed on cins"},
		{Kind: "listing-new", Text: "203.0.113.10 listed on cins"},
		{Kind: "muted", Text: "203.0.113.1 muted"},
		{Kind: "listing-resolved", Text: "203.0.113.1 no longer listed"},
	} {
		a.At = now.Add(time.Duration(i) * time.Minute)
		must(t, fx.st.AddActivity(ctx, a))
	}

	var d AddressDetail
	fx.getJSON(t, "/api/v1/network/addresses/203.0.113.1", &d)
	wantEqual(t, "names", d.Names, []string{"Office"})
	if d.Subject != "203.0.113.1" || len(d.Entries) != 2 || d.Entries[0].ID != addr.ID ||
		d.Entries[1].ID != subnet.ID {
		t.Errorf("detail = %+v", d)
	}
	if d.Listing == nil || d.Listing.ID != old.ID || d.Listing.ResolvedAt == nil {
		t.Errorf("listing = %+v, want the resolved one", d.Listing)
	}
	if d.Network == nil || d.Network.Listed != 3 || !reflect.DeepEqual(d.Network.Entries, []int64{subnet.ID, addr.ID}) {
		t.Errorf("network = %+v", d.Network)
	}
	if len(d.History) != 2 || d.History[0].Kind != "listing-resolved" || d.History[1].Kind != "listing-new" {
		t.Errorf("history = %+v", d.History)
	}

	open := fx.listed(t, "203.0.113.1", now, ipfeed.CINS)
	fx.getJSON(t, "/api/v1/network/addresses/203.0.113.1", &d)
	if d.Listing == nil || d.Listing.ID != open.ID {
		t.Errorf("listing = %+v, want the open one", d.Listing)
	}

	// A segment inside the watched subnet, host bits and all.
	seg := AddressDetail{}
	fx.getJSON(t, "/api/v1/network/addresses/203.0.113.129-25", &seg)
	if seg.Subject != "203.0.113.128/25" || len(seg.Entries) != 1 || seg.Listing != nil || seg.History == nil {
		t.Errorf("segment = %+v", seg)
	}

	// Not watched, but once listed.
	fx.listed(t, "2001:db8::/48", now, ipfeed.CINS)
	gone := AddressDetail{}
	fx.getJSON(t, "/api/v1/network/addresses/2001:db8::-48", &gone)
	if gone.Listing == nil || gone.Network != nil || gone.Names == nil || gone.Entries == nil {
		t.Errorf("unwatched = %+v", gone)
	}

	for _, s := range []string{"192.0.2.1", "203.0.0.0-16", "nonsense"} {
		wantError(t, fx.do(http.MethodGet, "/api/v1/network/addresses/"+s, nil), http.StatusNotFound, "not found")
	}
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

// What is listed around an own address, and Spamhaus DROP, are information only.
func TestNetworkFindings_neighboursAreNoListing(t *testing.T) {
	fx := newFixture(t)
	fx.addEntry(t, "203.0.113.10", "")
	must(t, fx.st.SetNetAddressDrop(ctx, "203.0.113.10", "SBL1"))
	must(t, fx.st.PutNetNetworks(ctx, []store.NetNetwork{{Prefix: "203.0.113.0/24", ASN: 64500, Listed: 12,
		DropID: "SBL1"}}))
	var got FindingList
	fx.getJSON(t, "/api/v1/findings", &got)
	wantEqual(t, "listings", got.Listings, []ListingRow{})
	var nl NetworkList
	fx.getJSON(t, "/api/v1/network", &nl)
	if len(nl.Networks) != 1 || nl.Networks[0].Listed != 12 || nl.Networks[0].Drop != "SBL1" {
		t.Errorf("networks = %+v", nl.Networks)
	}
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
		{http.MethodGet, "/api/v1/network/addresses/203.0.113.10"},
		{http.MethodGet, "/api/v1/findings?type=listing"},
		{http.MethodGet, "/api/v1/mute/" + token},
	} {
		wantError(t, fx.do(c.method, c.path, entry), http.StatusInternalServerError, "internal error")
	}
}
