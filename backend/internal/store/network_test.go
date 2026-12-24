package store

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

// t1 and t2 are later passes than t0.
var (
	t1 = t0.Add(time.Hour)
	t2 = t0.Add(2 * time.Hour)
)

// addEntry adds an entry leading to addrs at t0.
func addEntry(t *testing.T, s *Store, kind, value, label string, addrs ...string) NetEntry {
	t.Helper()
	e, err := s.AddNetEntry(t.Context(), kind, value, label, t0)
	if err != nil {
		t.Fatal(err)
	}
	setAddrs(t, s, e, t0, addrs...)
	return e
}

func setAddrs(t *testing.T, s *Store, e NetEntry, at time.Time, addrs ...string) (changed bool) {
	t.Helper()
	changed, err := s.SetNetEntryAddresses(t.Context(), e.ID, e.Value, addrs, at)
	if err != nil {
		t.Fatal(err)
	}
	return changed
}

func entry(t *testing.T, s *Store, id int64) NetEntry {
	t.Helper()
	e, ok, err := s.NetEntry(t.Context(), id)
	if err != nil || !ok {
		t.Fatalf("entry %d = %v, %v", id, ok, err)
	}
	return e
}

func putFeed(t *testing.T, s *Store, subject, feed, detail string, at time.Time) (NetListing, bool, bool) {
	t.Helper()
	l, newListing, newFeed, err := s.PutNetListingFeed(t.Context(), subject, feed, detail, at)
	if err != nil {
		t.Fatal(err)
	}
	return l, newListing, newFeed
}

func dropFeed(t *testing.T, s *Store, id int64, feed string, at time.Time) bool {
	t.Helper()
	resolved, err := s.DropNetListingFeed(t.Context(), id, feed, at)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func TestNetEntry_addDuplicateDelete(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	e, err := s.AddNetEntry(ctx, NetKindAddress, "203.0.113.7", "mail", t0)
	if err != nil {
		t.Fatal(err)
	}
	if got := entry(t, s, e.ID); !reflect.DeepEqual(got, e) || got.LastChecked != nil {
		t.Errorf("entry = %+v, want %+v", got, e)
	}
	if _, err := s.AddNetEntry(ctx, NetKindAddress, "203.0.113.7", "again", t1); !errors.Is(err, ErrNetEntryExists) {
		t.Errorf("duplicate = %v, want ErrNetEntryExists", err)
	}
	if _, err := s.AddNetEntry(ctx, "host", "x", "", t0); err == nil || errors.Is(err, ErrNetEntryExists) {
		t.Errorf("unknown kind = %v, want a constraint error", err)
	}

	setAddrs(t, s, e, t0, "203.0.113.7")
	if existed, err := s.DeleteNetEntry(ctx, e.ID); err != nil || !existed {
		t.Fatalf("delete = %v, %v", existed, err)
	}
	if existed, err := s.DeleteNetEntry(ctx, e.ID); err != nil || existed {
		t.Errorf("second delete = %v, %v", existed, err)
	}
	var n int
	if err := s.DB().QueryRowContext(ctx, `SELECT count(*) FROM net_entry_address`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d addresses left (%v), want the delete to cascade", n, err)
	}
	if _, ok, err := s.NetEntry(ctx, e.ID); ok || err != nil {
		t.Errorf("deleted entry = %v, %v", ok, err)
	}
	// A pass that still holds the deleted entry stores nothing and does not fail.
	setAddrs(t, s, e, t1, "203.0.113.7")
	if ws, err := s.NetWatched(ctx); err != nil || len(ws) != 0 {
		t.Errorf("watched = %+v, %v", ws, err)
	}

	// Nor does it reach the next entry: that one has an id of its own, and by value even with the same one.
	next, err := s.AddNetEntry(ctx, NetKindDomain, "example.org", "", t1)
	if err != nil {
		t.Fatal(err)
	}
	if next.ID == e.ID {
		t.Errorf("id %d of the deleted entry was used again", e.ID)
	}
	stale := NetEntry{ID: next.ID, Value: e.Value}
	if setAddrs(t, s, stale, t1, "203.0.113.7") {
		t.Error("addresses of another entry reported as a change")
	}
	if err := s.SetNetEntryError(ctx, stale.ID, stale.Value, "no such host"); err != nil {
		t.Fatal(err)
	}
	if got := entry(t, s, next.ID); !reflect.DeepEqual(got, next) {
		t.Errorf("entry = %+v, want %+v untouched", got, next)
	}
}

func TestSetNetEntryAddresses_keepsHistory(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	day1, day2 := t0.Add(NetAddressGrace), t0.Add(2*NetAddressGrace)
	e := addEntry(t, s, NetKindDomain, "example.org", "", "203.0.113.7", "203.0.113.8", "203.0.113.7")
	if err := s.SetNetAddressDrop(ctx, "203.0.113.8", "SBL1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetNetEntryError(ctx, e.ID, e.Value, "no such host"); err != nil {
		t.Fatal(err)
	}
	both := []NetEntryAddress{
		{EntryID: e.ID, Address: "203.0.113.7", FirstSeen: t0},
		{EntryID: e.ID, Address: "203.0.113.8", FirstSeen: t0, DropID: "SBL1"}}
	got := entry(t, s, e.ID)
	if got.Error != "no such host" || got.LastChecked != nil || len(got.Earlier) != 0 ||
		!reflect.DeepEqual(got.Addresses, both) {
		t.Errorf("after an error = %+v, want both addresses kept, not checked", got)
	}

	// Missing from an answer, an address stays until a day after the last one that had it.
	if setAddrs(t, s, e, day1.Add(-time.Second), "203.0.113.8") {
		t.Error("change reported for an address missing less than a day")
	}
	if got = entry(t, s, e.ID); got.Error != "" || got.LastChecked != nil || len(got.Earlier) != 0 ||
		!reflect.DeepEqual(got.Addresses, both) {
		t.Errorf("after a partial answer = %+v, want both addresses kept and the error cleared", got)
	}
	if !setAddrs(t, s, e, day1, "203.0.113.8", "203.0.113.9") {
		t.Error("no change reported for an ended and a new address")
	}
	if !setAddrs(t, s, e, day2, "203.0.113.7", "203.0.113.8") {
		t.Error("no change reported for a returned address")
	}
	got = entry(t, s, e.ID)
	if want := []NetEntryAddress{
		{EntryID: e.ID, Address: "203.0.113.7", FirstSeen: day2},
		{EntryID: e.ID, Address: "203.0.113.8", FirstSeen: t0, DropID: "SBL1"},
	}; !reflect.DeepEqual(got.Addresses, want) {
		t.Errorf("current = %+v, want %+v", got.Addresses, want)
	}
	if want := []NetEntryAddress{
		{EntryID: e.ID, Address: "203.0.113.9", FirstSeen: day1, Until: &day1},
		{EntryID: e.ID, Address: "203.0.113.7", FirstSeen: t0, Until: &t0},
	}; !reflect.DeepEqual(got.Earlier, want) {
		t.Errorf("earlier = %+v, want %+v", got.Earlier, want)
	}

	if err := s.SetNetEntriesChecked(ctx, []int64{e.ID, 999}, day2); err != nil {
		t.Fatal(err)
	}
	if got = entry(t, s, e.ID); got.LastChecked == nil || !got.LastChecked.Equal(day2) {
		t.Errorf("checked = %v, want %v", got.LastChecked, day2)
	}

	if err := s.SetNetAddressDrop(ctx, "203.0.113.8", ""); err != nil {
		t.Fatal(err)
	}
	setAddrs(t, s, e, day2.Add(NetAddressGrace))
	if got = entry(t, s, e.ID); len(got.Addresses) != 0 || len(got.Earlier) != 4 {
		t.Errorf("after a day without any = %+v", got)
	}
	for _, a := range got.Earlier {
		if a.DropID != "" {
			t.Errorf("drop id of %s = %q, want cleared", a.Address, a.DropID)
		}
	}
}

func TestNetWatched_dedupsEntriesOnOneSubject(t *testing.T) {
	s := open(t)
	a := addEntry(t, s, NetKindAddress, "203.0.113.7", "mail", "203.0.113.7")
	d := addEntry(t, s, NetKindDomain, "example.org", "web", "203.0.113.7", "203.0.113.9")
	n := addEntry(t, s, NetKindSubnet, "2001:db8::/32", "", "2001:db8::/32")
	setAddrs(t, s, d, t0.Add(NetAddressGrace), "203.0.113.7") // .9 is history, no longer watched
	got, err := s.NetWatched(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := []NetWatched{
		{Subject: "2001:db8::/32", Entries: []NetWatchedEntry{{ID: n.ID, Kind: NetKindSubnet, Value: "2001:db8::/32"}}},
		{Subject: "203.0.113.7", Entries: []NetWatchedEntry{
			{ID: a.ID, Kind: NetKindAddress, Value: "203.0.113.7", Label: "mail"},
			{ID: d.ID, Kind: NetKindDomain, Value: "example.org", Label: "web"}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("watched = %+v, want %+v", got, want)
	}
	es, err := s.NetEntries(t.Context())
	if err != nil || len(es) != 3 || len(es[1].Addresses) != 1 || len(es[1].Earlier) != 1 || len(es[2].Addresses) != 1 {
		t.Errorf("entries = %+v, %v", es, err)
	}
}

func TestNetListing_episodes(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	const ip = "203.0.113.7"
	l, newListing, newFeed := putFeed(t, s, ip, "ipsum", "1", t0)
	if !newListing || !newFeed || l.ID == 0 || l.Subject != ip || len(l.Feeds) != 1 {
		t.Fatalf("first = %+v, %v, %v", l, newListing, newFeed)
	}
	if again, newListing, newFeed := putFeed(t, s, ip, "ipsum", "3", t1); newListing || newFeed || again.ID != l.ID {
		t.Errorf("same feed again = %+v, %v, %v", again, newListing, newFeed)
	}
	if more, newListing, newFeed := putFeed(t, s, ip, "cins", "", t1); newListing || !newFeed || more.ID != l.ID {
		t.Errorf("further feed = %+v, %v, %v", more, newListing, newFeed)
	}

	// A feed that leaves and returns inside the episode is not new.
	if dropFeed(t, s, l.ID, "ipsum", t1) {
		t.Error("resolved while cins still lists it")
	}
	if got, _, _ := s.NetListing(ctx, l.ID); got.Feeds[0].GoneAt == nil || !got.Feeds[0].GoneAt.Equal(t1) {
		t.Errorf("gone feed = %+v", got.Feeds[0])
	}
	back, newListing, newFeed := putFeed(t, s, ip, "ipsum", "4", t2)
	if newListing || newFeed {
		t.Errorf("returning feed = %v, %v, want neither new", newListing, newFeed)
	}
	want := NetListing{ID: l.ID, Subject: ip, FirstSeen: t0, LastSeen: t2, Feeds: []NetListingFeed{
		{ListingID: l.ID, Feed: "ipsum", Detail: "4", FirstSeen: t0, LastSeen: t2},
		{ListingID: l.ID, Feed: "cins", FirstSeen: t1, LastSeen: t1}}}
	if !reflect.DeepEqual(back, want) {
		t.Errorf("listing = %+v, want %+v", back, want)
	}

	if dropFeed(t, s, l.ID, "cins", t2) || !dropFeed(t, s, l.ID, "ipsum", t2) {
		t.Error("want the listing resolved by its last feed only")
	}
	if dropFeed(t, s, l.ID, "ipsum", t2.Add(time.Hour)) {
		t.Error("a resolved listing resolved again")
	}
	if _, ok, err := s.OpenNetListing(ctx, ip); ok || err != nil {
		t.Errorf("open after resolve = %v, %v", ok, err)
	}

	next, newListing, newFeed := putFeed(t, s, ip, "ipsum", "1", t2.Add(time.Hour))
	if !newListing || !newFeed || next.ID == l.ID || len(next.Feeds) != 1 {
		t.Errorf("relisted = %+v, %v, %v; want a new episode", next, newListing, newFeed)
	}
	if got, ok, err := s.OpenNetListing(ctx, ip); err != nil || !ok || !reflect.DeepEqual(got, next) {
		t.Errorf("open = %+v, %v, %v", got, ok, err)
	}
	if got, ok, _ := s.NetListing(ctx, l.ID); !ok || got.ResolvedAt == nil || !got.ResolvedAt.Equal(t2) {
		t.Errorf("first episode = %+v, want resolved at t2", got)
	}
}

func TestNetListings_filters(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	a, _, _ := putFeed(t, s, "203.0.113.7", "cins", "", t0)
	b, _, _ := putFeed(t, s, "203.0.113.128/25", "cins", "", t1)
	if err := s.ResolveNetListing(ctx, a.ID, t1); err != nil {
		t.Fatal(err)
	}
	if err := s.ResolveNetListing(ctx, a.ID, t2); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.NetListing(ctx, a.ID); got.ResolvedAt == nil || !got.ResolvedAt.Equal(t1) ||
		got.Feeds[0].GoneAt != nil {
		t.Errorf("resolved = %+v, want the first time kept and the feed not gone", got)
	}
	c, _, _ := putFeed(t, s, "203.0.113.7", "cins", "", t2)
	for _, tc := range []struct {
		name string
		q    NetListingQuery
		want []int64
	}{
		{"open", NetListingQuery{}, []int64{c.ID, b.ID}},
		{"all", NetListingQuery{IncludeResolved: true}, []int64{c.ID, b.ID, a.ID}},
	} {
		ls, err := s.NetListings(ctx, tc.q)
		if err != nil {
			t.Fatal(err)
		}
		var got []int64
		for _, l := range ls {
			got = append(got, l.ID)
			if len(l.Feeds) != 1 || l.Feeds[0].ListingID != l.ID {
				t.Errorf("%s: feeds of %d = %+v", tc.name, l.ID, l.Feeds)
			}
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s = %v, want %v", tc.name, got, tc.want)
		}
	}
	if _, ok, err := s.NetListing(ctx, 999); ok || err != nil {
		t.Errorf("unknown listing = %v, %v", ok, err)
	}
}

func TestPutNetNetworks_replacesAllOrNothing(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	first := []NetNetwork{{Prefix: "198.51.100.0/24", ASN: 64500, ASName: "Old"}}
	if err := s.PutNetNetworks(ctx, first); err != nil {
		t.Fatal(err)
	}
	dup := []NetNetwork{{Prefix: "203.0.113.0/24"}, {Prefix: "203.0.113.0/24"}}
	if err := s.PutNetNetworks(ctx, dup); err == nil {
		t.Fatal("a prefix was stored twice")
	}
	if got, err := s.NetNetworks(ctx); err != nil || !reflect.DeepEqual(got, first) {
		t.Errorf("after a failed replace = %+v, %v", got, err)
	}
	next := []NetNetwork{
		{Prefix: "2001:db8::/32", ASN: 4200000000, ASName: "Six"},
		{Prefix: "203.0.113.0/24", ASN: 64501, ASName: "New", Listed: 5, Own: 1, DropID: "SBL2",
			Cells: []int{0, 3, 2, 0}}}
	if err := s.PutNetNetworks(ctx, next); err != nil {
		t.Fatal(err)
	}
	if got, err := s.NetNetworks(ctx); err != nil || !reflect.DeepEqual(got, next) {
		t.Errorf("networks = %+v, %v", got, err)
	}
}

func TestNetNetworkDays(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	put := func(at time.Time, ns ...NetNetwork) {
		t.Helper()
		if err := s.PutNetNetworkDays(ctx, ns, at); err != nil {
			t.Fatal(err)
		}
	}
	a, b := "198.51.100.0/24", "203.0.113.0/24"
	day := func(back int) time.Time { return t0.AddDate(0, 0, -back) }
	text := func(back int) string { return day(back).UTC().Format(time.DateOnly) }
	put(day(89), NetNetwork{Prefix: a, Listed: 9})
	put(day(1), NetNetwork{Prefix: a, Listed: 4, Own: 1}, NetNetwork{Prefix: b, Listed: 0})
	// The last count of a day is the day's, and a network not counted yet has none.
	put(t0, NetNetwork{Prefix: a, Listed: 5}, NetNetwork{Prefix: b, Listed: -1})
	put(t0.Add(time.Minute), NetNetwork{Prefix: a, Listed: 6, Own: 2})

	want := []NetNetworkDay{
		{Day: text(89), Prefix: a, Listed: 9},
		{Day: text(1), Prefix: a, Listed: 4, Own: 1},
		{Day: text(0), Prefix: a, Listed: 6, Own: 2},
		{Day: text(1), Prefix: b, Listed: 0},
	}
	if got, err := s.NetNetworkDays(ctx, ""); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("days = %+v, %v, want %+v", got, err, want)
	}
	if got, err := s.NetNetworkDays(ctx, text(0)); err != nil || !reflect.DeepEqual(got, want[2:3]) {
		t.Errorf("days from today = %+v, %v, want %+v", got, err, want[2:3])
	}
	// A day older than the keep goes with the next count, whatever is counted then.
	put(day(-2))
	if got, err := s.NetNetworkDays(ctx, ""); err != nil || !reflect.DeepEqual(got, want[1:]) {
		t.Errorf("days after the keep = %+v, %v, want %+v", got, err, want[1:])
	}
}

func TestSetNetAddressNear(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	first := addEntry(t, s, NetKindAddress, "203.0.113.7", "", "203.0.113.7")
	domain := addEntry(t, s, NetKindDomain, "www.example.org", "", "203.0.113.7", "203.0.113.8")
	near := func(id int64) []*int {
		var out []*int
		for _, a := range entry(t, s, id).Addresses {
			out = append(out, a.Near)
		}
		return out
	}
	if got := near(domain.ID); !reflect.DeepEqual(got, []*int{nil, nil}) {
		t.Errorf("near before the first count = %v", got)
	}
	set := func(n *int, want bool) {
		t.Helper()
		if changed, err := s.SetNetAddressNear(ctx, "203.0.113.7", n); err != nil || changed != want {
			t.Errorf("SetNetAddressNear = %v, %v, want %v", changed, err, want)
		}
	}
	zero, three := 0, 3
	set(nil, false)
	// None around it is a count too.
	set(&zero, true)
	set(&zero, false)
	set(&three, true)
	// Every entry leading to the address has it.
	if got := near(first.ID); !reflect.DeepEqual(got, []*int{&three}) {
		t.Errorf("near of the address = %v", got)
	}
	if got := near(domain.ID); !reflect.DeepEqual(got, []*int{&three, nil}) {
		t.Errorf("near of the domain = %v", got)
	}
	set(nil, true)
}

func TestNetMute_roundTrip(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	const ip = "203.0.113.7"
	if _, ok, err := s.NetMute(ctx, ip); ok || err != nil {
		t.Errorf("unmuted = %v, %v", ok, err)
	}
	if err := s.SetNetMute(ctx, NetMute{Subject: ip, MutedAt: t0}); err != nil {
		t.Fatal(err)
	}
	want := NetMute{Subject: ip, MutedAt: t1, Feeds: []string{"cins", "ipsum"}, Note: "known"}
	if err := s.SetNetMute(ctx, want); err != nil {
		t.Fatal(err)
	}
	other := NetMute{Subject: "203.0.113.128/25", MutedAt: t0}
	if err := s.SetNetMute(ctx, other); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := s.NetMute(ctx, ip); err != nil || !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("mute = %+v, %v, %v", got, ok, err)
	}
	if got, err := s.NetMutes(ctx); err != nil ||
		!reflect.DeepEqual(got, map[string]NetMute{ip: want, other.Subject: other}) {
		t.Errorf("mutes = %+v, %v", got, err)
	}
	if err := s.ClearNetMute(ctx, ip); err != nil {
		t.Fatal(err)
	}
	if got, err := s.NetMutes(ctx); err != nil || len(got) != 1 {
		t.Errorf("mutes after clear = %+v, %v", got, err)
	}
}

func TestAlert_listingRoundTrip(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	l, _, _ := putFeed(t, s, "203.0.113.7", "cins", "", t0)
	a := Alert{ListingID: l.ID, Dedup: "net:1:cins", Level: LevelNow, Title: "listed", CreatedAt: t0}
	if queued, err := s.QueueAlert(ctx, &a); err != nil || !queued {
		t.Fatalf("queue = %v, %v", queued, err)
	}
	c := Alert{ListingID: l.ID, Dedup: "net:1:ipsum", Level: LevelNow, Title: "covered", CreatedAt: t1}
	if queued, err := s.CoverAlert(ctx, &c); err != nil || !queued {
		t.Fatalf("cover = %v, %v", queued, err)
	}
	sum := Alert{Dedup: "netgroup:x:1", Level: LevelNow, Title: "subnet", CreatedAt: t1}
	rows := []Alert{{ListingID: l.ID, Dedup: "net:1:et", Level: LevelNow, Title: "covered", CreatedAt: t2}}
	if queued, err := s.QueueSummary(ctx, &sum, rows); err != nil || !queued {
		t.Fatalf("summary = %v, %v", queued, err)
	}
	if got, err := s.PendingAlerts(ctx); err != nil || !reflect.DeepEqual(got, []Alert{a, sum}) {
		t.Errorf("pending = %+v, %v", got, err)
	}
	if got, err := s.AlertsForListing(ctx, l.ID); err != nil || !reflect.DeepEqual(got, []Alert{a, c, rows[0]}) {
		t.Errorf("listing's alerts = %+v, %v", got, err)
	}
	bad := Alert{ListingID: 999, Dedup: "net:999:cins", Level: LevelNow, Title: "x", CreatedAt: t0}
	if _, err := s.QueueAlert(ctx, &bad); err == nil {
		t.Error("an alert of an unknown listing was stored")
	}
}

// Every method reports a database error instead of an empty answer.
func TestNetwork_closedDatabase(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func() error{
		"AddNetEntry":          func() error { _, err := s.AddNetEntry(ctx, NetKindDomain, "x", "", t0); return err },
		"DeleteNetEntry":       func() error { _, err := s.DeleteNetEntry(ctx, 1); return err },
		"NetEntries":           func() error { _, err := s.NetEntries(ctx); return err },
		"NetEntry":             func() error { _, _, err := s.NetEntry(ctx, 1); return err },
		"SetNetEntryAddresses": func() error { _, err := s.SetNetEntryAddresses(ctx, 1, "x", nil, t0); return err },
		"SetNetEntriesChecked": func() error { return s.SetNetEntriesChecked(ctx, []int64{1}, t0) },
		"OpenNetListingsCovered": func() error {
			_, err := s.OpenNetListingsCovered(ctx, "x", t0)
			return err
		},
		"NetWatched":         func() error { _, err := s.NetWatched(ctx); return err },
		"PutNetListingFeed":  func() error { _, _, _, err := s.PutNetListingFeed(ctx, "x", "f", "", t0); return err },
		"DropNetListingFeed": func() error { _, err := s.DropNetListingFeed(ctx, 1, "f", t0); return err },
		"NetListings":        func() error { _, err := s.NetListings(ctx, NetListingQuery{}); return err },
		"OpenNetListing":     func() error { _, _, err := s.OpenNetListing(ctx, "x"); return err },
		"NetNetworks":        func() error { _, err := s.NetNetworks(ctx); return err },
		"PutNetNetworkDays":  func() error { return s.PutNetNetworkDays(ctx, nil, t0) },
		"NetNetworkDays":     func() error { _, err := s.NetNetworkDays(ctx, ""); return err },
		"SetNetAddressNear":  func() error { _, err := s.SetNetAddressNear(ctx, "x", nil); return err },
		"NetMute":            func() error { _, _, err := s.NetMute(ctx, "x"); return err },
	} {
		if err := call(); err == nil {
			t.Errorf("%s on a closed database: no error", name)
		}
	}
}
