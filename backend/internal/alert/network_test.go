package alert

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/toolkit/notify"

	"github.com/trick77/radar/internal/store"
)

// watch adds an entry leading to addrs.
func (e *env) watch(kind, value, label string, addrs ...string) {
	e.t.Helper()
	ne, err := e.st.AddNetEntry(e.t.Context(), kind, value, label, e.now)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.st.SetNetEntryAddresses(e.t.Context(), ne.ID, value, addrs, e.now); err != nil {
		e.t.Fatal(err)
	}
}

// list puts subject on feeds and returns its listing.
func (e *env) list(subject string, feeds ...string) store.NetListing {
	e.t.Helper()
	var l store.NetListing
	for _, f := range feeds {
		var err error
		if l, _, _, err = e.st.PutNetListingFeed(e.t.Context(), subject, f, "", e.now); err != nil {
			e.t.Fatal(err)
		}
	}
	return l
}

// delist takes feeds off l and reports whether it resolved.
func (e *env) delist(l store.NetListing, feeds ...string) bool {
	e.t.Helper()
	resolved := false
	for _, f := range feeds {
		var err error
		if resolved, err = e.st.DropNetListingFeed(e.t.Context(), l.ID, f, e.now); err != nil {
			e.t.Fatal(err)
		}
	}
	return resolved
}

func (e *env) netMute(subject string, feeds ...string) {
	e.t.Helper()
	if err := e.st.SetNetMute(e.t.Context(), store.NetMute{Subject: subject, MutedAt: e.now, Feeds: feeds}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) netMuted(subject string) bool {
	e.t.Helper()
	_, ok, err := e.st.NetMute(e.t.Context(), subject)
	if err != nil {
		e.t.Fatal(err)
	}
	return ok
}

func (e *env) listingRows(l store.NetListing) []store.Alert {
	e.t.Helper()
	rows, err := e.st.AlertsForListing(e.t.Context(), l.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return rows
}

const (
	mailAddr = "198.51.100.80"
	office   = "203.0.113.0/24"
)

func TestNetwork_newListingPushesOncePerAddress(t *testing.T) {
	e := newEnv(t)
	e.watch(store.NetKindDomain, "mail.example.net", "", mailAddr)
	e.watch(store.NetKindDomain, "example.net", "", mailAddr)
	e.watch(store.NetKindAddress, mailAddr, "", mailAddr)
	l := e.list(mailAddr, "blocklist_de")
	if _, _, _, err := e.st.PutNetListingFeed(t.Context(), mailAddr, "ipsum", "on 3 lists", e.now); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.run()
	e.wantPushes(1)
	m := e.snd.sent[0]
	if m.Title != "Address listed: 198.51.100.80 (mail.example.net, example.net)" || m.Severity != notify.High {
		t.Errorf("push = %+v", m)
	}
	want := "Listed on: blocklist.de, IPsum (on 3 lists)\n" +
		"Details: https://radar.example.org/a/198.51.100.80\n" +
		"Mute: https://radar.example.org/m/" + ListingToken([]byte("k"), l.ID)
	if m.Body != want {
		t.Errorf("body = %q, want %q", m.Body, want)
	}
	rows := e.listingRows(l)
	if got := dedups(rows); !slices.Equal(got, []string{fmt.Sprintf("net:%d:blocklist_de", l.ID),
		fmt.Sprintf("net:%d:ipsum", l.ID)}) {
		t.Errorf("rows = %q", got)
	}
	if got := e.activity("alert-sent"); len(got) != 1 || got[0].VulnID != "" {
		t.Errorf("activity = %+v", got)
	}
}

func TestNetwork_furtherFeedPushesReturningOneDoesNot(t *testing.T) {
	e := newEnv(t)
	e.watch(store.NetKindAddress, mailAddr, "mail", mailAddr)
	l := e.list(mailAddr, "blocklist_de")
	e.run()
	e.list(mailAddr, "cins")
	e.run()
	e.wantPushes(2)
	m := e.snd.sent[1]
	if m.Title != "Address also listed on CINS Army: 198.51.100.80" ||
		!strings.HasPrefix(m.Body, "Names: mail\nListed on: blocklist.de, CINS Army\nDetails: ") {
		t.Errorf("push = %+v", m)
	}

	if e.delist(l, "cins") {
		t.Fatal("listing resolved with a feed left")
	}
	e.run()
	e.list(mailAddr, "cins")
	e.run()
	e.wantPushes(2)
}

func TestNetwork_relistingPushesDelistingDoesNot(t *testing.T) {
	e := newEnv(t)
	e.watch(store.NetKindAddress, mailAddr, "", mailAddr)
	l := e.list(mailAddr, "ipsum")
	e.run()
	if !e.delist(l, "ipsum") {
		t.Fatal("listing still open")
	}
	e.run()
	e.wantPushes(1)
	if again := e.list(mailAddr, "ipsum"); again.ID == l.ID {
		t.Fatal("same episode")
	}
	e.run()
	e.wantPushes(2)
	if got := e.snd.sent[1].Title; got != "Address listed: 198.51.100.80" {
		t.Errorf("title = %q", got)
	}
}

func TestNetwork_groupsNewListingsOfOneSubnet(t *testing.T) {
	e := newEnv(t)
	// Nested subnets: 203.0.113.5 lies in both, .200 only in the wider one, and still they share a push.
	e.watch(store.NetKindSubnet, office, "office", office)
	e.watch(store.NetKindSubnet, "203.0.113.0/28", "dmz", "203.0.113.0/28")
	e.watch(store.NetKindAddress, mailAddr, "", mailAddr)
	a := e.list("203.0.113.5", "blocklist_de", "cins")
	b := e.list("203.0.113.200", "et_compromised")
	c := e.list("203.0.113.128/25", "ipsum")
	other := e.list(mailAddr, "ipsum")
	e.netMute("203.0.113.77", "ipsum")
	muted := e.list("203.0.113.77", "ipsum")
	e.run()
	e.run()
	e.wantPushes(2)
	m := e.snd.sent[0]
	want := "- 203.0.113.5 (dmz): blocklist.de, CINS Army\n- 203.0.113.200: Emerging Threats\n" +
		"- 203.0.113.128/25: IPsum\nDetails: https://radar.example.org/network"
	if m.Title != "3 addresses listed in 203.0.113.0/24 (office)" || m.Body != want || m.Severity != notify.High {
		t.Errorf("group push = %+v", m)
	}
	if !strings.Contains(e.snd.sent[1].Title, mailAddr) {
		t.Errorf("second push = %+v", e.snd.sent[1])
	}
	for l, n := range map[int64]int{a.ID: 2, b.ID: 1, c.ID: 1, muted.ID: 1} {
		rows := e.listingRows(store.NetListing{ID: l})
		if len(rows) != n || slices.ContainsFunc(rows, func(r store.Alert) bool { return !r.Covered }) {
			t.Errorf("listing %d rows = %+v, want %d covered", l, rows, n)
		}
	}
	if rows := e.listingRows(other); len(rows) != 1 || rows[0].Covered {
		t.Errorf("own push rows = %+v", rows)
	}

	// A later one in the subnet is alone in its run: its own push, named after the subnet's entry.
	e.list("203.0.113.201", "cins")
	e.run()
	e.wantPushes(3)
	if got := e.snd.sent[2].Title; got != "Address listed: 203.0.113.201 (office)" {
		t.Errorf("title = %q", got)
	}
}

func TestNetwork_groupTextFits(t *testing.T) {
	e := newEnv(t)
	e.watch(store.NetKindSubnet, "2001:db8::/32", "", "2001:db8::/32")
	for i := range 60 {
		e.list(fmt.Sprintf("2001:db8::%x", i+1), "ipsum", "cins")
	}
	e.run()
	e.wantPushes(1)
	m := e.snd.sent[0]
	if n := runes(m.Title) + runes(m.Body); n > maxText {
		t.Errorf("push has %d characters", n)
	}
	if m.Title != "60 addresses listed in 2001:db8::/32" || !strings.Contains(m.Body, " more\nDetails: ") {
		t.Errorf("push = %+v", m)
	}
}

func TestNetwork_mutedStaysSilentForItsFeeds(t *testing.T) {
	e := newEnv(t)
	e.watch(store.NetKindSubnet, office, "", office)
	const subject = "203.0.113.5"
	e.netMute(subject, "blocklist_de", "ipsum")
	l := e.list(subject, "blocklist_de")
	e.run()
	e.list(subject, "ipsum")
	e.run()
	if !e.delist(l, "blocklist_de", "ipsum") {
		t.Fatal("listing still open")
	}
	l = e.list(subject, "ipsum") // the next episode, together with a neighbour
	e.list("203.0.113.6", "ipsum")
	e.run()
	e.wantPushes(1)
	if got := e.snd.sent[0].Title; got != "Address listed: 203.0.113.6 (203.0.113.0/24)" {
		t.Errorf("title = %q", got)
	}
	if !e.netMuted(subject) {
		t.Error("the mute is gone")
	}

	// Unmuted by hand: what was silent stays told.
	if err := e.st.ClearNetMute(t.Context(), subject); err != nil {
		t.Fatal(err)
	}
	e.run()
	e.wantPushes(1)
	if rows := e.listingRows(l); len(rows) != 1 || !rows[0].Covered || rows[0].Title != coveredByNetMute {
		t.Errorf("rows = %+v", rows)
	}
}

func TestNetwork_mutedNewFeedPushesAndUnmutes(t *testing.T) {
	e := newEnv(t)
	e.watch(store.NetKindAddress, mailAddr, "", mailAddr)
	e.netMute(mailAddr, "blocklist_de", "ipsum")
	l := e.list(mailAddr, "blocklist_de")
	e.run()
	e.wantPushes(0)
	e.list(mailAddr, "ipsum", "cins") // ipsum is the mute's: only cins pushes
	e.run()
	e.wantPushes(1)
	if got := e.snd.sent[0].Title; got != "Address also listed on CINS Army: 198.51.100.80" {
		t.Errorf("title = %q", got)
	}
	if e.netMuted(mailAddr) {
		t.Error("still muted")
	}

	// A new episode that starts with a feed the mute does not know.
	e.delist(l, "blocklist_de", "ipsum", "cins")
	e.netMute(mailAddr, "blocklist_de")
	l = e.list(mailAddr, "blocklist_de", "cins")
	e.run()
	e.run()
	e.wantPushes(2)
	if m := e.snd.sent[1]; m.Title != "Address listed: 198.51.100.80" ||
		!strings.HasPrefix(m.Body, "Listed on: blocklist.de, CINS Army\n") {
		t.Errorf("push = %+v", m)
	}
	if e.netMuted(mailAddr) {
		t.Error("still muted")
	}
	if rows := e.listingRows(l); len(rows) != 2 {
		t.Errorf("rows = %+v", rows)
	}
}

func TestNetwork_pendingAlertOfResolvedListingIsGivenUp(t *testing.T) {
	e := newEnv(t)
	e.watch(store.NetKindAddress, mailAddr, "", mailAddr)
	e.snd.errs = []error{errors.New("down")}
	l := e.list(mailAddr, "ipsum")
	e.run()
	if len(e.pending()) != 1 {
		t.Fatalf("pending = %+v", e.pending())
	}
	e.delist(l, "ipsum")
	e.now = e.now.Add(time.Hour)
	e.run()
	e.wantPushes(0)
	rows := e.listingRows(l)
	if len(rows) != 1 || rows[0].GaveUpAt == nil || rows[0].LastError != resolvedText {
		t.Errorf("rows = %+v", rows)
	}
}

// A feed told before the mute that was away when the subject was muted returns: no push, so the mute has to hold.
func TestNetwork_mutedReturningFeedJoinsTheMute(t *testing.T) {
	e := newEnv(t)
	e.watch(store.NetKindAddress, mailAddr, "", mailAddr)
	l := e.list(mailAddr, "blocklist_de", "ipsum")
	e.run()
	e.wantPushes(1)
	e.delist(l, "ipsum")
	e.netMute(mailAddr, "blocklist_de")
	e.list(mailAddr, "ipsum")
	e.run()
	e.wantPushes(1)
	m, ok, err := e.st.NetMute(t.Context(), mailAddr)
	if err != nil || !ok || !slices.Equal(m.Feeds, []string{"blocklist_de", "ipsum"}) || !m.MutedAt.Equal(e.now) {
		t.Errorf("mute = %+v, %v, %v; want it kept, with ipsum", m, ok, err)
	}

	// A feed never told still pushes and ends it.
	e.list(mailAddr, "cins")
	e.run()
	e.wantPushes(2)
	if e.netMuted(mailAddr) {
		t.Error("still muted")
	}
}

func TestNetwork_pendingGroupPushNeedsAnOpenListing(t *testing.T) {
	for _, subnet := range []struct{ value, a, b string }{
		{office, "203.0.113.5", "203.0.113.6"},
		{"2001:db8::/32", "2001:db8::5", "2001:db8::6"},
	} {
		for name, open := range map[string]bool{"one open": true, "all resolved": false} {
			t.Run(subnet.value+" "+name, func(t *testing.T) {
				e := newEnv(t)
				e.watch(store.NetKindSubnet, subnet.value, "", subnet.value)
				e.snd.errs = []error{errors.New("down")}
				a, b := e.list(subnet.a, "ipsum"), e.list(subnet.b, "ipsum")
				e.run()
				if p := e.pending(); len(p) != 1 || p[0].ListingID != 0 {
					t.Fatalf("pending = %+v, want the group push", p)
				}
				e.delist(a, "ipsum")
				want := 1
				if !open {
					e.delist(b, "ipsum")
					want = 0
				}
				e.now = e.now.Add(time.Hour)
				e.run()
				e.wantPushes(want)
				if p := e.pending(); len(p) != 0 {
					t.Errorf("pending = %+v, want none", p)
				}
			})
		}
	}
}

func TestNetwork_noListingNoAlertAndNoChannelCovers(t *testing.T) {
	e := newEnv(t)
	e.a.o.Sender = nil
	e.a.o.PublicURL = ""
	e.watch(store.NetKindSubnet, office, "", office)
	if err := e.st.PutNetNetworks(t.Context(), []store.NetNetwork{{Prefix: office, Listed: 9, DropID: "SBL1"}}); err != nil {
		t.Fatal(err)
	}
	e.run()
	// The first alert row ever stored has id 1: nothing was stored before it.
	probe := store.Alert{Dedup: "probe", CreatedAt: e.now}
	if _, err := e.st.CoverAlert(t.Context(), &probe); err != nil || probe.ID != 1 {
		t.Fatalf("probe id = %d, %v: a run without a listing stored alerts", probe.ID, err)
	}

	// Without a channel every kind of push is stored as told; without a public URL it has no links.
	a := e.list("203.0.113.5", "ipsum")
	e.run()
	e.list("203.0.113.5", "future_feed")
	e.list("203.0.113.6", "ipsum")
	e.list("203.0.113.7", "ipsum")
	e.run()
	if p := e.pending(); len(p) != 0 {
		t.Errorf("pending = %+v", p)
	}
	rows := e.listingRows(a)
	if len(rows) != 2 || rows[0].Body != "Listed on: IPsum" || !rows[1].Covered {
		t.Errorf("rows = %+v", rows)
	}
}
