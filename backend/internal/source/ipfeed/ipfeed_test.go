package ipfeed

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
)

var t0 = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

// server answers with a swappable status and body and counts the requests.
type server struct {
	*httptest.Server
	hits   atomic.Int32
	answer atomic.Pointer[answer]
}

type answer struct {
	status int
	body   string
}

func newServer(t *testing.T, body string) *server {
	t.Helper()
	s := &server{}
	s.set(http.StatusOK, body)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.hits.Add(1)
		a := s.answer.Load()
		w.WriteHeader(a.status)
		_, _ = w.Write([]byte(a.body))
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *server) set(status int, body string) { s.answer.Store(&answer{status, body}) }

func (s *server) cache(t *testing.T, name string) Cache {
	t.Helper()
	return Cache{HTTP: source.NewClient(s.Client()), Dir: filepath.Join(t.TempDir(), "feeds"),
		URLs: map[string]string{name: s.URL}}
}

func feed(t *testing.T, name string) Feed {
	t.Helper()
	fs := Feeds()
	i := slices.IndexFunc(fs, func(f Feed) bool { return f.Name == name })
	if i < 0 {
		t.Fatalf("no feed %s", name)
	}
	return fs[i]
}

// ips returns n address lines starting at 10.<b>.0.0.
func ips(b, n int) string {
	var sb strings.Builder
	for i := range n {
		fmt.Fprintf(&sb, "10.%d.%d.%d\n", b, i/256, i%256)
	}
	return sb.String()
}

func refresh(t *testing.T, c Cache, f Feed, now time.Time, want bool) {
	t.Helper()
	got, err := c.Refresh(context.Background(), f, now)
	if err != nil || got != want {
		t.Fatalf("Refresh at %s = %v, %v; want %v, nil", now, got, err, want)
	}
}

func wantFirst(t *testing.T, c Cache, f Feed, n int, first string) {
	t.Helper()
	es, err := c.Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != n || es[0].Prefix != netip.MustParsePrefix(first) {
		t.Fatalf("Load = %d entries, first %v; want %d, %s", len(es), es[0], n, first)
	}
}

func wantHits(t *testing.T, s *server, want int32) {
	t.Helper()
	if got := s.hits.Load(); got != want {
		t.Fatalf("%d requests, want %d", got, want)
	}
}

func TestFeedRefresh_interval(t *testing.T) {
	s := newServer(t, ips(1, 1000))
	c, f := s.cache(t, BlocklistDE), feed(t, BlocklistDE)

	if _, err := c.Load(f); !errors.Is(err, ErrNotFetched) {
		t.Fatalf("Load before the first fetch: %v, want ErrNotFetched", err)
	}
	refresh(t, c, f, t0, true)
	wantFirst(t, c, f, 1000, "10.1.0.0/32")

	s.set(http.StatusOK, ips(2, 1001))
	refresh(t, c, f, t0.Add(f.Interval-time.Second), false)
	// A second cache on the directory stands for a restart.
	refresh(t, Cache{HTTP: c.HTTP, Dir: c.Dir, URLs: c.URLs}, f, t0.Add(f.Interval-time.Second), false)
	wantHits(t, s, 1)
	wantFirst(t, c, f, 1000, "10.1.0.0/32")

	refresh(t, c, f, t0.Add(f.Interval), true)
	wantHits(t, s, 2)
	wantFirst(t, c, f, 1001, "10.2.0.0/32")
}

func TestFeedRefresh_unusableSidecar(t *testing.T) {
	s := newServer(t, ips(1, 1000))
	c, f := s.cache(t, CINS), feed(t, CINS)
	refresh(t, c, f, t0, true)
	refresh(t, c, f, t0.Add(-time.Minute), true) // got in the future: the clock was wrong
	if err := os.WriteFile(c.path(f)+gotSuffix, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	refresh(t, c, f, t0, true)
	if err := os.Remove(c.path(f)); err != nil {
		t.Fatal(err)
	}
	refresh(t, c, f, t0, true)
	wantHits(t, s, 4)
}

func TestFeedRefresh_failureKeepsFile(t *testing.T) {
	s := newServer(t, ips(1, 1000))
	c, f := s.cache(t, CINS), feed(t, CINS)
	refresh(t, c, f, t0, true)

	later := t0.Add(f.Interval)
	for _, a := range []answer{
		{http.StatusOK, "<html>maintenance</html>"},
		{http.StatusOK, ips(2, 999)},
		{http.StatusBadGateway, ips(2, 1000)},
	} {
		s.set(a.status, a.body)
		if got, err := c.Refresh(context.Background(), f, later); err == nil || got {
			t.Fatalf("Refresh with status %d = %v, %v; want an error", a.status, got, err)
		}
		wantFirst(t, c, f, 1000, "10.1.0.0/32")
	}
	wantHits(t, s, 4) // a blocklist is asked again right away

	s.set(http.StatusOK, ips(3, 1000))
	refresh(t, c, f, later, true)
	wantFirst(t, c, f, 1000, "10.3.0.0/32")
}

func TestFeedRefresh_spamhausFailureWaits(t *testing.T) {
	s := newServer(t, "blocked")
	c, f := s.cache(t, DropV6), feed(t, DropV6)
	for _, at := range []time.Time{t0, t0.Add(f.RetryAfter - time.Second)} {
		if got, err := c.Refresh(context.Background(), f, at); err == nil || got {
			t.Fatalf("Refresh at %s = %v, %v; want an error", at, got, err)
		}
	}
	wantHits(t, s, 1)

	var sb strings.Builder
	for i := range 10 {
		fmt.Fprintf(&sb, `{"cidr":"2001:db8:%d::/48","sblid":"SBL%d"}`+"\n", i, i)
	}
	s.set(http.StatusOK, sb.String())
	refresh(t, c, f, t0.Add(f.RetryAfter), true)
	wantFirst(t, c, f, 10, "2001:db8::/48")
	wantHits(t, s, 2)
}

func TestFeedRefresh_unwritableDir(t *testing.T) {
	s := newServer(t, ips(1, 1000))
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{CINS, DropV4} {
		c := s.cache(t, name)
		c.Dir = file
		if got, err := c.Refresh(context.Background(), feed(t, name), t0); err == nil || got {
			t.Errorf("%s: Refresh = %v, %v; want an error", name, got, err)
		}
		if _, err := c.Load(feed(t, name)); err == nil || errors.Is(err, ErrNotFetched) {
			t.Errorf("%s: Load = %v, want a read error", name, err)
		}
	}
	wantHits(t, s, 1) // Spamhaus is not asked when the request cannot be noted
}

func TestFeeds(t *testing.T) {
	want := map[string]struct {
		kind  Kind
		every time.Duration
		min   int
	}{
		BlocklistDE:   {Listing, time.Hour, 1000},
		CINS:          {Listing, time.Hour, 1000},
		IPsum:         {Listing, time.Hour, 1000},
		ETCompromised: {Listing, time.Hour, 100},
		DropV4:        {NetworkInfo, 24 * time.Hour, 100},
		DropV6:        {NetworkInfo, 24 * time.Hour, 10},
	}
	fs := Feeds()
	if len(fs) != len(want) {
		t.Fatalf("%d feeds, want %d", len(fs), len(want))
	}
	for _, f := range fs {
		w, ok := want[f.Name]
		if !ok || f.Kind != w.kind || f.Interval != w.every || f.MinEntries != w.min ||
			!strings.HasPrefix(f.URL, "https://") {
			t.Errorf("feed %+v, want %+v", f, w)
		}
	}
}

func TestFeedParsers(t *testing.T) {
	e := func(p, detail string) Entry { return Entry{netip.MustParsePrefix(p), detail} }
	ipLines := []Entry{
		e("198.51.100.7/32", ""), e("2001:db8::7/128", ""), e("203.0.113.9/32", ""), e("192.0.2.0/24", ""),
		e("198.51.100.8/32", ""), e("198.51.100.9/32", ""), e("198.51.100.10/32", ""),
	}
	drop := []Entry{e("1.10.16.0/20", "SBL256894"), e("2a06:f680::/29", "SBL303641")}
	for _, tc := range []struct {
		feed, file string
		want       []Entry
	}{
		{BlocklistDE, "iplines.txt", ipLines},
		{CINS, "iplines.txt", ipLines},
		{ETCompromised, "iplines.txt", ipLines},
		{IPsum, "ipsum.txt", []Entry{
			e("198.51.100.7/32", "on 3 lists"), e("198.51.100.8/32", "on 1 list"), e("198.51.100.9/32", ""),
			e("198.51.100.10/32", ""),
		}},
		{DropV4, "drop.json", drop},
		{DropV6, "drop.json", drop},
	} {
		body, err := os.ReadFile(filepath.Join("testdata", tc.file))
		if err != nil {
			t.Fatal(err)
		}
		if got := feed(t, tc.feed).parse(body); !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %v\nwant %v", tc.feed, got, tc.want)
		}
	}
}
