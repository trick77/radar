package asblocks

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
)

var t0 = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

const (
	fortum = `{"asn":1234,"metadata":{"handle":"FORTUM","description":"Fortum","countryCode":null},
		"prefixes":{"ipv4":["132.171.0.0/16","bogus"],"ipv6":["2405:1800::/32"]}}`
	handleOnly = `{"asn":64500,"metadata":{"handle":"SMALL-NET","description":null},
		"prefixes":{"ipv4":["132.171.8.0/22","198.51.100.0/24"],"ipv6":[]}}`
	second = `{"asn":64499,"metadata":{"handle":"B","description":"Second origin"},
		"prefixes":{"ipv4":["132.171.8.0/22"],"ipv6":["2001:db8::/32"]}}`
)

// archive builds a tar.gz with the layout of ipverse's: as/<n>/aggregated.json next to text files.
func archive(t *testing.T, docs ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	// Stored, not deflated: compressing the oversized file and the 1000 AS under -race took 25 s, the code under test
	// milliseconds.
	gz, err := gzip.NewWriterLevel(&buf, gzip.NoCompression)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(gz)
	add := func(h tar.Header, body string) {
		h.Size, h.Mode = int64(len(body)), 0o644
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	add(tar.Header{Name: "as/", Typeflag: tar.TypeDir}, "")
	for i, doc := range docs {
		dir := fmt.Sprintf("as/%d/", i+1)
		add(tar.Header{Name: dir, Typeflag: tar.TypeDir}, "")
		add(tar.Header{Name: dir + jsonName, Typeflag: tar.TypeReg}, doc)
		add(tar.Header{Name: dir + "ipv4-aggregated.txt", Typeflag: tar.TypeReg}, "# AS\n0.0.0.0/0\n")
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// full returns an archive with enough AS to be valid, first among them.
func full(t *testing.T, first string) []byte {
	t.Helper()
	docs := []string{first}
	for i := 1; i < minAS; i++ {
		docs = append(docs, fmt.Sprintf(`{"asn":%d}`, 100000+i))
	}
	return archive(t, docs...)
}

func prefixes(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func network(p string, asn uint32, name string) Network {
	return Network{netip.MustParsePrefix(p), asn, name}
}

func TestMatch(t *testing.T) {
	data := archive(t, fortum, "not json", strings.Repeat(" ", jsonMax+1), handleOnly, second)
	wide, small, other := network("132.171.0.0/16", 1234, "Fortum"), network("132.171.8.0/22", 64500, "SMALL-NET"),
		network("132.171.8.0/22", 64499, "Second origin")
	v6 := network("2405:1800::/32", 1234, "Fortum")
	for _, tc := range []struct {
		name     string
		subjects []netip.Prefix
		want     []Network
		best     Network // of the first subject; zero = none
	}{
		{"v4 address", prefixes("132.171.200.1/32"), []Network{wide}, wide},
		{"most specific, two origins", prefixes("132.171.9.1/32"), []Network{wide, other, small}, other},
		{"v6 address", prefixes("2405:1800::1/128"), []Network{v6}, v6},
		{"subnet inside", prefixes("132.171.16.0/24"), []Network{wide}, wide},
		{"v6 subnet inside", prefixes("2405:1800:5::/48"), []Network{v6}, v6},
		{"subnet between", prefixes("132.171.0.0/20"), []Network{wide, other, small}, wide},
		{"subnet wider than announced", prefixes("198.51.0.0/16"),
			[]Network{network("198.51.100.0/24", 64500, "SMALL-NET")}, Network{}},
		{"several", prefixes("2405:1800::1/128", "132.171.200.1/32"), []Network{wide, v6}, v6},
		{"unannounced", prefixes("203.0.113.1/32"), nil, Network{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Match(bytes.NewReader(data), tc.subjects)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("Match:\n got %v\nwant %v", got, tc.want)
			}
			best, ok := Best(got, tc.subjects[0])
			if best != tc.best || ok != (tc.best != Network{}) {
				t.Errorf("Best = %v, %v; want %v", best, ok, tc.best)
			}
		})
	}
}

func TestMatch_damaged(t *testing.T) {
	good := archive(t, fortum)
	badSum := slices.Clone(good)
	badSum[len(badSum)-8] ^= 0xff // the CRC in the gzip trailer
	for name, data := range map[string][]byte{
		"no gzip":   []byte("<html>"),
		"truncated": good[:len(good)/2],
		"in a file": good[:1600], // the headers of two directories and the file take 1536 bytes
		"checksum":  badSum,
		"no AS":     archive(t),
	} {
		if got, err := Match(bytes.NewReader(data), prefixes("132.171.0.1/32")); err == nil {
			t.Errorf("%s: Match = %v, want an error", name, got)
		}
	}
}

func TestSource(t *testing.T) {
	var hits atomic.Int32
	var body atomic.Pointer[[]byte]
	set := func(b []byte) { body.Store(&b) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		b := *body.Load()
		if b == nil {
			w.WriteHeader(http.StatusBadGateway)
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	s := Source{HTTP: source.NewClient(srv.Client()), URL: srv.URL, Dir: filepath.Join(t.TempDir(), "feeds")}
	subject := prefixes("132.171.9.1/32")
	wantASN := func(asn uint32) {
		t.Helper()
		got, err := s.Match(subject)
		if err != nil || len(got) != 1 || got[0].ASN != asn {
			t.Fatalf("Match = %v, %v; want AS%d", got, err, asn)
		}
	}
	refresh := func(at time.Time, want bool, wantHits int32) {
		t.Helper()
		got, err := s.Refresh(context.Background(), at)
		if err != nil || got != want || hits.Load() != wantHits {
			t.Fatalf("Refresh = %v, %v after %d requests; want %v after %d", got, err, hits.Load(), want, wantHits)
		}
	}

	if _, err := s.Match(subject); !errors.Is(err, ErrNotFetched) {
		t.Fatalf("Match before the first fetch: %v, want ErrNotFetched", err)
	}
	set(full(t, fortum))
	refresh(t0, true, 1)
	wantASN(1234)
	refresh(t0.Add(Interval-time.Second), false, 1)

	due := t0.Add(Interval)
	for name, b := range map[string][]byte{
		"error page": []byte("<html>"), "too few AS": archive(t, second), "status": nil,
	} {
		set(b)
		if got, err := s.Refresh(context.Background(), due); err == nil || got {
			t.Errorf("%s: Refresh = %v, %v; want an error", name, got, err)
		}
		wantASN(1234)
	}
	set(full(t, second))
	refresh(due, true, 5)
	wantASN(64499)
}
