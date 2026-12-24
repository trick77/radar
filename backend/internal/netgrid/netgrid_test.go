package netgrid

import (
	"net/netip"
	"testing"
)

func TestCells(t *testing.T) {
	for block, want := range map[string]int{
		"203.0.112.0/20":  64,
		"203.0.113.0/26":  64,
		"203.0.113.0/28":  16,
		"203.0.113.7/32":  1,
		"2001:db8::/32":   64,
		"2001:db8::/126":  4,
		"2001:db8::1/128": 1,
	} {
		if got := Cells(netip.MustParsePrefix(block)); got != want {
			t.Errorf("Cells(%s) = %d, want %d", block, got, want)
		}
	}
}

func TestCell(t *testing.T) {
	for _, tc := range []struct {
		block, addr string
		want        int
	}{
		{"203.0.112.0/20", "203.0.112.0", 0},
		{"203.0.112.0/20", "203.0.112.63", 0},
		{"203.0.112.0/20", "203.0.112.64", 1},
		{"203.0.112.0/20", "203.0.118.47", 24},
		{"203.0.112.0/20", "203.0.127.255", 63},
		// The cut does not fall on a byte.
		{"198.51.96.0/19", "198.51.100.20", 8},
		{"203.0.113.0/28", "203.0.113.9", 9},
		{"203.0.113.7/32", "203.0.113.7", 0},
		{"2001:db8::/32", "2001:db8:400::1", 1},
		{"2001:db8::/32", "2001:db8:ffff::", 63},
	} {
		got := Cell(netip.MustParsePrefix(tc.block), netip.MustParseAddr(tc.addr))
		if got != tc.want {
			t.Errorf("Cell(%s, %s) = %d, want %d", tc.block, tc.addr, got, tc.want)
		}
	}
}

func TestSpan(t *testing.T) {
	for _, tc := range []struct {
		block, sub string
		from, to   int
	}{
		{"192.0.0.0/22", "192.0.2.0/25", 32, 39},
		{"192.0.0.0/22", "192.0.2.7/32", 32, 32},
		{"192.0.0.0/22", "192.0.0.0/22", 0, 63},
		// Host bits set: the subnet counts, not the address in it.
		{"192.0.0.0/22", "192.0.2.77/25", 32, 39},
	} {
		from, to := Span(netip.MustParsePrefix(tc.block), netip.MustParsePrefix(tc.sub))
		if from != tc.from || to != tc.to {
			t.Errorf("Span(%s, %s) = %d-%d, want %d-%d", tc.block, tc.sub, from, to, tc.from, tc.to)
		}
	}
}

func TestLast(t *testing.T) {
	for p, want := range map[string]string{
		"203.0.112.0/20": "203.0.127.255",
		"203.0.113.7/32": "203.0.113.7",
		"198.51.96.9/19": "198.51.127.255",
		"2001:db8::/32":  "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
	} {
		if got := Last(netip.MustParsePrefix(p)).String(); got != want {
			t.Errorf("Last(%s) = %s, want %s", p, got, want)
		}
	}
}

func TestHood(t *testing.T) {
	for p, want := range map[string]string{
		"203.0.118.47/32":     "203.0.118.0/24",
		"192.0.2.128/25":      "192.0.2.0/24",
		"192.0.2.0/24":        "192.0.2.0/24",
		"192.0.0.0/22":        "",
		"2001:db8:40::20/128": "2001:db8:40::/48",
		"2001:db8::/32":       "",
	} {
		hood, ok := Hood(netip.MustParsePrefix(p))
		got := ""
		if ok {
			got = hood.String()
		}
		if got != want {
			t.Errorf("Hood(%s) = %q, want %q", p, got, want)
		}
	}
}
