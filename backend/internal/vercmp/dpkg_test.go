package vercmp

import (
	"slices"
	"testing"
)

func TestDpkgCompare(t *testing.T) {
	tests := []struct {
		s    Scheme
		a, b string
		want int
	}{
		{Dpkg, "1.0", "1.0", 0},
		{Dpkg, "1.0~rc1", "1.0", -1},
		{Dpkg, "1.0~rc1", "1.0~rc2", -1},
		{Dpkg, "1.0~~", "1.0~", -1},
		{Dpkg, "1.0~", "1.0", -1},
		{Dpkg, "2.36-9+deb12u4", "2.36-9+deb12u7", -1},
		{Dpkg, "2.36-9+deb12u10", "2.36-9+deb12u7", 1},
		{Dpkg, "2.36-9", "2.36-9+deb12u1", -1},
		// Epochs win over everything.
		{Dpkg, "1:1.2.3-1", "9.9-1", 1},
		{Dpkg, "0:1.0", "1.0", 0},
		{Dpkg, "2:0.1", "1:9.9", 1},
		// Revisions.
		{Dpkg, "1.0-1", "1.0-1.1", -1},
		{Dpkg, "1.0-1", "1.0-2", -1},
		{Dpkg, "1.0", "1.0-0", 0},
		{Dpkg, "1.0", "1.0-1", -1},
		{Dpkg, "1.0-1", "1.1", -1},
		// Upstream with hyphens: revision is after the last one.
		{Dpkg, "1.0-beta-1", "1.0-beta-2", -1},
		// Letters sort before non-letters, digits numerically.
		{Dpkg, "1.0a", "1.0+", -1},
		{Dpkg, "1.0a", "1.0.", -1},
		{Dpkg, "1.0a", "1.0", 1},
		{Dpkg, "1.0a", "1.0b", -1},
		{Dpkg, "1.9", "1.10", -1},
		{Dpkg, "1.010", "1.10", 0},
		{Dpkg, "1.0", "1.0.0", -1},
		{Dpkg, "3.0.11-1~deb12u2", "3.0.11-1", -1},
		{Dpkg, "1.99999999999999999999999", "1.100000000000000000000000", -1},
	}
	for _, tt := range tests {
		got, err := Compare(tt.s, tt.a, tt.b)
		if err != nil || got != tt.want {
			t.Errorf("Compare(%s, %q, %q) = %d, %v; want %d", tt.s, tt.a, tt.b, got, err, tt.want)
			continue
		}
		if back, _ := Compare(tt.s, tt.b, tt.a); back != -tt.want {
			t.Errorf("Compare(%s, %q, %q) = %d, want %d", tt.s, tt.b, tt.a, back, -tt.want)
		}
	}
}

func TestDpkgInvalid(t *testing.T) {
	for _, v := range []string{"", ":1.0", "a:1.0", "1:", "-1", "1.0-", "1.0 -1", " 1.0", "1.0\t", "1:-1"} {
		if Valid(Dpkg, v) {
			t.Errorf("Valid(Dpkg, %q) = true", v)
		}
		if _, err := Line(Dpkg, v); err == nil {
			t.Errorf("Line(Dpkg, %q): no error", v)
		}
	}
}

func TestDpkgLinePrerelease(t *testing.T) {
	tests := []struct {
		v    string
		line string
		pre  bool
	}{
		{"2.36-9+deb12u7", "2.36", false},
		{"1:1.2.3-1", "1.2", false},
		{"3.0.11-1~deb12u2", "3.0", true},
		{"1.0~rc1", "1.0", true},
		{"252.33-1~deb12u1", "252.33", true},
		{"20230311", "20230311", false},
		{"9.2p1-2+deb12u3", "9.2", false},
	}
	for _, tt := range tests {
		if got, err := Line(Dpkg, tt.v); err != nil || got != tt.line {
			t.Errorf("Line(Dpkg, %q) = %q, %v; want %q", tt.v, got, err, tt.line)
		}
		if got := Prerelease(Dpkg, tt.v); got != tt.pre {
			t.Errorf("Prerelease(Dpkg, %q) = %v, want %v", tt.v, got, tt.pre)
		}
	}
}

func TestDpkgSortRange(t *testing.T) {
	sorted, invalid := Sort(Dpkg, []string{"2.36-9+deb12u7", "1:0.1", "2.36-9", "bad version", "2.36~rc1-1"})
	if want := []string{"2.36~rc1-1", "2.36-9", "2.36-9+deb12u7", "1:0.1"}; !slices.Equal(sorted, want) {
		t.Errorf("sorted = %q, want %q", sorted, want)
	}
	if !slices.Equal(invalid, []string{"bad version"}) {
		t.Errorf("invalid = %q", invalid)
	}
	r := Range{Introduced: "0", Fixed: "2.36-9+deb12u7"}
	for v, want := range map[string]bool{"2.36-9+deb12u4": true, "2.36-9+deb12u7": false, "2.36-9+deb12u10": false} {
		if got, err := r.Contains(Dpkg, v); err != nil || got != want {
			t.Errorf("Contains(Dpkg, %q) = %v, %v; want %v", v, got, err, want)
		}
	}
}
