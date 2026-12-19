package vercmp

import (
	"slices"
	"testing"
)

func TestSemverCompare(t *testing.T) {
	tests := []struct {
		s    Scheme
		a, b string
		want int
	}{
		{Semver, "v1.2.3", "1.2.3", 0},
		{Semver, "1.22", "1.22.0", 0},
		{Semver, "1", "1.0.0", 0},
		{Semver, "1.10.0", "1.9.0", 1},
		{Semver, "1.2.3", "1.2.4", -1},
		// SemVer 2.0 spec precedence chain.
		{Semver, "1.0.0-alpha", "1.0.0-alpha.1", -1},
		{Semver, "1.0.0-alpha.1", "1.0.0-alpha.beta", -1},
		{Semver, "1.0.0-alpha.beta", "1.0.0-beta", -1},
		{Semver, "1.0.0-beta", "1.0.0-beta.2", -1},
		{Semver, "1.0.0-beta.2", "1.0.0-beta.11", -1},
		{Semver, "1.0.0-beta.11", "1.0.0-rc.1", -1},
		{Semver, "1.0.0-rc.1", "1.0.0", -1},
		{Semver, "1.0.0-1", "1.0.0-a", -1},
		// Build metadata is ignored.
		{Semver, "1.0.0+build.5", "1.0.0", 0},
		{Semver, "1.0.0-rc.1+b", "1.0.0-rc.1+a", 0},
		{Semver, "v2.0.0+incompatible", "v2.0.0", 0},
		{Semver, "v2.0.0+incompatible", "v2.0.1", -1},
		// Go pseudo-versions.
		{Semver, "v0.0.0-20230101120000-abcdef123456", "v0.0.0-20240101120000-123456abcdef", -1},
		{Semver, "v0.0.0-20230101120000-abcdef123456", "v0.1.0", -1},
		{Semver, "v1.2.4-0.20230101120000-abcdef123456", "v1.2.3", 1},
		{Semver, "v1.2.4-0.20230101120000-abcdef123456", "v1.2.4", -1},
		{Semver, "v1.2.4-0.20230101120000-abcdef123456", "v1.2.4-rc.1", -1},
		{Semver, "v1.2.4-0.20230101120000-abcdef123456", "v1.2.4-0.20240101120000-abcdef123456", -1},
		// OSV's Go stdlib bounds.
		{Semver, "1.22.0-0", "1.22.0", -1},
		{Semver, "1.21.9", "1.22.0-0", -1},
		{Semver, "1.22.0-0", "1.22.0-rc.1", -1},
		// Large numbers.
		{Semver, "1.0.99999999999999999999999", "1.0.100000000000000000000000", -1},
		{Semver, "1.0.0-99999999999999999999999", "1.0.0-100000000000000000000000", -1},
		{Semver, "01.2.3", "1.2.3", 0},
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

func TestSemverInvalid(t *testing.T) {
	for _, v := range []string{"", "v", "1.2.3.4", "1..2", "1.x.3", "a.b.c", "1.2.3-", "1.2.3-alpha..1", "1.2.3+",
		"1.2.3-al_pha", "-1.2.3", "1.2.3 ", "vv1.2.3"} {
		if Valid(Semver, v) {
			t.Errorf("Valid(Semver, %q) = true", v)
		}
		if _, err := Line(Semver, v); err == nil {
			t.Errorf("Line(Semver, %q): no error", v)
		}
	}
}

func TestSemverLinePrerelease(t *testing.T) {
	tests := []struct {
		v    string
		line string
		pre  bool
	}{
		{"v1.22.3", "1.22", false},
		{"1.22", "1.22", false},
		{"2", "2.0", false},
		{"1.0.0-rc.1", "1.0", true},
		{"v0.0.0-20230101120000-abcdef123456", "0.0", true},
		{"v2.0.0+incompatible", "2.0", false},
	}
	for _, tt := range tests {
		if got, err := Line(Semver, tt.v); err != nil || got != tt.line {
			t.Errorf("Line(Semver, %q) = %q, %v; want %q", tt.v, got, err, tt.line)
		}
		if got := Prerelease(Semver, tt.v); got != tt.pre {
			t.Errorf("Prerelease(Semver, %q) = %v, want %v", tt.v, got, tt.pre)
		}
	}
}

func TestSemverSort(t *testing.T) {
	sorted, invalid := Sort(Semver, []string{"1.0.0", "1.0.0-rc.1", "bogus", "v0.0.0-20230101120000-abcdef123456",
		"1.10.0", "1.9.0", "1.0.0-alpha"})
	want := []string{"v0.0.0-20230101120000-abcdef123456", "1.0.0-alpha", "1.0.0-rc.1", "1.0.0", "1.9.0", "1.10.0"}
	if !slices.Equal(sorted, want) {
		t.Errorf("sorted = %q, want %q", sorted, want)
	}
	if !slices.Equal(invalid, []string{"bogus"}) {
		t.Errorf("invalid = %q", invalid)
	}
}

func TestSemverRangeContains(t *testing.T) {
	stdlib := Range{Introduced: "1.22.0-0", Fixed: "1.22.5"}
	mod := Range{Introduced: "0", Fixed: "0.17.0"}
	tests := []struct {
		r    Range
		v    string
		want bool
	}{
		{stdlib, "1.22", true},
		{stdlib, "1.22.0-rc.1", true},
		{stdlib, "1.22.4", true},
		{stdlib, "1.22.5", false},
		{stdlib, "1.21.12", false},
		{mod, "v0.0.0-20230101120000-abcdef123456", true},
		{mod, "v0.16.9", true},
		{mod, "v0.17.0", false},
		{mod, "v0.17.1-0.20240101120000-abcdef123456", false},
		{Range{Introduced: "4.0.0", LastAffected: "4.17.20"}, "4.17.20", true},
		{Range{Introduced: "4.0.0", LastAffected: "4.17.20"}, "4.17.21", false},
	}
	for _, tt := range tests {
		got, err := tt.r.Contains(Semver, tt.v)
		if err != nil || got != tt.want {
			t.Errorf("%+v.Contains(Semver, %q) = %v, %v; want %v", tt.r, tt.v, got, err, tt.want)
		}
	}
}
