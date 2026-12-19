package vercmp

import (
	"errors"
	"slices"
	"testing"
)

func TestCompare(t *testing.T) {
	tests := []struct {
		s    Scheme
		a, b string
		want int
	}{
		// JDK
		{JDK, "25", "25.0.0", 0},
		{JDK, "25.0.5", "25.0.5.1", -1},
		{JDK, "25.0.5+9", "25.0.5", 0},
		{JDK, "25.0.5.0.3", "25.0.5", 1},
		{JDK, "25.0.5.0.3", "25.0.5.1", -1},
		{JDK, "jdk-21.0.2+13", "21.0.2", 0},
		{JDK, "25-ea+3", "25", 0},
		{JDK, "17.0.10", "17.0.9", 1},
		// PEP 440
		{PEP440, "1.0.dev1", "1.0a1", -1},
		{PEP440, "1.0a1", "1.0b1", -1},
		{PEP440, "1.80.0rc1", "1.80.0", -1},
		{PEP440, "1.0", "1.0.post1", -1},
		{PEP440, "1.0.post1.dev1", "1.0", 1},
		{PEP440, "1.0a1.dev1", "1.0a1", -1},
		{PEP440, "1!0.5", "2.0", 1},
		{PEP440, "1.0", "1.0.0", 0},
		{PEP440, "v1.0", "1.0", 0},
		{PEP440, "1.0+local.7", "1.0", 0},
		{PEP440, "1.0-beta.2", "1.0b2", 0},
		{PEP440, "1.0preview1", "1.0rc1", 0},
		{PEP440, "1.10", "1.9", 1},
		// Maven
		{Maven, "5.3.18.RELEASE", "5.3.18", 0},
		{Maven, "6.2.0-M3", "6.2.0-RC1", -1},
		{Maven, "6.2.0-RC1", "6.2.0", -1},
		{Maven, "3.4.0-SNAPSHOT", "3.4.0", -1},
		{Maven, "1.0-rc1", "1.0-snapshot", -1},
		{Maven, "2.0", "2.0.0", 0},
		{Maven, "1.0-cr1", "1.0-rc1", 0},
		{Maven, "1.0.Final", "1.0", 0},
		{Maven, "1.0-sp1", "1.0", 1},
		{Maven, "1.0-foo", "1.0-sp1", 1},
		{Maven, "1.0-1", "1.0", 1},
		{Maven, "1.0-1", "1.0.1", -1},
		{Maven, "1.0.rc1", "1.0-rc1", 1},
		{Maven, "9", "10", -1},
		// Dotted
		{Dotted, "8.4.0RC1", "8.4.0", -1},
		{Dotted, "v5.0.2", "5.0.2", 0},
		{Dotted, "7.1", "7.1.0", 0},
		{Dotted, "5.1.0-rc2", "5.1.0-rc1", 1},
		{Dotted, "1.0-dev", "1.0alpha1", -1},
		{Dotted, "1.0b1", "1.0RC1", -1},
		{Dotted, "1.0-pl1", "1.0", 1},
		{Dotted, "1.2.3.4", "1.2.3", 1},
		{Dotted, "3.7.0-dev", "3.7.0-ea.1", -1},
		{Dotted, "3.7.0-ea.9", "3.7.0-alpha1", -1},
		{Dotted, "v3.7.0-ea.2", "3.7.0-rc.1", -1},
		{Dotted, "v3.6.13", "v3.7.0-ea.1", -1},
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

func TestInvalid(t *testing.T) {
	tests := []struct {
		s Scheme
		v string
	}{
		{PEP440, "1.76.0-nightly"},
		{Maven, "1.0+build"},
		{Dotted, "1..2"},
		{Dotted, "1.2.3.4.5"},
		{JDK, "+9"},
		{Scheme("npm"), "1.0.0"},
	}
	for _, tt := range tests {
		if Valid(tt.s, tt.v) {
			t.Errorf("Valid(%s, %q) = true", tt.s, tt.v)
		}
		if _, err := Compare(tt.s, "1.0", tt.v); err == nil {
			t.Errorf("Compare(%s, 1.0, %q): no error", tt.s, tt.v)
		}
		if _, err := Line(tt.s, tt.v); err == nil {
			t.Errorf("Line(%s, %q): no error", tt.s, tt.v)
		}
	}
	if _, err := Compare(JDK, "x", "1"); !errors.Is(err, ErrInvalid) {
		t.Errorf("Compare(JDK, x): %v, want ErrInvalid", err)
	}
}

func TestLine(t *testing.T) {
	tests := []struct {
		s    Scheme
		v    string
		want string
	}{
		{JDK, "25.0.5.1", "25"},
		{JDK, "jdk-21+35", "21"},
		{PEP440, "2", "2.0"},
		{PEP440, "1!3.04.1rc1", "3.4"},
		{Maven, "3.4.0-SNAPSHOT", "3.4"},
		{Maven, "5.3.18.RELEASE", "5.3"},
		{Dotted, "v6", "6.0"},
	}
	for _, tt := range tests {
		got, err := Line(tt.s, tt.v)
		if err != nil || got != tt.want {
			t.Errorf("Line(%s, %q) = %q, %v; want %q", tt.s, tt.v, got, err, tt.want)
		}
	}
}

func TestPrerelease(t *testing.T) {
	tests := []struct {
		s    Scheme
		v    string
		want bool
	}{
		{PEP440, "1.80.0rc1", true},
		{PEP440, "1.0.post1.dev1", true},
		{PEP440, "1.82.3.post1", false},
		{Maven, "6.2.0-M3", true},
		{Maven, "3.4.0-SNAPSHOT", true},
		{Maven, "5.3.18.RELEASE", false},
		{Maven, "1.0-sp1", false},
		{Dotted, "v3.7.0-ea.1", true},
		{Dotted, "1.0-pl1", false},
		{JDK, "25-ea+3", true},
		{JDK, "25.0.5+9", false},
	}
	for _, tt := range tests {
		if got := Prerelease(tt.s, tt.v); got != tt.want {
			t.Errorf("Prerelease(%s, %q) = %v, want %v", tt.s, tt.v, got, tt.want)
		}
	}
}

func TestRangeContains(t *testing.T) {
	excl := Range{Introduced: "8.3.10", IntroducedExclusive: true, Fixed: "8.3.14"}
	ea := Range{Introduced: "3.7.0-ea.1", LastAffected: "3.7.14", Fixed: "3.7.15"}
	tests := []struct {
		s    Scheme
		r    Range
		v    string
		want bool
	}{
		{JDK, Range{Introduced: "25", Fixed: "25.0.5.1"}, "25.0.5", true},
		{JDK, Range{Introduced: "25", Fixed: "25.0.5.1"}, "21.0.9", false},
		{PEP440, Range{Introduced: "1.81.16", Fixed: "1.83.7"}, "1.81.16", true},
		{PEP440, Range{Introduced: "1.81.16", Fixed: "1.83.7"}, "1.83.7", false},
		{Maven, Range{Introduced: "0", LastAffected: "6.2.0"}, "6.2.0", true},
		{Maven, Range{Introduced: "0", LastAffected: "6.2.0"}, "6.2.1", false},
		{Maven, Range{LastAffected: "6.2.0", Fixed: "6.1.0"}, "6.1.5", false},
		{Dotted, Range{}, "1.0", true},
		{Dotted, excl, "8.3.10", false},
		{Dotted, excl, "8.3.11", true},
		{Dotted, ea, "3.7.0-ea.1", true},
		{Dotted, ea, "3.7.14", true},
		{Dotted, ea, "3.8.0", false},
	}
	for _, tt := range tests {
		got, err := tt.r.Contains(tt.s, tt.v)
		if err != nil || got != tt.want {
			t.Errorf("%+v.Contains(%s, %q) = %v, %v; want %v", tt.r, tt.s, tt.v, got, err, tt.want)
		}
	}
	for _, r := range []Range{{Fixed: "x"}, {Introduced: "1.0"}} {
		v := "2.0"
		if r.Introduced != "" {
			v = "y"
		}
		if _, err := r.Contains(Dotted, v); err == nil {
			t.Errorf("%+v.Contains(%q): no error", r, v)
		}
	}
}

func TestRangeContainsUnreadableLowerBound(t *testing.T) {
	tests := []struct {
		r       Range
		v       string
		wantErr bool
	}{
		// A readable upper bound the version has passed decides alone.
		{Range{Introduced: "3.7.0-zz.1", Fixed: "3.7.15"}, "3.8.0", false},
		{Range{Introduced: "3.7.0-zz.1", LastAffected: "3.7.14"}, "3.7.15", false},
		// Fixed wins over LastAffected: 3.7.15 is past LastAffected but below Fixed.
		{Range{Introduced: "3.7.0-zz.1", LastAffected: "3.7.14", Fixed: "3.7.20"}, "3.7.15", true},
		// Below the upper bound the lower one would decide: still unknown.
		{Range{Introduced: "3.7.0-zz.1", Fixed: "3.7.15"}, "3.7.10", true},
		// No readable upper bound: unknown.
		{Range{Introduced: "3.7.0-zz.1"}, "3.8.0", true},
	}
	for _, tt := range tests {
		got, err := tt.r.Contains(Dotted, tt.v)
		if tt.wantErr != (err != nil) || got {
			t.Errorf("%+v.Contains(%q) = %v, %v; want outside, error %v", tt.r, tt.v, got, err, tt.wantErr)
		}
	}
}

func TestSort(t *testing.T) {
	sorted, invalid := Sort(Maven, []string{"6.2.0", "bogus", "6.2.0-RC1", "5.3.18", "10.0"})
	if want := []string{"5.3.18", "6.2.0-RC1", "6.2.0", "10.0"}; !slices.Equal(sorted, want) {
		t.Errorf("sorted = %q, want %q", sorted, want)
	}
	if !slices.Equal(invalid, []string{"bogus"}) {
		t.Errorf("invalid = %q", invalid)
	}
}

func TestForEcosystem(t *testing.T) {
	for name, want := range map[string]Scheme{"PyPI": PEP440, "Maven": Maven, "JDK": JDK, "Packagist": Dotted, "Go": Dotted} {
		if got, ok := ForEcosystem(name); got != want || !ok {
			t.Errorf("ForEcosystem(%q) = %q, %v; want %q", name, got, ok, want)
		}
	}
	if _, ok := ForEcosystem("npm"); ok {
		t.Error("npm has a scheme")
	}
}

func TestGoModuleVersions(t *testing.T) {
	s, _ := ForEcosystem("Go")
	if c, err := Compare(s, "v3.8.0-rc.1", "3.8.0"); err != nil || c != -1 {
		t.Errorf("Compare(v3.8.0-rc.1, 3.8.0) = %d, %v; want -1", c, err)
	}
	for _, v := range []string{"v0.0.0-20240101120000-abcdef123456", "v2.0.0+incompatible"} {
		if Valid(s, v) {
			t.Errorf("Valid(%q) = true", v)
		}
	}
}

func TestForBundled(t *testing.T) {
	for name, want := range map[string]Scheme{"Go": Semver, "npm": Semver, "NPM": Semver, "Debian": Dpkg, "Debian:12": Dpkg, "debian:13": Dpkg} {
		if got, ok := ForBundled(name); got != want || !ok {
			t.Errorf("ForBundled(%q) = %q, %v; want %q", name, got, ok, want)
		}
	}
	for _, name := range []string{"", "PyPI", "Debianx", "Alpine:v3.20"} {
		if got, ok := ForBundled(name); ok {
			t.Errorf("ForBundled(%q) = %q, true", name, got)
		}
	}
}
