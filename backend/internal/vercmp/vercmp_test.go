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
		{JDK, "25.0.5.1", "25.0.6", -1},
		{JDK, "25.0.5+9", "25.0.5", 0},
		{JDK, "25.0.5.0.3", "25.0.5", 1},
		{JDK, "25.0.5.0.3", "25.0.5.1", -1},
		{JDK, "jdk-21.0.2+13", "21.0.2", 0},
		{JDK, "25-ea+3", "25", 0},
		{JDK, "17.0.10", "17.0.9", 1},
		// PEP 440
		{PEP440, "1.80.0rc1", "1.80.0", -1},
		{PEP440, "1.0.dev1", "1.0a1", -1},
		{PEP440, "1.0a1", "1.0", -1},
		{PEP440, "1.0", "1.0.post1", -1},
		{PEP440, "1!0.5", "2.0", 1},
		{PEP440, "1.0", "1.0.0", 0},
		{PEP440, "v1.0", "1.0", 0},
		{PEP440, "1.0+local.7", "1.0", 0},
		{PEP440, "1.0ALPHA1", "1.0a1", 0},
		{PEP440, "1.0-beta.2", "1.0b2", 0},
		{PEP440, "1.0c1", "1.0rc1", 0},
		{PEP440, "1.0pre1", "1.0rc1", 0},
		{PEP440, "1.0preview1", "1.0rc1", 0},
		{PEP440, "1.0a1", "1.0b1", -1},
		{PEP440, "1.0b1", "1.0rc1", -1},
		{PEP440, "1.0rc1", "1.0rc2", -1},
		{PEP440, "1.0a1.dev1", "1.0a1", -1},
		{PEP440, "1.0-1", "1.0.post1", 0},
		{PEP440, "1.0_rev2", "1.0.post2", 0},
		{PEP440, "1.0.post1", "1.0.post2", -1},
		{PEP440, "1.0.post1.dev1", "1.0.post1", -1},
		{PEP440, "1.0.post1.dev1", "1.0", 1},
		{PEP440, "1.0.dev1", "1.0.dev2", -1},
		{PEP440, "1.79.1.dev4", "1.79.1", -1},
		{PEP440, "1.82.3.post1", "1.82.3", 1},
		{PEP440, "1.83.7", "1.81.16", 1},
		{PEP440, "1.10", "1.9", 1},
		// Maven
		{Maven, "5.3.18.RELEASE", "5.3.18", 0},
		{Maven, "6.2.0-RC1", "6.2.0", -1},
		{Maven, "6.2.0-M3", "6.2.0-RC1", -1},
		{Maven, "10.1.33", "10.1.47", -1},
		{Maven, "2.18.1", "2.18.4", -1},
		{Maven, "3.4.0-SNAPSHOT", "3.4.0", -1},
		{Maven, "2.0", "2.0.0", 0},
		{Maven, "1.0-alpha1", "1.0-a1", 0},
		{Maven, "1.0-b1", "1.0-beta1", 0},
		{Maven, "1.0-alpha1", "1.0-beta1", -1},
		{Maven, "1.0-cr1", "1.0-rc1", 0},
		{Maven, "1.0-rc1", "1.0-snapshot", -1},
		{Maven, "1.0.Final", "1.0", 0},
		{Maven, "1.0-ga", "1.0", 0},
		{Maven, "1.0-sp1", "1.0", 1},
		{Maven, "1.0-foo", "1.0-sp1", 1},
		{Maven, "1.0-bar", "1.0-foo", -1},
		{Maven, "1.0.1", "1.0-sp1", 1},
		{Maven, "1.0-1", "1.0", 1},
		{Maven, "1.0-1", "1.0.1", -1},
		{Maven, "1.0-1", "1.0-rc1", 1},
		{Maven, "1-rc1", "1.0-rc1", 0},
		{Maven, "1.0", "1.0-0", 0},
		{Maven, "1.0.rc1", "1.0-rc1", 1},
		{Maven, "1.0.1", "1.0.rc1", 1},
		{Maven, "9", "10", -1},
		// Dotted
		{Dotted, "8.3.30", "8.3.36", -1},
		{Dotted, "8.3.36", "8.3.37", -1},
		{Dotted, "8.4.0RC1", "8.4.0", -1},
		{Dotted, "v5.0.2", "5.0.2", 0},
		{Dotted, "5.0.0-beta", "5.0.0", -1},
		{Dotted, "7.1", "7.1.0", 0},
		{Dotted, "4.5.15", "4.5.16", -1},
		{Dotted, "5.1.0-rc2", "5.1.0-rc1", 1},
		{Dotted, "6.9-RC1", "6.9", -1},
		{Dotted, "1.0-dev", "1.0alpha1", -1},
		{Dotted, "1.0a1", "1.0b1", -1},
		{Dotted, "1.0b1", "1.0RC1", -1},
		{Dotted, "1.0-pl1", "1.0", 1},
		{Dotted, "1.0p2", "1.0pl1", 1},
		{Dotted, "1.2.3.4", "1.2.3", 1},
		{Dotted, "3.7.0-ea.1", "3.7.0-ea.2", -1},
		{Dotted, "v3.7.0-ea.2", "3.7.0-rc.1", -1},
		{Dotted, "3.7.0-ea.1", "3.7.0", -1},
		{Dotted, "3.7.0-dev", "3.7.0-ea.1", -1},
		{Dotted, "3.7.0-ea.9", "3.7.0-alpha1", -1},
		{Dotted, "v3.7.0-EA.1", "3.7.0-ea.1", 0},
		{Dotted, "v3.8.0-rc.3", "v3.7.0-ea.1", 1},
		{Dotted, "v3.0.0-beta4", "v3.0.0-rc.1", -1},
		{Dotted, "v3.6.13", "v3.7.0-ea.1", -1},
	}
	for _, tt := range tests {
		got, err := Compare(tt.s, tt.a, tt.b)
		if err != nil {
			t.Errorf("Compare(%s, %q, %q): %v", tt.s, tt.a, tt.b, err)
			continue
		}
		if got != tt.want {
			t.Errorf("Compare(%s, %q, %q) = %d, want %d", tt.s, tt.a, tt.b, got, tt.want)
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
		{PEP440, ""},
		{PEP440, "abc"},
		{PEP440, "1..2"},
		{PEP440, "1.76.0-nightly"},
		{Maven, ""},
		{Maven, "abc"},
		{Maven, "1..2"},
		{Maven, "1.0-"},
		{Maven, "1.0+build"},
		{Dotted, ""},
		{Dotted, "abc"},
		{Dotted, "1..2"},
		{Dotted, "1.2.3+build"},
		{Dotted, "1.2.3.4.5"},
		{JDK, ""},
		{JDK, "abc"},
		{JDK, "1..2"},
		{JDK, "25.0.5.1.2.3"},
		{JDK, "+9"},
		{Scheme("npm"), "1.0.0"},
	}
	for _, tt := range tests {
		if Valid(tt.s, tt.v) {
			t.Errorf("Valid(%s, %q) = true", tt.s, tt.v)
		}
		if _, err := Compare(tt.s, tt.v, "1.0"); err == nil {
			t.Errorf("Compare(%s, %q, 1.0): no error", tt.s, tt.v)
		}
		if _, err := Compare(tt.s, "1.0", tt.v); err == nil {
			t.Errorf("Compare(%s, 1.0, %q): no error", tt.s, tt.v)
		}
		if _, err := Line(tt.s, tt.v); err == nil {
			t.Errorf("Line(%s, %q): no error", tt.s, tt.v)
		}
		if Prerelease(tt.s, tt.v) {
			t.Errorf("Prerelease(%s, %q) = true", tt.s, tt.v)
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
		{PEP440, "1.98.4", "1.98"},
		{PEP440, "2", "2.0"},
		{PEP440, "1!3.04.1rc1", "3.4"},
		{Maven, "3.4.13", "3.4"},
		{Maven, "3.4.0-SNAPSHOT", "3.4"},
		{Maven, "5.3.18.RELEASE", "5.3"},
		{Maven, "3.0", "3.0"},
		{Maven, "0-rc1", "0.0"},
		{Dotted, "8.3.30", "8.3"},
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
		{PEP440, "1.79.1.dev4", true},
		{PEP440, "1.0.post1.dev1", true},
		{PEP440, "1.0a1", true},
		{PEP440, "1.82.3.post1", false},
		{PEP440, "1.83.7", false},
		{Maven, "6.2.0-RC1", true},
		{Maven, "6.2.0-M3", true},
		{Maven, "3.4.0-SNAPSHOT", true},
		{Maven, "1.0-alpha-1", true},
		{Maven, "5.3.18.RELEASE", false},
		{Maven, "1.0-sp1", false},
		{Maven, "10.1.47", false},
		{Dotted, "8.4.0RC1", true},
		{Dotted, "5.0.0-beta", true},
		{Dotted, "1.0-dev", true},
		{Dotted, "v3.7.0-ea.1", true},
		{Dotted, "1.0-pl1", false},
		{Dotted, "8.3.30", false},
		{JDK, "25-ea+3", true},
		{JDK, "26-beta", true},
		{JDK, "25.0.5+9", false},
		{JDK, "25.0.5.1", false},
	}
	for _, tt := range tests {
		if got := Prerelease(tt.s, tt.v); got != tt.want {
			t.Errorf("Prerelease(%s, %q) = %v, want %v", tt.s, tt.v, got, tt.want)
		}
	}
}

func TestRangeContains(t *testing.T) {
	tests := []struct {
		s    Scheme
		r    Range
		v    string
		want bool
	}{
		{JDK, Range{Introduced: "25", Fixed: "25.0.5.1"}, "25.0.4", true},
		{JDK, Range{Introduced: "25", Fixed: "25.0.5.1"}, "25.0.5", true},
		{JDK, Range{Introduced: "25", Fixed: "25.0.5.1"}, "25.0.5.1", false},
		{JDK, Range{Introduced: "25", Fixed: "25.0.5.1"}, "21.0.9", false},
		{PEP440, Range{Introduced: "1.81.16", Fixed: "1.83.7"}, "1.82.0", true},
		{PEP440, Range{Introduced: "1.81.16", Fixed: "1.83.7"}, "1.83.6", true},
		{PEP440, Range{Introduced: "1.81.16", Fixed: "1.83.7"}, "1.81.16", true},
		{PEP440, Range{Introduced: "1.81.16", Fixed: "1.83.7"}, "1.83.7", false},
		{PEP440, Range{Introduced: "1.81.16", Fixed: "1.83.7"}, "1.81.15", false},
		{Maven, Range{Introduced: "0", LastAffected: "6.2.0"}, "6.2.0", true},
		{Maven, Range{Introduced: "0", LastAffected: "6.2.0"}, "6.2.1", false},
		{Maven, Range{LastAffected: "6.2.0", Fixed: "6.1.0"}, "6.1.5", false},
		{Dotted, Range{Introduced: "8.3.0"}, "8.4.1", true},
		{Dotted, Range{}, "1.0", true},
	}
	for _, tt := range tests {
		got, err := tt.r.Contains(tt.s, tt.v)
		if err != nil || got != tt.want {
			t.Errorf("%+v.Contains(%s, %q) = %v, %v; want %v", tt.r, tt.s, tt.v, got, err, tt.want)
		}
	}
}

func TestRangeIntroducedExclusiveLeavesTheBoundOut(t *testing.T) {
	r := Range{Introduced: "8.3.10", IntroducedExclusive: true, Fixed: "8.3.14"}
	only := Range{Introduced: "8.3.10", IntroducedExclusive: true}
	tests := []struct {
		r    Range
		v    string
		want bool
	}{
		{r, "8.3.10", false},
		{r, "8.3.11", true},
		{r, "8.3.13", true},
		{r, "8.3.14", false},
		{r, "8.2.5", false},
		{only, "8.3.10", false},
		{only, "9.0.0", true},
	}
	for _, tt := range tests {
		got, err := tt.r.Contains(Dotted, tt.v)
		if err != nil || got != tt.want {
			t.Errorf("%+v.Contains(%q) = %v, %v; want %v", tt.r, tt.v, got, err, tt.want)
		}
	}
}

func TestRangeContainsErrors(t *testing.T) {
	ranges := []Range{
		{Introduced: "x"},
		{Fixed: "x"},
		{LastAffected: "x"},
		{Introduced: "1.0"},
	}
	for i, r := range ranges {
		v := "2.0"
		if i == len(ranges)-1 {
			v = "y"
		}
		if _, err := r.Contains(Dotted, v); err == nil {
			t.Errorf("%+v.Contains(%q): no error", r, v)
		}
	}
}

func TestRangeContainsEarlyAccessLowerBound(t *testing.T) {
	traefik := Range{Introduced: "3.7.0-ea.1", LastAffected: "3.7.14", Fixed: "3.7.15"}
	for v, want := range map[string]bool{"3.8.0": false, "3.7.15": false, "3.7.10": true, "3.7.14": true,
		"3.7.0-ea.1": true, "3.6.9": false} {
		got, err := traefik.Contains(Dotted, v)
		if err != nil || got != want {
			t.Errorf("%+v.Contains(%q) = %v, %v; want %v", traefik, v, got, err, want)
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
		{Range{Introduced: "3.7.0-zz.1", Fixed: "3.7.15"}, "3.7.15", false},
		{Range{Introduced: "3.7.0-zz.1", LastAffected: "3.7.14"}, "3.7.15", false},
		// Fixed wins over LastAffected: 3.7.15 is past LastAffected but below Fixed.
		{Range{Introduced: "3.7.0-zz.1", LastAffected: "3.7.14", Fixed: "3.7.20"}, "3.7.15", true},
		// Below the upper bound the lower one would decide: still unknown.
		{Range{Introduced: "3.7.0-zz.1", Fixed: "3.7.15"}, "3.7.10", true},
		{Range{Introduced: "3.7.0-zz.1", LastAffected: "3.7.14"}, "3.7.14", true},
		// No readable upper bound: unknown.
		{Range{Introduced: "3.7.0-zz.1"}, "3.8.0", true},
		{Range{Introduced: "3.7.0-zz.1", Fixed: "x"}, "3.8.0", true},
	}
	for _, tt := range tests {
		got, err := tt.r.Contains(Dotted, tt.v)
		if tt.wantErr {
			if err == nil {
				t.Errorf("%+v.Contains(%q) = %v; want error", tt.r, tt.v, got)
			}
			continue
		}
		if err != nil || got {
			t.Errorf("%+v.Contains(%q) = %v, %v; want outside", tt.r, tt.v, got, err)
		}
	}
}

func TestSort(t *testing.T) {
	sorted, invalid := Sort(Maven, []string{"6.2.0", "bogus", "6.2.0-RC1", "5.3.18.RELEASE", "6.2.0-M3", "", "5.3.18", "10.0"})
	wantSorted := []string{"5.3.18.RELEASE", "5.3.18", "6.2.0-M3", "6.2.0-RC1", "6.2.0", "10.0"}
	wantInvalid := []string{"bogus", ""}
	if !slices.Equal(sorted, wantSorted) {
		t.Errorf("sorted = %q, want %q", sorted, wantSorted)
	}
	if !slices.Equal(invalid, wantInvalid) {
		t.Errorf("invalid = %q, want %q", invalid, wantInvalid)
	}
}

func TestForEcosystem(t *testing.T) {
	tests := []struct {
		name string
		want Scheme
		ok   bool
	}{
		{"PyPI", PEP440, true},
		{"Maven", Maven, true},
		{"Packagist", Dotted, true},
		{"JDK", JDK, true},
		{"PHP", Dotted, true},
		{"WordPress", Dotted, true},
		{"WordPress-plugin", Dotted, true},
		{"Go", Dotted, true},
		{"GitHub", Dotted, true},
		{"npm", "", false},
	}
	for _, tt := range tests {
		got, ok := ForEcosystem(tt.name)
		if got != tt.want || ok != tt.ok {
			t.Errorf("ForEcosystem(%q) = %q, %v; want %q, %v", tt.name, got, ok, tt.want, tt.ok)
		}
	}
}

func TestGoModuleVersions(t *testing.T) {
	s, _ := ForEcosystem("Go")
	for _, v := range []string{"v3.8.0", "3.8.0", "v3.8.0-rc.1"} {
		if !Valid(s, v) {
			t.Errorf("Valid(%q) = false", v)
		}
		if l, err := Line(s, v); err != nil || l != "3.8" {
			t.Errorf("Line(%q) = %q, %v; want 3.8", v, l, err)
		}
	}
	if c, err := Compare(s, "v3.8.0", "3.8.0"); err != nil || c != 0 {
		t.Errorf("Compare(v3.8.0, 3.8.0) = %d, %v; want 0", c, err)
	}
	if c, err := Compare(s, "v3.8.0-rc.1", "3.8.0"); err != nil || c != -1 {
		t.Errorf("Compare(v3.8.0-rc.1, 3.8.0) = %d, %v; want -1", c, err)
	}
	if c, err := Compare(s, "v3.8.0", "v3.7.9"); err != nil || c != 1 {
		t.Errorf("Compare(v3.8.0, v3.7.9) = %d, %v; want 1", c, err)
	}
	if !Prerelease(s, "v3.8.0-rc.1") || Prerelease(s, "v3.8.0") {
		t.Error("only v3.8.0-rc.1 is a pre-release")
	}
}

func TestGoPseudoAndIncompatibleVersionsAreNotValid(t *testing.T) {
	s, _ := ForEcosystem("Go")
	for _, v := range []string{"v0.0.0-20240101120000-abcdef123456", "v2.0.0+incompatible"} {
		if Valid(s, v) {
			t.Errorf("Valid(%q) = true", v)
		}
	}
}
