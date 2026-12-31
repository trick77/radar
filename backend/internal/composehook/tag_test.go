package composehook

import (
	"testing"

	"github.com/trick77/radar/internal/vercmp"
)

func TestVariant(t *testing.T) {
	for _, tc := range []struct {
		tag, suffix, lead string
		bad               bool
	}{
		{tag: "9-chromium", suffix: "-chromium", lead: "9"},
		{tag: "9.18", lead: "9.18"},
		{tag: "9.18.0-chromium", suffix: "-chromium", lead: "9.18.0"},
		{tag: "v9.18.0", lead: "9.18.0"},
		{tag: "8.3-fpm-alpine3.20", suffix: "-fpm-alpine3.20", lead: "8.3"},
		{tag: "8.3.x", suffix: ".x", lead: "8.3"},
		{tag: "alpine", suffix: "-alpine"},
		{tag: "vanilla", suffix: "-vanilla"},
		{tag: "latest"},
		{tag: ""},
		{tag: "9..1", bad: true},
		{tag: "9.", bad: true},
	} {
		suffix, lead, ok := variant(tc.tag)
		if suffix != tc.suffix || lead != tc.lead || ok == tc.bad {
			t.Errorf("variant(%q) = %q, %q, %v, want %q, %q, %v", tc.tag, suffix, lead, ok, tc.suffix, tc.lead, !tc.bad)
		}
	}
}

func TestLeadFits(t *testing.T) {
	for _, tc := range []struct {
		lead, running string
		want          bool
	}{
		{"", "9.18.0", true},
		{"9", "9.18.0", true},
		{"9.18", "9.18.0", true},
		{"9.18.0", "9.18.0", true},
		{"9.1", "9.18.0", false},
		{"8", "9.18.0", false},
		{"9.18.0.1", "9.18.0", false},
	} {
		if got := leadFits(tc.lead, tc.running); got != tc.want {
			t.Errorf("leadFits(%q, %q) = %v", tc.lead, tc.running, got)
		}
	}
}

func TestTagRule(t *testing.T) {
	for _, tc := range []struct {
		name, suffix, fixedIn, tag string
		scheme                     vercmp.Scheme
		want                       string // "" = not valid
	}{
		{name: "the fix", suffix: "-chromium", fixedIn: "9.19.0", tag: "9.19.0-chromium", want: "9.19.0"},
		{name: "with v", suffix: "-chromium", fixedIn: "9.19.0", tag: "v9.19.0-chromium", want: "9.19.0"},
		{name: "above the fix", suffix: "-chromium", fixedIn: "9.19.0", tag: "9.20.1-chromium", want: "9.20.1"},
		{name: "below the fix", suffix: "-chromium", fixedIn: "9.19.0", tag: "9.18.0-chromium"},
		{name: "other variant", suffix: "-chromium", fixedIn: "9.19.0", tag: "9.19.0-libreoffice"},
		{name: "longer variant", suffix: "-alpine", fixedIn: "9.19.0", tag: "9.19.0-fpm-alpine"},
		{name: "no variant", suffix: "-chromium", fixedIn: "9.19.0", tag: "9.19.0"},
		{name: "floating major", suffix: "-chromium", fixedIn: "9.19.0", tag: "10-chromium"},
		{name: "floating minor", suffix: "-chromium", fixedIn: "9.19.0", tag: "9.19-chromium"},
		{name: "suffix only", suffix: "-chromium", fixedIn: "9.19.0", tag: "-chromium"},
		{name: "two fields fixed", fixedIn: "1.28", tag: "1.28", want: "1.28"},
		{name: "fix with v", fixedIn: "v3.5.0", tag: "v3.5.0", want: "3.5.0"},
		{name: "bare", fixedIn: "9.19.0", tag: "9.19.0", want: "9.19.0"},
		{name: "bare wanted, variant found", fixedIn: "9.19.0", tag: "9.19.0-chromium"},
		{name: "bare wanted, maven reads the variant", scheme: vercmp.Maven, fixedIn: "9.19.0", tag: "9.19.0-chromium"},
		{name: "bare wanted, jdk reads the variant", scheme: vercmp.JDK, fixedIn: "25.0.2", tag: "25.0.2-jre"},
		{name: "pre-release", fixedIn: "9.19.0", tag: "9.20.0rc1"},
		{name: "word", fixedIn: "9.19.0", tag: "latest"},
		{name: "fix does not parse", fixedIn: "soon", tag: "9.19.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sc := tc.scheme
			if sc == "" {
				sc = vercmp.Dotted
			}
			valid, tagOf := tagRule(sc, tc.suffix, tc.fixedIn)
			got, ok := valid(tc.tag)
			if got != tc.want || ok != (tc.want != "") {
				t.Fatalf("valid(%q) = %q, %v, want %q", tc.tag, got, ok, tc.want)
			}
			if ok && tagOf(got) != tc.tag {
				t.Errorf("tagOf(%q) = %q, want %q", got, tagOf(got), tc.tag)
			}
		})
	}
}

func TestTagRule_prefersTagWithoutV(t *testing.T) {
	for _, tags := range [][]string{{"v9.19.0-x", "9.19.0-x"}, {"9.19.0-x", "v9.19.0-x"}} {
		valid, tagOf := tagRule(vercmp.Dotted, "-x", "9.19.0")
		for _, tag := range tags {
			if _, ok := valid(tag); !ok {
				t.Fatalf("%q not valid", tag)
			}
		}
		if got := tagOf("9.19.0"); got != "9.19.0-x" {
			t.Errorf("%v: tagOf = %q", tags, got)
		}
	}
}

func TestRefParts(t *testing.T) {
	for _, tc := range []struct{ image, repo, bare, tag string }{
		{"gotenberg/gotenberg:9-chromium@sha256:ab", "gotenberg/gotenberg", "gotenberg/gotenberg:9-chromium", "9-chromium"},
		{"gotenberg/gotenberg:9-chromium", "gotenberg/gotenberg", "gotenberg/gotenberg:9-chromium", "9-chromium"},
		{"redis", "redis", "redis", ""},
		{"redis@sha256:ab", "redis", "redis", ""},
		{"localhost:5000/x", "localhost:5000/x", "localhost:5000/x", ""},
		{"localhost:5000/x:1.2-RC", "localhost:5000/x", "localhost:5000/x:1.2-RC", "1.2-RC"},
	} {
		if got := repoOf(tc.image); got != tc.repo {
			t.Errorf("repoOf(%q) = %q", tc.image, got)
		}
		if got := withoutDigest(tc.image); got != tc.bare {
			t.Errorf("withoutDigest(%q) = %q", tc.image, got)
		}
		if got := tagOfRef(tc.image); got != tc.tag {
			t.Errorf("tagOfRef(%q) = %q", tc.image, got)
		}
	}
}
