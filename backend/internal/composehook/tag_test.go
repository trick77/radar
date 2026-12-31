package composehook

import (
	"slices"
	"testing"

	"github.com/trick77/radar/internal/vercmp"
)

func TestVariant(t *testing.T) {
	for _, tc := range []struct {
		tag, prefix, lead, suffix string
		bad                       bool
	}{
		{tag: "main-v1.98.4-stable", prefix: "main-", lead: "1.98.4", suffix: "-stable"},
		{tag: "Release-1.98", prefix: "Release-", lead: "1.98"},
		{tag: "main-stable", suffix: "-main-stable"},
		{tag: "main-9..1", bad: true},
		{tag: "stable", suffix: "-stable"},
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
		prefix, lead, suffix, ok := variant(tc.tag)
		if prefix != tc.prefix || lead != tc.lead || suffix != tc.suffix || ok == tc.bad {
			t.Errorf("variant(%q) = %q, %q, %q, %v, want %q, %q, %q, %v", tc.tag, prefix, lead, suffix, ok,
				tc.prefix, tc.lead, tc.suffix, !tc.bad)
		}
	}
}

func TestLineOf(t *testing.T) {
	for _, tc := range []struct{ lead, running, want string }{
		{"9", "9.18.0", "9"},
		{"8.3", "8.3.30", "8.3"},
		{"8.3", "v8.3.30", "8.3"},
		{"9.18.0", "9.18.0", ""},
		{"", "9.18.0", ""},
	} {
		if got := lineOf(tc.lead, tc.running); got != tc.want {
			t.Errorf("lineOf(%q, %q) = %q, want %q", tc.lead, tc.running, got, tc.want)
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
		name, prefix, line, suffix, fixedIn, tag string
		scheme                                   vercmp.Scheme
		want                                     string // "" = not valid
	}{
		{name: "in the major", line: "9", suffix: "-chromium", fixedIn: "9.19.0", tag: "9.19.0-chromium", want: "9.19.0"},
		{name: "next major", line: "9", suffix: "-chromium", fixedIn: "9.19.0", tag: "10.0.0-chromium"},
		{name: "in the minor", line: "8.3", suffix: "-fpm", fixedIn: "8.3.31", tag: "8.3.31-fpm", want: "8.3.31"},
		{name: "next minor", line: "8.3", suffix: "-fpm", fixedIn: "8.3.31", tag: "8.4.0-fpm"},
		{name: "minor that starts alike", line: "8.3", suffix: "-fpm", fixedIn: "8.3.31", tag: "8.30.0-fpm"},
		{name: "the line itself", line: "9", fixedIn: "9", tag: "9", want: "9"},
		{name: "prefix with v", prefix: "main-", suffix: "-stable", fixedIn: "1.98.5", tag: "main-v1.98.5-stable", want: "1.98.5"},
		{name: "prefix without v", prefix: "main-", suffix: "-stable", fixedIn: "1.98.5", tag: "main-1.98.5-stable", want: "1.98.5"},
		{name: "prefix missing", prefix: "main-", suffix: "-stable", fixedIn: "1.98.5", tag: "v1.98.5-stable"},
		{name: "other prefix", prefix: "main-", suffix: "-stable", fixedIn: "1.98.5", tag: "dev-v1.98.5-stable"},
		{name: "prefix not wanted", suffix: "-stable", fixedIn: "1.98.5", tag: "main-v1.98.5-stable"},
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
			q := tagQuery{prefix: tc.prefix, line: tc.line, suffix: tc.suffix, fixedIn: tc.fixedIn, scheme: sc}
			if got, ok := tagRule(q, tc.tag); got != tc.want || ok != (tc.want != "") {
				t.Errorf("tagRule(%q) = %q, %v, want %q", tc.tag, got, ok, tc.want)
			}
		})
	}
}

func TestLowestTag(t *testing.T) {
	for _, tc := range []struct {
		name string
		tags []string
		want string
	}{
		{"by version, not by text", []string{"9.100.0-x", "9.20.0-x", "9.18.0-x"}, "9.20.0-x"},
		{"without v first", []string{"v9.19.0-x", "9.19.0-x"}, "9.19.0-x"},
		{"with v only", []string{"9.20.0-x", "v9.19.0-x"}, "v9.19.0-x"},
		{"none fits", []string{"9.19.0", "9.18.0-x"}, ""},
		{"no tags", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := tagQuery{suffix: "-x", fixedIn: "9.19.0", scheme: vercmp.Dotted}
			tags := slices.Clone(tc.tags)
			for range 2 {
				if got := lowestTag(q, tags); got != tc.want {
					t.Errorf("lowestTag(%v) = %q, want %q", tags, got, tc.want)
				}
				slices.Reverse(tags)
			}
		})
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
