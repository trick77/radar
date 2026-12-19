package sbom

import (
	"os"
	"slices"
	"testing"
)

func TestParseBuildKitStatement(t *testing.T) {
	data, err := os.ReadFile("testdata/buildkit-spdx.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	want := []Package{
		{"Debian:12", "ca-certificates", "20230311"},
		{"Debian:12", "gcc-12", "12.2.0-14+deb12u1"},
		{"Debian:12", "glibc", "2.36-9+deb12u9"},
		{"Debian:12", "libzstd", "1.5.4+dfsg2-5"},
		{"Debian:12", "openssl", "3.0.15-1~deb12u1"},
		{"Debian:12", "tzdata", "2024b-0+deb12u1"},
		{"Debian:12", "zlib", "1:1.2.13.dfsg-1"},
		{"Go", "github.com/BurntSushi/toml", "v1.4.0"},
		{"Go", "golang.org/x/net", "v0.33.0"},
		{"Go", "stdlib", "1.23.4"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("Parse =\n%v\nwant\n%v", got, want)
	}
}

func TestParseBareDocument(t *testing.T) {
	doc := `{"spdxVersion":"SPDX-2.3","packages":[{"externalRefs":[
		{"referenceType":"purl","referenceLocator":"pkg:golang/stdlib@1.22.3"},
		{"referenceType":"purl","referenceLocator":"pkg:golang/golang.org/x/crypto"},
		{"referenceType":"purl","referenceLocator":"pkg:golang/example.com/%41b/c@v1.0.0"}]}]}`
	got, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := []Package{{"Go", "example.com/Ab/c", "v1.0.0"}, {"Go", "stdlib", "1.22.3"}}
	if !slices.Equal(got, want) {
		t.Errorf("Parse = %v, want %v", got, want)
	}
}

func TestParseNoMatchingPackages(t *testing.T) {
	got, err := Parse([]byte(`{"spdxVersion":"SPDX-2.3","packages":[]}`))
	if err != nil || len(got) != 0 {
		t.Errorf("Parse = %v, %v; want none, no error", got, err)
	}
}

func TestParseErrors(t *testing.T) {
	for name, doc := range map[string]string{
		"malformed":       `{"packages":[`,
		"no packages":     `{"spdxVersion":"SPDX-2.3"}`,
		"null packages":   `{"spdxVersion":"SPDX-2.3","packages":null}`,
		"other predicate": `{"predicateType":"https://slsa.dev/provenance/v0.2","predicate":{"packages":[]}}`,
		"wrapped no pkgs": `{"predicateType":"https://spdx.dev/Document","predicate":{}}`,
		"spdx 3":          `{"spdxVersion":"SPDX-3.0","packages":[]}`,
		"array":           `[]`,
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: Parse succeeded, want an error", name)
		}
	}
}

func TestFromPurl(t *testing.T) {
	for _, tc := range []struct {
		purl string
		want Package
		ok   bool
	}{
		{"pkg:golang/github.com/a/b@v1.2.3", Package{"Go", "github.com/a/b", "v1.2.3"}, true},
		{"pkg:golang/github.com/a/b@v1.2.3?type=module#sub/dir", Package{"Go", "github.com/a/b", "v1.2.3"}, true},
		{"pkg:golang/stdlib@go1.22.3", Package{"Go", "stdlib", "1.22.3"}, true},
		{"pkg:golang/stdlib@go", Package{}, false},
		{"pkg:golang/a/b@(devel)", Package{}, false},
		{"pkg:golang/a/b", Package{}, false},
		{"pkg:deb/debian/libssl3@3.0.15?upstream=openssl%403.0.15&distro=debian-12", Package{"Debian:12", "openssl", "3.0.15"}, true},
		{"pkg:deb/debian/bash@5.2?distro=debian-13.1", Package{"Debian:13", "bash", "5.2"}, true},
		{"pkg:deb/debian/zlib1g@1%3A1.3?distro=debian-12&upstream=zlib", Package{"Debian:12", "zlib", "1:1.3"}, true},
		// The source package's own version, when upstream names one: the binary's differs.
		{"pkg:deb/debian/lsb-base@11.6?upstream=sysvinit%403.06-4&distro=debian-12", Package{"Debian:12", "sysvinit", "3.06-4"}, true},
		// No version in upstream: the binary's, without a binNMU suffix the source never had.
		{"pkg:deb/debian/libfoo1@1.2-3%2Bb2?upstream=foo&distro=debian-12", Package{"Debian:12", "foo", "1.2-3"}, true},
		{"pkg:deb/debian/foo@1.2-3%2Bdeb12u1%2Bb1?distro=debian-12", Package{"Debian:12", "foo", "1.2-3+deb12u1"}, true},
		{"pkg:deb/debian/foo@1.2%2Bbuild4-1?distro=debian-12", Package{"Debian:12", "foo", "1.2+build4-1"}, true},
		{"pkg:deb/debian/bash@5.2?distro=trixie", Package{}, false},
		{"pkg:deb/debian/bash@5.2", Package{}, false},
		{"pkg:deb/debian/bash@5.2?distro=debian-x", Package{}, false},
		{"pkg:deb/ubuntu/bash@5.2?distro=debian-12", Package{}, false},
		{"pkg:deb/bash@5.2?distro=debian-12", Package{}, false},
		{"pkg:npm/%40scope/x@1.0.0", Package{}, false},
		{"pkg:pypi/requests@2.0", Package{}, false},
		{"pkg:golang/a/b@v1%zz", Package{}, false},
		{"cpe:2.3:a:x", Package{}, false},
		{"", Package{}, false},
	} {
		got, ok := fromPurl(tc.purl)
		if ok != tc.ok || got != tc.want {
			t.Errorf("fromPurl(%q) = %v, %v; want %v, %v", tc.purl, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParsePurlParts(t *testing.T) {
	p, err := parsePurl("pkg:/maven/org.apache%2Fx/commons-io@2.%31?Repo=a%26b&flag#a/b")
	if err != nil {
		t.Fatal(err)
	}
	if p.typ != "maven" || !slices.Equal(p.namespace, []string{"org.apache/x"}) || p.name != "commons-io" ||
		p.version != "2.1" || p.qualifiers["repo"] != "a&b" {
		t.Errorf("parsePurl = %+v", p)
	}
}
