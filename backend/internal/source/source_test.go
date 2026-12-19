package source

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/trick77/radar/internal/vercmp"
)

func TestMatch(t *testing.T) {
	litellm := PackageRef{"PyPI", "litellm"}
	backports := Advisory{Affected: []Affected{{Package: litellm, Ranges: []vercmp.Range{
		{Fixed: "1.106.9"}, {Fixed: "1.108.6"}, {Fixed: "1.109.1"}, {Fixed: "1.110.0rc2"},
	}}}}
	jdk := PackageRef{"JDK", "openjdk"}
	jdkAdv := Advisory{Affected: []Affected{{Package: jdk, Ranges: []vercmp.Range{
		{Introduced: "25", LastAffected: "25.0.5.0.3"},
	}}}}
	php := PackageRef{"PHP", "php"}
	bounded := Advisory{Affected: []Affected{{Package: php, Ranges: []vercmp.Range{
		{Introduced: "8.3.0", Fixed: "8.3.30"},
	}}}}
	listed := Advisory{Affected: []Affected{{Package: php, Versions: []string{"8.2.1", "8.2.02"}}}}
	mixedBad := Advisory{Affected: []Affected{{Package: php, Ranges: []vercmp.Range{
		{Fixed: "not a version"}, {Introduced: "8.3.0", Fixed: "8.3.30"},
	}}}}
	unknownEco := PackageRef{"npm", "left-pad"}

	tests := []struct {
		name      string
		a         Advisory
		pkg       PackageRef
		ver       string
		want      Verdict
		wantFixed string
	}{
		{"litellm old", backports, litellm, "1.98.4", AffectedYes, "1.106.9"},
		{"litellm backport fixed", backports, litellm, "1.106.9", NotAffected, ""},
		{"litellm between lines", backports, litellm, "1.107.2", AffectedYes, "1.108.6"},
		{"litellm newer", backports, litellm, "1.111.0", NotAffected, ""},
		{"jdk last affected", jdkAdv, jdk, "25.0.5", AffectedYes, ""},
		{"jdk past last affected", jdkAdv, jdk, "25.0.5.1", NotAffected, ""},
		{"bounded below", bounded, php, "8.2.9", NotAffected, ""},
		{"listed equal", listed, php, "8.2.2", AffectedYes, ""},
		{"listed other", listed, php, "8.2.3", NotAffected, ""},
		{"foreign package", backports, PackageRef{"PyPI", "other"}, "1.0", NotAffected, ""},
		{"unparsable version", backports, litellm, "not-a-version!", AffectedUnknown, ""},
		{"unknown ecosystem", Advisory{Affected: []Affected{{Package: unknownEco}}}, unknownEco, "1.0.0", AffectedUnknown, ""},
		{"unparsable bound, other range hits", mixedBad, php, "8.3.1", AffectedYes, "8.3.30"},
		{"empty entry", Advisory{Affected: []Affected{{Package: php}}}, php, "8.3.1", AffectedUnknown, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, fixed := Match(tt.a, tt.pkg, tt.ver)
			if v != tt.want || fixed != tt.wantFixed {
				t.Errorf("Match(%s) = %s, %q; want %s, %q", tt.ver, v, fixed, tt.want, tt.wantFixed)
			}
		})
	}
}

func TestMatchSecondIntervalAfterAFixInTheSameLine(t *testing.T) {
	pkg := PackageRef{"PyPI", "pkg"}
	a := Advisory{Affected: []Affected{{Package: pkg, Ranges: []vercmp.Range{
		{Introduced: "0", Fixed: "2.4.1"}, {Introduced: "2.4.5", Fixed: "2.4.7"},
	}}}}
	for ver, want := range map[string]Verdict{"2.4.1": NotAffected, "2.4.4": NotAffected, "2.4.6": AffectedYes} {
		if v, _ := Match(a, pkg, ver); v != want {
			t.Errorf("Match(%s) = %s, want %s", ver, v, want)
		}
	}
	// A listed version is affected whatever the line's fix says.
	listed := Advisory{Affected: []Affected{{Package: pkg, Ranges: []vercmp.Range{{Fixed: "2.4.1"}},
		Versions: []string{"2.4.3"}}}}
	if v, _ := Match(listed, pkg, "2.4.3"); v != AffectedYes {
		t.Errorf("listed 2.4.3 = %s", v)
	}
}

// MatchScheme judges under the scheme given: npm, unknown to ForEcosystem, and Go under Semver read OSV's bounds
// without "v" against a "v" version; Match keeps ForEcosystem's.
func TestMatchScheme(t *testing.T) {
	npm := PackageRef{"npm", "left-pad"}
	npmAdv := Advisory{Affected: []Affected{{Package: npm, Ranges: []vercmp.Range{{Introduced: "1.0.0", Fixed: "1.3.1"}}}}}
	goMod := PackageRef{"Go", "golang.org/x/net"}
	goAdv := Advisory{Affected: []Affected{{Package: goMod, Ranges: []vercmp.Range{{Fixed: "0.23.0"}}}}}
	tests := []struct {
		name      string
		a         Advisory
		pkg       PackageRef
		ver       string
		scheme    vercmp.Scheme
		want      Verdict
		wantFixed string
	}{
		{"npm semver", npmAdv, npm, "1.3.0", vercmp.Semver, AffectedYes, "1.3.1"},
		{"npm prerelease below fix", npmAdv, npm, "1.3.1-rc.1", vercmp.Semver, AffectedYes, "1.3.1"},
		{"npm fixed", npmAdv, npm, "1.3.1", vercmp.Semver, NotAffected, ""},
		{"no scheme", npmAdv, npm, "1.3.0", "", AffectedUnknown, ""},
		{"go v prefix", goAdv, goMod, "v0.22.0", vercmp.Semver, AffectedYes, "0.23.0"},
		{"go pseudo-version", goAdv, goMod, "v0.0.0-20231010170000-abcdef123456", vercmp.Semver, AffectedYes, "0.23.0"},
		{"go fixed", goAdv, goMod, "v0.23.0", vercmp.Semver, NotAffected, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, fixed := MatchScheme(tt.a, tt.pkg, tt.ver, tt.scheme)
			if v != tt.want || fixed != tt.wantFixed {
				t.Errorf("MatchScheme(%s) = %s, %q; want %s, %q", tt.ver, v, fixed, tt.want, tt.wantFixed)
			}
		})
	}
	if v, _ := Match(npmAdv, npm, "1.3.0"); v != AffectedUnknown {
		t.Errorf("Match(npm) = %s, want unknown (no ForEcosystem scheme)", v)
	}
}

// An unknown tag in the lower bound leaves a version below the upper bound unknown, one above it not affected.
func TestMatchUnreadableLowerBound(t *testing.T) {
	traefik := PackageRef{"Go", "github.com/traefik/traefik"}
	bad := Advisory{Affected: []Affected{{Package: traefik, Ranges: []vercmp.Range{
		{Introduced: "3.7.0-zz.1", Fixed: "3.7.15"},
	}}}}
	if v, _ := Match(bad, traefik, "3.8.0"); v != NotAffected {
		t.Errorf("Match(3.8.0) = %s; want not-affected", v)
	}
	if v, _ := Match(bad, traefik, "3.7.10"); v != AffectedUnknown {
		t.Errorf("Match(3.7.10) = %s; want unknown", v)
	}
}

func TestSeverity(t *testing.T) {
	for in, want := range map[string]Severity{
		"LOW": SeverityLow, "Moderate": SeverityMedium, "important": SeverityHigh, "c": SeverityCritical,
		"unknown": SeverityNone, "l": SeverityNone,
	} {
		if got := ParseSeverity(in); got != want {
			t.Errorf("ParseSeverity(%q) = %s, want %s", in, got, want)
		}
	}
	for _, tt := range []struct {
		score float64
		want  Severity
	}{{9, SeverityCritical}, {8.9, SeverityHigh}, {7, SeverityHigh}, {6.9, SeverityMedium}, {4, SeverityMedium}, {3.9, SeverityLow}, {0, SeverityNone}} {
		if got := SeverityFromScore(tt.score); got != tt.want {
			t.Errorf("SeverityFromScore(%v) = %s, want %s", tt.score, got, tt.want)
		}
	}
}

func TestCVSS3Score(t *testing.T) {
	for vec, want := range map[string]float64{
		"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":          9.8,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10,
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:L/I:N/A:N": 4.1,
		"AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N/E:P":      0,
	} {
		if got, ok := CVSS3Score(vec); !ok || got != want {
			t.Errorf("CVSS3Score(%s) = %v, %v; want %v", vec, got, ok, want)
		}
	}
	for _, bad := range []string{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", "AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"} {
		if got, ok := CVSS3Score(bad); ok {
			t.Errorf("CVSS3Score(%q) = %v, want not ok", bad, got)
		}
	}
}

func TestClientStatusError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	_, err := NewClient(nil).Get(context.Background(), srv.URL+"/v1/x?api_key=secret#frag", 1<<10)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != http.StatusTooManyRequests || se.RetryAfter != 7*time.Second || !RateLimited(err) {
		t.Fatalf("err = %v", err)
	}
	if msg := err.Error(); strings.Contains(msg, "secret") || !strings.Contains(msg, srv.URL+"/v1/x") {
		t.Errorf("error = %q", msg)
	}
	if RateLimited(&StatusError{Code: 500}) {
		t.Error("500 rate limited")
	}
}

func TestClientTransportErrorRedacted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	u := srv.URL
	srv.Close()
	_, err := NewClient(nil).Get(context.Background(), u+"/p?token=secret", 1<<10)
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("err = %v", err)
	}
	if got := redact("https://u:p@h.example/a/b?k=v#f"); got != "https://h.example/a/b" {
		t.Errorf("redact = %q", got)
	}
}
