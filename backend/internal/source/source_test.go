package source

import (
	"context"
	"encoding/json"
	"errors"
	"io"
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
	badBound := Advisory{Affected: []Affected{{Package: php, Ranges: []vercmp.Range{{Fixed: "not a version"}}}}}
	mixedBad := Advisory{Affected: []Affected{{Package: php, Ranges: []vercmp.Range{
		{Fixed: "not a version"}, {Introduced: "8.3.0", Fixed: "8.3.30"},
	}}}}
	empty := Advisory{Affected: []Affected{{Package: php}}}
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
		{"litellm below backport", backports, litellm, "1.106.8", AffectedYes, "1.106.9"},
		{"litellm between lines", backports, litellm, "1.107.2", AffectedYes, "1.108.6"},
		{"litellm line fixed", backports, litellm, "1.109.1", NotAffected, ""},
		{"litellm newer", backports, litellm, "1.111.0", NotAffected, ""},
		{"jdk last affected", jdkAdv, jdk, "25.0.5", AffectedYes, ""},
		{"jdk past last affected", jdkAdv, jdk, "25.0.5.1", NotAffected, ""},
		{"bounded inside", bounded, php, "8.3.10", AffectedYes, "8.3.30"},
		{"bounded below", bounded, php, "8.2.9", NotAffected, ""},
		{"bounded fixed", bounded, php, "8.3.30", NotAffected, ""},
		{"listed exact", listed, php, "8.2.1", AffectedYes, ""},
		{"listed equal", listed, php, "8.2.2", AffectedYes, ""},
		{"listed other", listed, php, "8.2.3", NotAffected, ""},
		{"foreign package", backports, PackageRef{"PyPI", "other"}, "1.0", NotAffected, ""},
		{"unparsable version", backports, litellm, "not-a-version!", AffectedUnknown, ""},
		{"unknown ecosystem", Advisory{Affected: []Affected{{Package: unknownEco}}}, unknownEco, "1.0.0", AffectedUnknown, ""},
		{"unparsable bound", badBound, php, "8.3.1", AffectedUnknown, ""},
		{"unparsable bound, other range hits", mixedBad, php, "8.3.1", AffectedYes, "8.3.30"},
		{"empty entry", empty, php, "8.3.1", AffectedUnknown, ""},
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
	for ver, want := range map[string]Verdict{"2.4.0": AffectedYes, "2.4.1": NotAffected, "2.4.4": NotAffected,
		"2.4.6": AffectedYes, "2.4.7": NotAffected} {
		if v, _ := Match(a, pkg, ver); v != want {
			t.Errorf("Match(%s) = %s, want %s", ver, v, want)
		}
	}
	if v, fixed := Match(a, pkg, "2.4.6"); v != AffectedYes || fixed != "2.4.7" {
		t.Errorf("Match(2.4.6) = %s, %q; want affected, 2.4.7", v, fixed)
	}
	// A listed version is affected whatever the line's fix says.
	listed := Advisory{Affected: []Affected{{Package: pkg, Ranges: []vercmp.Range{{Fixed: "2.4.1"}},
		Versions: []string{"2.4.3"}}}}
	if v, _ := Match(listed, pkg, "2.4.3"); v != AffectedYes {
		t.Errorf("listed 2.4.3 = %s", v)
	}
}

func TestMatchEarlyAccessLowerBound(t *testing.T) {
	traefik := PackageRef{"Go", "github.com/traefik/traefik"}
	a := Advisory{Affected: []Affected{{Package: traefik, Ranges: []vercmp.Range{
		{Introduced: "3.7.0-ea.1", LastAffected: "3.7.14", Fixed: "3.7.15"},
	}}}}
	if v, fixed := Match(a, traefik, "3.8.0"); v != NotAffected || fixed != "" {
		t.Errorf("Match(3.8.0) = %s, %q; want not-affected", v, fixed)
	}
	if v, fixed := Match(a, traefik, "3.7.10"); v != AffectedYes || fixed != "3.7.15" {
		t.Errorf("Match(3.7.10) = %s, %q; want affected, 3.7.15", v, fixed)
	}
	// An unknown tag in the lower bound leaves a version below the upper bound unknown.
	bad := Advisory{Affected: []Affected{{Package: traefik, Ranges: []vercmp.Range{
		{Introduced: "3.7.0-zz.1", Fixed: "3.7.15"},
	}}}}
	if v, _ := Match(bad, traefik, "3.8.0"); v != NotAffected {
		t.Errorf("unreadable lower bound, Match(3.8.0) = %s; want not-affected", v)
	}
	if v, _ := Match(bad, traefik, "3.7.10"); v != AffectedUnknown {
		t.Errorf("unreadable lower bound, Match(3.7.10) = %s; want unknown", v)
	}
}

func TestVerdictString(t *testing.T) {
	for v, want := range map[Verdict]string{NotAffected: "not-affected", AffectedYes: "affected", AffectedUnknown: "unknown"} {
		if got := v.String(); got != want {
			t.Errorf("%d.String() = %q, want %q", v, got, want)
		}
	}
}

func TestParseSeverity(t *testing.T) {
	tests := map[string]Severity{
		"low": SeverityLow, "LOW": SeverityLow,
		"medium": SeverityMedium, "Moderate": SeverityMedium, "M": SeverityMedium,
		"high": SeverityHigh, "important": SeverityHigh, "h": SeverityHigh,
		"CRITICAL": SeverityCritical, "c": SeverityCritical,
		"": SeverityNone, "unknown": SeverityNone, "l": SeverityNone,
	}
	for in, want := range tests {
		if got := ParseSeverity(in); got != want {
			t.Errorf("ParseSeverity(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestSeverityFromScore(t *testing.T) {
	tests := []struct {
		score float64
		want  Severity
	}{
		{10, SeverityCritical}, {9, SeverityCritical}, {8.9, SeverityHigh}, {7, SeverityHigh},
		{6.9, SeverityMedium}, {4, SeverityMedium}, {3.9, SeverityLow}, {0.1, SeverityLow}, {0, SeverityNone},
	}
	for _, tt := range tests {
		if got := SeverityFromScore(tt.score); got != tt.want {
			t.Errorf("SeverityFromScore(%v) = %s, want %s", tt.score, got, tt.want)
		}
	}
	if SeverityNone.String() != "none" || Severity(99).String() != "none" {
		t.Error("unknown severity must print none")
	}
}

func TestClientGet(t *testing.T) {
	var gotUA, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotToken = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, "hello")
	}))
	defer srv.Close()

	c := NewClient(nil)
	body, err := c.Get(context.Background(), srv.URL, 5, "Authorization", "Bearer x")
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "hello" {
		t.Errorf("body = %q", body)
	}
	if !strings.HasPrefix(gotUA, "radar/") || !strings.HasSuffix(gotUA, " (+https://github.com/trick77/radar)") {
		t.Errorf("User-Agent = %q", gotUA)
	}
	if gotToken != "Bearer x" {
		t.Errorf("Authorization = %q", gotToken)
	}

	if _, err := c.Get(context.Background(), srv.URL, 4); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("over cap: err = %v", err)
	}
	if _, err := c.Get(context.Background(), srv.URL, 5, "odd"); err == nil {
		t.Error("odd header pairs: want error")
	}
}

func TestClientGetWithHeaderReturnsResponseHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("fail") != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Link", `<https://x/next>; rel="next"`)
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	c := NewClient(nil)
	body, h, err := c.GetWithHeader(context.Background(), srv.URL, 10)
	if err != nil || string(body) != "ok" || h.Get("Link") != `<https://x/next>; rel="next"` {
		t.Errorf("body %q, header %v, err %v", body, h, err)
	}
	if _, h, err := c.GetWithHeader(context.Background(), srv.URL+"?fail=1", 10); err == nil || h != nil {
		t.Errorf("404: header %v, err %v", h, err)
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
	if !errors.As(err, &se) {
		t.Fatalf("err = %v, want *StatusError", err)
	}
	if se.Code != http.StatusTooManyRequests || se.RetryAfter != 7*time.Second {
		t.Errorf("StatusError = %+v", se)
	}
	if !RateLimited(err) {
		t.Error("429 must be rate limited")
	}
	msg := err.Error()
	if strings.Contains(msg, "secret") || strings.Contains(msg, "?") || strings.Contains(msg, "frag") {
		t.Errorf("error leaks query: %q", msg)
	}
	if !strings.Contains(msg, srv.URL+"/v1/x") || !strings.Contains(msg, "429") {
		t.Errorf("error = %q", msg)
	}
}

func TestRateLimited(t *testing.T) {
	for code, want := range map[int]bool{403: true, 429: true, 503: true, 404: false, 500: false} {
		if got := RateLimited(&StatusError{Code: code}); got != want {
			t.Errorf("RateLimited(%d) = %v", code, got)
		}
	}
	if RateLimited(errors.New("x")) {
		t.Error("plain error is not rate limited")
	}
}

func TestRetryAfter(t *testing.T) {
	for in, want := range map[string]time.Duration{"": 0, "3": 3 * time.Second, "-1": 0, "Wed, 21 Oct 2015 07:28:00 GMT": 0} {
		if got := retryAfter(in); got != want {
			t.Errorf("retryAfter(%q) = %v", in, got)
		}
	}
}

func TestClientPostJSON(t *testing.T) {
	var got map[string]string
	var ct string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		ct = r.Header.Get("Content-Type")
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()

	c := NewClient(&http.Client{})
	body, err := c.PostJSON(context.Background(), srv.URL, map[string]string{"q": "v"}, 1<<10)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != `{"ok":true}` || got["q"] != "v" || ct != "application/json" {
		t.Errorf("body = %q, sent = %v, content-type = %q", body, got, ct)
	}
	if _, err := c.PostJSON(context.Background(), srv.URL, func() {}, 1<<10); err == nil {
		t.Error("unencodable body: want error")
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
	_, err = NewClient(nil).Get(context.Background(), "http://h/\x7f?token=secret", 1<<10)
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("bad url: err = %v", err)
	}
}

func TestNewClientTimeout(t *testing.T) {
	if got := NewClient(nil).hc.Timeout; got != 30*time.Second {
		t.Errorf("timeout = %v", got)
	}
	hc := &http.Client{Timeout: time.Second}
	c := NewClient(hc)
	if c.hc.Timeout != time.Second || c.hc == hc {
		t.Error("given client must be copied with its own timeout")
	}
}

func TestRedact(t *testing.T) {
	for in, want := range map[string]string{
		"https://u:p@h.example/a/b?k=v#f": "https://h.example/a/b",
		"http://h/\x7f?token=secret":      "http://h/\x7f",
		"%zz@host/x?y":                    "host/x",
	} {
		if got := redact(in); got != want {
			t.Errorf("redact(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCVSS3ScoreKnownVectors(t *testing.T) {
	for vec, want := range map[string]float64{
		"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":          9.8,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H": 8.1,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H":          7.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10,
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:L/I:N/A:N": 4.1,
		"AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N/E:P":      0,
	} {
		if got, ok := CVSS3Score(vec); !ok || got != want {
			t.Errorf("CVSS3Score(%s) = %v, %v; want %v", vec, got, ok, want)
		}
	}
	for _, bad := range []string{"", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:X",
		"AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/junk"} {
		if got, ok := CVSS3Score(bad); ok {
			t.Errorf("CVSS3Score(%q) = %v, want not ok", bad, got)
		}
	}
}
