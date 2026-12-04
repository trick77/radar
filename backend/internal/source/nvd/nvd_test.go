package nvd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/vercmp"
)

const jdkCPE = "cpe:2.3:a:oracle:jdk"

var temurin25 = source.PackageRef{Ecosystem: "JDK", Name: "temurin-25"}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type recorder struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (r *recorder) add(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs = append(r.reqs, req)
}

func serve(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) (*httptest.Server, *recorder) {
	t.Helper()
	rec := &recorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.add(r)
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, rec
}

func TestCVEJava4Shell(t *testing.T) {
	body := fixture(t, "nvd-java4shell.json")
	srv, rec := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rest/json/cves/2.0" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	})
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL, APIKey: "k-123"}
	a, ok, err := c.CVE(context.Background(), "CVE-2026-114938", jdkCPE, temurin25)
	if err != nil || !ok {
		t.Fatalf("CVE: ok=%v err=%v", ok, err)
	}
	r := rec.reqs[0]
	if got := r.URL.Query().Get("cveId"); got != "CVE-2026-114938" {
		t.Errorf("cveId = %q", got)
	}
	if got := r.Header.Get("apiKey"); got != "k-123" {
		t.Errorf("apiKey header = %q", got)
	}
	if a.Source != "nvd" || a.ID != "CVE-2026-114938" || a.URL != "https://nvd.nist.gov/vuln/detail/CVE-2026-114938" {
		t.Errorf("identity = %q %q %q", a.Source, a.ID, a.URL)
	}
	if a.CVSSScore != 8.1 || a.Severity != source.SeverityHigh || !strings.HasPrefix(a.CVSSVector, "CVSS:3.1/") {
		t.Errorf("cvss = %v %v %q", a.CVSSScore, a.Severity, a.CVSSVector)
	}
	if len(a.CWEs) != 1 || a.CWEs[0] != "CWE-122" {
		t.Errorf("CWEs = %v", a.CWEs)
	}
	if want := time.Date(2026, 11, 17, 22, 18, 23, 777e6, time.UTC); !a.Published.Equal(want) {
		t.Errorf("Published = %v", a.Published)
	}
	if want := time.Date(2026, 12, 1, 12, 17, 28, 257e6, time.UTC); !a.Modified.Equal(want) {
		t.Errorf("Modified = %v", a.Modified)
	}
	if a.Summary == "" || a.Withdrawn || len(a.Raw) == 0 {
		t.Errorf("summary %q withdrawn %v raw %d", a.Summary, a.Withdrawn, len(a.Raw))
	}
	if len(a.Affected) != 1 {
		t.Fatalf("Affected = %+v", a.Affected)
	}
	aff := a.Affected[0]
	if len(aff.Ranges) != 0 {
		t.Errorf("Ranges = %v", aff.Ranges)
	}
	// The other Java lines (1.8.0, 17, 21, 27) belong to other majors and are dropped.
	want := []string{"25.0.5.0.3"}
	if strings.Join(aff.Versions, " ") != strings.Join(want, " ") {
		t.Errorf("Versions = %v", aff.Versions)
	}
	if v, _ := source.Match(a, temurin25, "25.0.5.0.3"); v != source.AffectedYes {
		t.Errorf("25.0.5.0.3 = %v", v)
	}
	if v, _ := source.Match(a, temurin25, "25.0.6"); v != source.NotAffected {
		t.Errorf("25.0.6 = %v", v)
	}
}

func TestCVERangesFromOpenJDKCPE(t *testing.T) {
	body := fixture(t, "nvd-java4shell.json")
	srv, _ := serve(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}
	a, ok, err := c.CVE(context.Background(), "CVE-2026-114938", "cpe:2.3:a:oracle:openjdk", temurin25)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	rs := a.Affected[0].Ranges
	if len(rs) != 1 || rs[0] != (vercmp.Range{Introduced: "25", LastAffected: "25.0.5.0.3"}) {
		t.Fatalf("Ranges = %v", rs)
	}
	if v, _ := source.Match(a, temurin25, "25.0.5"); v != source.AffectedYes {
		t.Errorf("25.0.5 = %v", v)
	}
}

// CVE-2026-114938 lists 21.0.13.0.3 next to 25.0.5.0.3: each Temurin line keeps only its own version.
func TestCVEOtherMajor(t *testing.T) {
	body := fixture(t, "nvd-java4shell.json")
	srv, _ := serve(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}
	temurin21 := source.PackageRef{Ecosystem: "JDK", Name: "temurin-21"}
	a, ok, err := c.CVE(context.Background(), "CVE-2026-114938", jdkCPE, temurin21)
	if err != nil || !ok || strings.Join(a.Affected[0].Versions, " ") != "21.0.13.0.3" {
		t.Fatalf("temurin-21: ok=%v err=%v affected=%+v", ok, err, a.Affected)
	}
	if v, _ := source.Match(a, temurin25, "25.0.5.0.3"); v != source.NotAffected {
		t.Errorf("temurin-21 record judged on temurin-25 = %v", v)
	}
	temurin11 := source.PackageRef{Ecosystem: "JDK", Name: "temurin-11"}
	if _, ok, err := c.CVE(context.Background(), "CVE-2026-114938", jdkCPE, temurin11); err != nil || ok {
		t.Errorf("temurin-11: ok=%v err=%v", ok, err)
	}
}

// CVE-2012-1723 names only old Java lines (1.4.2_37 does not parse, 1.5.0-1.7.0 are other majors): no advisory at
// all for Java 25, instead of an "unknown" one.
func TestOldJavaNotReturned(t *testing.T) {
	body := `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2012-1723","vulnStatus":"Modified",
		"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":10.0,"baseSeverity":"CRITICAL"}}]},
		"configurations":[{"nodes":[{"cpeMatch":[
			{"vulnerable":true,"criteria":"cpe:2.3:a:oracle:jdk:*:*:*:*:*:*:*:*","versionEndIncluding":"1.4.2_37"},
			{"vulnerable":true,"criteria":"cpe:2.3:a:oracle:jdk:1.5.0:*:*:*:*:*:*:*"},
			{"vulnerable":true,"criteria":"cpe:2.3:a:oracle:jdk:1.6.0:*:*:*:*:*:*:*"},
			{"vulnerable":true,"criteria":"cpe:2.3:a:oracle:jdk:1.7.0:*:*:*:*:*:*:*"}]}]}]}}]}`
	srv, _ := serve(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}
	from := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	advs, err := c.Modified(context.Background(), jdkCPE, temurin25, from, from.Add(24*time.Hour))
	if err != nil || len(advs) != 0 {
		t.Errorf("advisories = %+v, err %v", advs, err)
	}
	if _, ok, err := c.CVE(context.Background(), "CVE-2012-1723", jdkCPE, temurin25); err != nil || ok {
		t.Errorf("CVE: ok=%v err=%v", ok, err)
	}
}

func TestNarrow(t *testing.T) {
	in := source.Affected{Package: temurin25,
		Ranges: []vercmp.Range{
			{Introduced: "25", Fixed: "25.0.6"},
			{Introduced: "0", Fixed: "25.0.2"},
			{LastAffected: "21.0.4"},
			{Introduced: "25", Fixed: "25.0.x"},
			{Introduced: "0"},
		},
		Versions: []string{"25.0.1", "1.8.0_402", "17.0.1"},
	}
	out := narrow(in)
	want := []vercmp.Range{{Introduced: "25", Fixed: "25.0.6"}, {Introduced: "0", Fixed: "25.0.2"}, {Introduced: "0"}}
	if len(out.Ranges) != len(want) || out.Ranges[0] != want[0] || out.Ranges[1] != want[1] || out.Ranges[2] != want[2] {
		t.Errorf("ranges = %v", out.Ranges)
	}
	if strings.Join(out.Versions, ",") != "25.0.1" {
		t.Errorf("versions = %v", out.Versions)
	}
	if o := narrow(source.Affected{Package: source.PackageRef{Ecosystem: "nope"}, Versions: []string{"1"}}); len(o.Versions) != 0 {
		t.Errorf("unknown ecosystem kept %v", o.Versions)
	}
	php := source.PackageRef{Ecosystem: "PHP", Name: "php"}
	if o := narrow(source.Affected{Package: php, Versions: []string{"8.3.1", "7.4.0"}}); len(o.Versions) != 2 {
		t.Errorf("php versions = %v", o.Versions)
	}
}

func TestCVEUnknown(t *testing.T) {
	srv, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cveId") == "CVE-1999-0404" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
	})
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}
	for _, id := range []string{"CVE-1999-0001", "CVE-1999-0404"} {
		_, ok, err := c.CVE(context.Background(), id, jdkCPE, temurin25)
		if err != nil || ok {
			t.Errorf("%s: ok=%v err=%v", id, ok, err)
		}
	}
}

func TestModifiedPagingAndRanges(t *testing.T) {
	body := fixture(t, "nvd-php-cpe.json")
	srv, rec := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("startIndex") == "0" {
			_, _ = w.Write(body)
			return
		}
		_, _ = w.Write([]byte(`{"totalResults":21,"vulnerabilities":[]}`))
	})
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL + "/"}
	php := source.PackageRef{Ecosystem: "PHP", Name: "php"}
	from := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	advs, err := c.Modified(context.Background(), "cpe:2.3:a:php:php", php, from, to)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.reqs) != 2 {
		t.Fatalf("requests = %d, want 2", len(rec.reqs))
	}
	q := rec.reqs[0].URL.Query()
	if q.Get("virtualMatchString") != "cpe:2.3:a:php:php" || q.Get("resultsPerPage") != "2000" ||
		q.Get("lastModStartDate") != "2026-10-01T00:00:00.000Z" || q.Get("lastModEndDate") != "2026-12-03T00:00:00.000Z" {
		t.Errorf("query = %v", q)
	}
	if rec.reqs[0].Header.Get("apiKey") != "" {
		t.Error("apiKey header sent without key")
	}
	if rec.reqs[1].URL.Query().Get("startIndex") != "5" {
		t.Errorf("second page startIndex = %q", rec.reqs[1].URL.Query().Get("startIndex"))
	}
	if len(advs) != 5 {
		t.Fatalf("advisories = %d", len(advs))
	}
	var a source.Advisory
	for _, x := range advs {
		if x.ID == "CVE-2025-14177" {
			a = x
		}
	}
	// V40 6.3 vs V31: the highest base score wins.
	if a.CVSSScore < 6.3 {
		t.Errorf("CVSSScore = %v", a.CVSSScore)
	}
	aff := a.Affected[0]
	if len(aff.Ranges) != 4 || len(aff.Versions) != 1 || aff.Versions[0] != "8.5.0" {
		t.Fatalf("Affected = %+v", aff)
	}
	cases := map[string]source.Verdict{"8.3.28": source.AffectedYes, "8.3.29": source.NotAffected, "8.5.0": source.AffectedYes, "8.5.1": source.NotAffected}
	for ver, want := range cases {
		if v, _ := source.Match(a, php, ver); v != want {
			t.Errorf("%s = %v, want %v", ver, v, want)
		}
	}
	// CVE-2024-3566 lists a non-vulnerable windows cpe; only php ranges are kept.
	for _, x := range advs {
		if x.ID == "CVE-2024-3566" && len(x.Affected[0].Ranges) != 3 {
			t.Errorf("CVE-2024-3566 ranges = %v", x.Affected[0].Ranges)
		}
	}
}

func TestModifiedWindows(t *testing.T) {
	body := fixture(t, "nvd-java4shell.json")
	srv, rec := serve(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	advs, err := c.Modified(context.Background(), jdkCPE, temurin25, from, to)
	if err != nil {
		t.Fatal(err)
	}
	if len(advs) != 1 {
		t.Errorf("advisories = %d, want 1 (deduplicated)", len(advs))
	}
	want := [][2]string{
		{"2026-01-01T00:00:00.000Z", "2026-05-01T00:00:00.000Z"},
		{"2026-05-01T00:00:00.000Z", "2026-08-29T00:00:00.000Z"},
		{"2026-08-29T00:00:00.000Z", "2026-12-01T00:00:00.000Z"},
	}
	if len(rec.reqs) != len(want) {
		t.Fatalf("requests = %d, want %d", len(rec.reqs), len(want))
	}
	for i, w := range want {
		q := rec.reqs[i].URL.Query()
		if q.Get("lastModStartDate") != w[0] || q.Get("lastModEndDate") != w[1] {
			t.Errorf("window %d = %s..%s", i, q.Get("lastModStartDate"), q.Get("lastModEndDate"))
		}
	}
	if _, err := c.Modified(context.Background(), jdkCPE, temurin25, to, from); err == nil {
		t.Error("reversed window: no error")
	}
}

func TestErrorsHideKey(t *testing.T) {
	srv, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("cveId") {
		case "CVE-2000-0001":
			w.WriteHeader(http.StatusInternalServerError)
		case "CVE-2000-0002":
			_, _ = w.Write([]byte(`{"totalResults":1,"vulnerabilities":[{"cve":{"id":5}}]}`))
		case "CVE-2000-0003":
			_, _ = w.Write([]byte(`{"totalResults":1,"vulnerabilities":[{"cve":{}}]}`))
		default:
			_, _ = w.Write([]byte(`not json`))
		}
	})
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL, APIKey: "s3cr3t-key"}
	for _, id := range []string{"CVE-2000-0001", "CVE-2000-0002", "CVE-2000-0003", "CVE-2000-0004"} {
		_, ok, err := c.CVE(context.Background(), id, jdkCPE, temurin25)
		if err == nil || ok {
			t.Errorf("%s: ok=%v err=%v", id, ok, err)
			continue
		}
		if strings.Contains(err.Error(), "s3cr3t-key") {
			t.Errorf("%s: error leaks key: %v", id, err)
		}
	}
	if _, err := c.Modified(context.Background(), jdkCPE, temurin25, time.Now(), time.Now()); err == nil {
		t.Error("Modified on bad body: no error")
	}
}

func TestConvertEdges(t *testing.T) {
	raw := []byte(`{"id":"CVE-2000-1","published":"2000-01-01T00:00:00Z","lastModified":"junk","vulnStatus":"Rejected",
		"metrics":{"cvssMetricV30":[{"cvssData":{"baseScore":5.0}}]},
		"weaknesses":[{"description":[{"lang":"en","value":"NVD-CWE-noinfo"},{"lang":"en","value":"CWE-1"},{"lang":"en","value":"CWE-1"}]}],
		"configurations":[{"nodes":[{"cpeMatch":[
			{"vulnerable":true,"criteria":"cpe:2.3:a:x:y:-:*:*:*:*:*:*:*"},
			{"vulnerable":true,"criteria":"cpe:2.3:a:x:y:1.0:*:*:*:*:*:*:*"},
			{"vulnerable":true,"criteria":"cpe:2.3:a:x:y:1.0:*:*:*:*:*:*:*"},
			{"vulnerable":true,"criteria":"cpe:2.3:a:x:yz:2.0:*:*:*:*:*:*:*"}]}]}]}`)
	pkg := source.PackageRef{Ecosystem: "PHP", Name: "y"}
	a, err := convert(raw, "cpe:2.3:a:x:y", pkg)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Withdrawn || a.Severity != source.SeverityMedium || !a.Modified.IsZero() || a.Published.IsZero() {
		t.Errorf("a = %+v", a)
	}
	if len(a.CWEs) != 1 || len(a.Affected) != 1 || strings.Join(a.Affected[0].Versions, ",") != "1.0" {
		t.Errorf("CWEs %v Affected %+v", a.CWEs, a.Affected)
	}
	if a, _ := convert(raw, "cpe:2.3:a:other:thing", pkg); len(a.Affected) != 0 {
		t.Errorf("foreign cpe Affected = %+v", a.Affected)
	}
	// Not analysed yet: no Affected entry, so never an "unknown" verdict.
	a, _ = convert([]byte(`{"id":"CVE-2000-2"}`), "cpe:2.3:a:x:y", pkg)
	if len(a.Affected) != 0 {
		t.Errorf("unanalysed Affected = %+v", a.Affected)
	}
	if v, _ := source.Match(a, pkg, "1.0"); v != source.NotAffected {
		t.Errorf("unanalysed verdict = %v", v)
	}
}

func TestVersionStartExcludingIsAnExclusiveLowerBound(t *testing.T) {
	raw := []byte(`{"id":"CVE-2000-3","configurations":[{"nodes":[{"cpeMatch":[
		{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
			"versionStartExcluding":"8.3.10","versionEndExcluding":"8.3.14"}]}]}]}`)
	pkg := source.PackageRef{Ecosystem: "PHP", Name: "php"}
	a, err := convert(raw, "cpe:2.3:a:php:php", pkg)
	if err != nil {
		t.Fatal(err)
	}
	want := vercmp.Range{Introduced: "8.3.10", IntroducedExclusive: true, Fixed: "8.3.14"}
	if len(a.Affected) != 1 || len(a.Affected[0].Ranges) != 1 || a.Affected[0].Ranges[0] != want {
		t.Fatalf("Affected = %+v", a.Affected)
	}
	for ver, want := range map[string]source.Verdict{"8.3.10": source.NotAffected, "8.3.11": source.AffectedYes,
		"8.2.5": source.NotAffected, "8.3.14": source.NotAffected} {
		if v, _ := source.Match(a, pkg, ver); v != want {
			t.Errorf("%s = %v, want %v", ver, v, want)
		}
	}

	// A match with only the exclusive start is kept: every later version is affected.
	only := []byte(`{"id":"CVE-2000-4","configurations":[{"nodes":[{"cpeMatch":[
		{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartExcluding":"8.3.10"}]}]}]}`)
	if a, err = convert(only, "cpe:2.3:a:php:php", pkg); err != nil {
		t.Fatal(err)
	}
	if v, _ := source.Match(a, pkg, "8.3.11"); v != source.AffectedYes {
		t.Errorf("start-only 8.3.11 = %v, Affected %+v", v, a.Affected)
	}
	if v, _ := source.Match(a, pkg, "8.3.10"); v != source.NotAffected {
		t.Errorf("start-only 8.3.10 = %v", v)
	}
}

// All asks for every CVE of a CPE: no lastMod window, every page, each one paced.
func TestAll(t *testing.T) {
	body := fixture(t, "nvd-php-cpe.json")
	srv, rec := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("startIndex") == "0" {
			_, _ = w.Write(body)
			return
		}
		_, _ = w.Write([]byte(`{"totalResults":21,"vulnerabilities":[]}`))
	})
	waits := 0
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL,
		Wait: func(context.Context) error { waits++; return nil }}
	advs, err := c.All(context.Background(), "cpe:2.3:a:php:php", source.PackageRef{Ecosystem: "PHP", Name: "php"})
	if err != nil {
		t.Fatal(err)
	}
	if len(advs) == 0 || len(rec.reqs) != 2 || waits != 2 {
		t.Fatalf("advisories = %d, requests = %d, waits = %d", len(advs), len(rec.reqs), waits)
	}
	q := rec.reqs[0].URL.Query()
	if q.Get("virtualMatchString") != "cpe:2.3:a:php:php" || q.Has("lastModStartDate") || q.Has("lastModEndDate") {
		t.Errorf("query = %v", q)
	}
}
