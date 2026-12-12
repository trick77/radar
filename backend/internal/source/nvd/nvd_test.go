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

var (
	temurin25 = source.PackageRef{Ecosystem: "JDK", Name: "temurin-25"}
	php       = source.PackageRef{Ecosystem: "PHP", Name: "php"}
	ctx       = context.Background()
)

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

func serve(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) (*httptest.Server, *recorder) {
	t.Helper()
	rec := &recorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.reqs = append(rec.reqs, r)
		rec.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, rec
}

func verdicts(t *testing.T, a source.Advisory, pkg source.PackageRef, want map[string]source.Verdict) {
	t.Helper()
	for ver, w := range want {
		if v, _ := source.Match(a, pkg, ver); v != w {
			t.Errorf("%s %s = %v, want %v", a.ID, ver, v, w)
		}
	}
}

func TestCVEJava4Shell(t *testing.T) {
	body := fixture(t, "nvd-java4shell.json")
	srv, rec := serve(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL, APIKey: "k-123"}
	a, ok, err := c.CVE(ctx, "CVE-2026-114938", jdkCPE, temurin25)
	if err != nil || !ok {
		t.Fatalf("CVE: ok=%v err=%v", ok, err)
	}
	if r := rec.reqs[0]; r.URL.Query().Get("cveId") != "CVE-2026-114938" || r.Header.Get("apiKey") != "k-123" {
		t.Errorf("request = %v %v", r.URL, r.Header)
	}
	if a.Source != "nvd" || a.ID != "CVE-2026-114938" || a.CVSSScore != 8.1 || a.Severity != source.SeverityHigh {
		t.Errorf("advisory = %q %q %v %v", a.Source, a.ID, a.CVSSScore, a.Severity)
	}
	// The other Java lines (1.8.0, 17, 21, 27) belong to other majors and are dropped.
	if len(a.Affected) != 1 || strings.Join(a.Affected[0].Versions, " ") != "25.0.5.0.3" {
		t.Fatalf("Affected = %+v", a.Affected)
	}
	verdicts(t, a, temurin25, map[string]source.Verdict{"25.0.5.0.3": source.AffectedYes, "25.0.6": source.NotAffected})

	// The openjdk CPE carries a range instead of single versions.
	a, ok, err = c.CVE(ctx, "CVE-2026-114938", "cpe:2.3:a:oracle:openjdk", temurin25)
	if rs := a.Affected[0].Ranges; err != nil || !ok || len(rs) != 1 || rs[0] != (vercmp.Range{Introduced: "25", LastAffected: "25.0.5.0.3"}) {
		t.Fatalf("openjdk: ok=%v err=%v affected=%+v", ok, err, a.Affected)
	}

	// Each Temurin line keeps only its own version; a line the CVE does not name gets no advisory.
	temurin21 := source.PackageRef{Ecosystem: "JDK", Name: "temurin-21"}
	a, ok, err = c.CVE(ctx, "CVE-2026-114938", jdkCPE, temurin21)
	if err != nil || !ok || strings.Join(a.Affected[0].Versions, " ") != "21.0.13.0.3" {
		t.Fatalf("temurin-21: ok=%v err=%v affected=%+v", ok, err, a.Affected)
	}
	if _, ok, err := c.CVE(ctx, "CVE-2026-114938", jdkCPE, source.PackageRef{Ecosystem: "JDK", Name: "temurin-11"}); err != nil || ok {
		t.Errorf("temurin-11: ok=%v err=%v", ok, err)
	}
}

// CVE-2012-1723 names only old Java lines: no advisory at all for Java 25, instead of an "unknown" one.
func TestOldJavaNotReturned(t *testing.T) {
	body := `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2012-1723","vulnStatus":"Modified",
		"configurations":[{"nodes":[{"cpeMatch":[
			{"vulnerable":true,"criteria":"cpe:2.3:a:oracle:jdk:*:*:*:*:*:*:*:*","versionEndIncluding":"1.4.2_37"},
			{"vulnerable":true,"criteria":"cpe:2.3:a:oracle:jdk:1.7.0:*:*:*:*:*:*:*"}]}]}]}}]}`
	srv, _ := serve(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}
	from := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	advs, err := c.Modified(ctx, jdkCPE, temurin25, from, from.Add(24*time.Hour))
	if err != nil || len(advs) != 0 {
		t.Errorf("advisories = %+v, err %v", advs, err)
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
	from := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	advs, err := c.Modified(ctx, "cpe:2.3:a:php:php", php, from, from.Add(30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.reqs) != 2 || rec.reqs[1].URL.Query().Get("startIndex") != "5" || len(advs) != 5 {
		t.Fatalf("requests = %d, advisories = %d", len(rec.reqs), len(advs))
	}
	if q := rec.reqs[0].URL.Query(); q.Get("virtualMatchString") != "cpe:2.3:a:php:php" || q.Get("lastModStartDate") != "2026-10-01T00:00:00.000Z" {
		t.Errorf("query = %v", q)
	}
	for _, a := range advs {
		switch a.ID {
		case "CVE-2025-14177":
			// V40 6.3 vs V31: the highest base score wins.
			if a.CVSSScore < 6.3 {
				t.Errorf("CVSSScore = %v", a.CVSSScore)
			}
			verdicts(t, a, php, map[string]source.Verdict{"8.3.28": source.AffectedYes, "8.3.29": source.NotAffected,
				"8.5.0": source.AffectedYes, "8.5.1": source.NotAffected})
		case "CVE-2024-3566":
			// It lists a non-vulnerable windows cpe; only php ranges are kept.
			if len(a.Affected[0].Ranges) != 3 {
				t.Errorf("CVE-2024-3566 ranges = %v", a.Affected[0].Ranges)
			}
		}
	}
}

// NVD caps a lastMod window at 120 days: a longer span goes out as several windows, deduplicated.
func TestModifiedWindows(t *testing.T) {
	body := fixture(t, "nvd-java4shell.json")
	srv, rec := serve(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	advs, err := c.Modified(ctx, jdkCPE, temurin25, from, to)
	if err != nil || len(advs) != 1 || len(rec.reqs) != 3 {
		t.Fatalf("advisories = %d, requests = %d, err %v", len(advs), len(rec.reqs), err)
	}
	if q := rec.reqs[2].URL.Query(); q.Get("lastModEndDate") != "2026-12-01T00:00:00.000Z" {
		t.Errorf("last window ends %s", q.Get("lastModEndDate"))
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
	advs, err := c.All(ctx, "cpe:2.3:a:php:php", php)
	if err != nil || len(advs) == 0 || len(rec.reqs) != 2 || waits != 2 {
		t.Fatalf("advisories = %d, requests = %d, waits = %d, err %v", len(advs), len(rec.reqs), waits, err)
	}
	if q := rec.reqs[0].URL.Query(); q.Has("lastModStartDate") {
		t.Errorf("query = %v", q)
	}
}

func TestErrorsHideKey(t *testing.T) {
	srv, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("cveId") {
		case "CVE-1999-0404":
			http.NotFound(w, r)
		case "CVE-2000-0001":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			_, _ = w.Write([]byte(`not json`))
		}
	})
	c := Client{HTTP: source.NewClient(nil), BaseURL: srv.URL, APIKey: "s3cr3t-key"}
	if _, ok, err := c.CVE(ctx, "CVE-1999-0404", jdkCPE, temurin25); err != nil || ok {
		t.Errorf("404: ok=%v err=%v", ok, err)
	}
	for _, id := range []string{"CVE-2000-0001", "CVE-2000-0002"} {
		_, ok, err := c.CVE(ctx, id, jdkCPE, temurin25)
		if err == nil || ok || strings.Contains(err.Error(), "s3cr3t-key") {
			t.Errorf("%s: ok=%v err=%v", id, ok, err)
		}
	}
}

func TestConvertEdges(t *testing.T) {
	pkg := source.PackageRef{Ecosystem: "PHP", Name: "y"}
	raw := []byte(`{"id":"CVE-2000-1","vulnStatus":"Rejected","configurations":[{"nodes":[{"cpeMatch":[
		{"vulnerable":true,"criteria":"cpe:2.3:a:x:y:1.0:*:*:*:*:*:*:*"},
		{"vulnerable":true,"criteria":"cpe:2.3:a:x:yz:2.0:*:*:*:*:*:*:*"}]}]}]}`)
	a, err := convert(raw, "cpe:2.3:a:x:y", pkg)
	if err != nil || !a.Withdrawn || len(a.Affected) != 1 || strings.Join(a.Affected[0].Versions, ",") != "1.0" {
		t.Errorf("a = %+v, err %v", a, err)
	}
	// Not analysed yet: no Affected entry, so never an "unknown" verdict.
	a, _ = convert([]byte(`{"id":"CVE-2000-2"}`), "cpe:2.3:a:x:y", pkg)
	if v, _ := source.Match(a, pkg, "1.0"); len(a.Affected) != 0 || v != source.NotAffected {
		t.Errorf("unanalysed Affected = %+v, verdict %v", a.Affected, v)
	}

	ex := []byte(`{"id":"CVE-2000-3","configurations":[{"nodes":[{"cpeMatch":[
		{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
			"versionStartExcluding":"8.3.10","versionEndExcluding":"8.3.14"}]}]}]}`)
	if a, err = convert(ex, "cpe:2.3:a:php:php", php); err != nil {
		t.Fatal(err)
	}
	verdicts(t, a, php, map[string]source.Verdict{"8.3.10": source.NotAffected, "8.3.11": source.AffectedYes, "8.3.14": source.NotAffected})
}
