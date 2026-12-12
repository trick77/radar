package signal

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func feeds(t *testing.T, h http.HandlerFunc) Feeds {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return Feeds{
		HTTP:      source.NewClient(nil),
		KEVURL:    srv.URL + "/kev.json",
		EPSSURL:   srv.URL + "/epss",
		NucleiURL: srv.URL + "/cves.json",
		RedHatURL: srv.URL + "/redhat/",
	}
}

func TestFeedsFromFixtures(t *testing.T) {
	kev, epss, nuclei, rh := fixture(t, "kev.json"), fixture(t, "epss.json"), fixture(t, "nuclei-cves.json"), fixture(t, "redhat-java4shell.json")
	f := feeds(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev.json":
			_, _ = w.Write(kev)
		case "/epss":
			_, _ = w.Write(epss)
		case "/cves.json":
			_, _ = w.Write(append([]byte("not json\n\n"), nuclei...))
		case "/redhat/CVE-2026-114938.json":
			_, _ = w.Write(rh)
		default:
			http.NotFound(w, r)
		}
	})
	ctx := context.Background()

	k, err := f.KEV(ctx)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := k["CVE-2026-42208"]
	if !ok || !e.Added.Equal(time.Date(2026, 5, 8, 0, 0, 0, 0, time.UTC)) || !e.Due.Equal(time.Date(2026, 5, 11, 0, 0, 0, 0, time.UTC)) || e.Ransomware {
		t.Errorf("KEV CVE-2026-42208 = %+v %v", e, ok)
	}
	if !k["CVE-2021-44228"].Ransomware || len(k) != 3 {
		t.Errorf("KEV = %d entries, log4shell %+v", len(k), k["CVE-2021-44228"])
	}

	s, err := f.EPSS(ctx, []string{"CVE-2026-42208", "cve-2026-114938", "CVE-2026-42208"})
	if err != nil {
		t.Fatal(err)
	}
	if s["CVE-2026-42208"].Score != 0.8942 || s["CVE-2026-114938"].Score != 0.72539 || s["CVE-2026-42208"].Percentile != 0.99785 {
		t.Errorf("EPSS = %+v", s)
	}

	n, err := f.Nuclei(ctx)
	if err != nil || n["CVE-2026-42208"] != "http/cves/2026/CVE-2026-42208.yaml" || len(n) != 4 {
		t.Errorf("nuclei = %v, %v", n, err)
	}

	r, ok, err := f.RedHat(ctx, "CVE-2026-114938")
	if err != nil || !ok || r.Severity != source.SeverityCritical || r.Score != 9.8 {
		t.Fatalf("RedHat = %+v, ok=%v err=%v", r, ok, err)
	}
	if _, ok, err := f.RedHat(ctx, "CVE-2026-1"); ok || err != nil {
		t.Errorf("RedHat 404: ok=%v err=%v", ok, err)
	}
}

func TestRedHatShapes(t *testing.T) {
	// Red Hat sometimes answers with the document wrapped in a JSON string.
	wrapped := `  "{\n  \"threat_severity\" : \"Critical\",\n  \"cvss3\" : {\n` +
		`    \"cvss3_base_score\" : \"8.1\",\n` +
		`    \"cvss3_scoring_vector\" : \"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H\"\n  }\n}"`
	f := feeds(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redhat/CVE-2026-129496.json":
			_, _ = w.Write([]byte(wrapped))
		case "/redhat/CVE-2026-3.json":
			_, _ = w.Write([]byte(`{"threat_severity":"Moderate"}`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	ctx := context.Background()
	if r, ok, err := f.RedHat(ctx, "CVE-2026-129496"); err != nil || !ok || r.Severity != source.SeverityCritical || r.Score != 8.1 {
		t.Errorf("double-encoded = %+v %v %v", r, ok, err)
	}
	if r, ok, err := f.RedHat(ctx, "cve-2026-3"); err != nil || !ok || r.Severity != source.SeverityMedium || r.Score != 0 {
		t.Errorf("without cvss3: %+v %v %v", r, ok, err)
	}
	for _, id := range []string{"CVE-2026-4", "CVE-2026-1/../x"} {
		if _, ok, err := f.RedHat(ctx, id); err == nil || ok {
			t.Errorf("RedHat %s: ok=%v err=%v", id, ok, err)
		}
	}
}

func TestEPSSBatching(t *testing.T) {
	var mu sync.Mutex
	var sizes []int
	f := feeds(t, func(w http.ResponseWriter, r *http.Request) {
		ids := strings.Split(r.URL.Query().Get("cve"), ",")
		mu.Lock()
		sizes = append(sizes, len(ids))
		mu.Unlock()
		var rows []string
		for _, id := range ids {
			rows = append(rows, fmt.Sprintf(`{"cve":%q,"epss":"0.5","percentile":"0.9","date":"2026-12-03"}`, id))
		}
		_, _ = fmt.Fprintf(w, `{"data":[%s]}`, strings.Join(rows, ","))
	})
	ids := make([]string, 150)
	for i := range ids {
		ids[i] = fmt.Sprintf("CVE-2026-%d", 1000+i)
	}
	got, err := f.EPSS(context.Background(), ids)
	if err != nil || len(got) != 150 {
		t.Fatalf("scores = %d, %v", len(got), err)
	}
	if len(sizes) != 2 || sizes[0] != 100 || sizes[1] != 50 {
		t.Errorf("batches = %v", sizes)
	}
}

func TestEPSSHTTPError(t *testing.T) {
	f := feeds(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) })
	if _, err := f.EPSS(context.Background(), []string{"CVE-2026-8"}); err == nil {
		t.Error("EPSS 429: no error")
	}
}
