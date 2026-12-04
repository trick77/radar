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
	if !ok || !e.Added.Equal(time.Date(2026, 5, 8, 0, 0, 0, 0, time.UTC)) || !e.Due.Equal(time.Date(2026, 5, 11, 0, 0, 0, 0, time.UTC)) ||
		e.Ransomware || e.Name != "BerriAI LiteLLM SQL Injection Vulnerability" {
		t.Errorf("KEV CVE-2026-42208 = %+v %v", e, ok)
	}
	if _, ok := k["CVE-2026-114938"]; ok {
		t.Error("KEV has CVE-2026-114938")
	}
	if !k["CVE-2021-44228"].Ransomware || len(k) != 3 {
		t.Errorf("KEV = %d entries, log4shell %+v", len(k), k["CVE-2021-44228"])
	}

	s, err := f.EPSS(ctx, []string{"CVE-2026-42208", "cve-2026-114938", "CVE-2026-42208", " "})
	if err != nil {
		t.Fatal(err)
	}
	if s["CVE-2026-42208"].Score != 0.8942 || s["CVE-2026-114938"].Score != 0.72539 ||
		s["CVE-2026-42208"].Percentile != 0.99785 || !s["CVE-2026-42208"].Date.Equal(time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("EPSS = %+v", s)
	}

	n, err := f.Nuclei(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n["CVE-2026-42208"] != "http/cves/2026/CVE-2026-42208.yaml" || len(n) != 4 {
		t.Errorf("nuclei = %v", n)
	}
	if _, ok := n["CVE-2026-114938"]; ok {
		t.Error("nuclei has CVE-2026-114938")
	}

	r, ok, err := f.RedHat(ctx, "CVE-2026-114938")
	if err != nil || !ok {
		t.Fatalf("RedHat: ok=%v err=%v", ok, err)
	}
	if r.Severity != source.SeverityCritical || r.Score != 9.8 || r.Vector != "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Errorf("RedHat = %+v", r)
	}
	if _, ok, err := f.RedHat(ctx, "CVE-2026-1"); ok || err != nil {
		t.Errorf("RedHat 404: ok=%v err=%v", ok, err)
	}
}

// Red Hat sometimes answers with the document wrapped in a JSON string; it is unwrapped, and a wrapped non-object is
// no rating rather than an error.
func TestRedHatDoubleEncodedAnswer(t *testing.T) {
	wrapped := `  "{\n  \"threat_severity\" : \"Critical\",\n  \"cvss3\" : {\n` +
		`    \"cvss3_base_score\" : \"8.1\",\n` +
		`    \"cvss3_scoring_vector\" : \"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H\"\n  }\n}"`
	f := feeds(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redhat/CVE-2026-129496.json":
			_, _ = w.Write([]byte(wrapped))
		case "/redhat/CVE-2026-5.json":
			_, _ = w.Write([]byte(`"[1, 2]"`))
		case "/redhat/CVE-2026-6.json":
			_, _ = w.Write([]byte(`"unterminated`))
		}
	})
	ctx := context.Background()
	r, ok, err := f.RedHat(ctx, "CVE-2026-129496")
	if err != nil || !ok || r.Severity != source.SeverityCritical || r.Score != 8.1 ||
		r.Vector != "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Errorf("double-encoded = %+v %v %v", r, ok, err)
	}
	if _, ok, err := f.RedHat(ctx, "CVE-2026-5"); ok || err != nil {
		t.Errorf("wrapped non-object: ok=%v err=%v", ok, err)
	}
	if _, ok, err := f.RedHat(ctx, "CVE-2026-6"); ok || err == nil {
		t.Errorf("broken string: ok=%v err=%v", ok, err)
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
			if strings.HasSuffix(id, "7") {
				continue // unknown to FIRST
			}
			rows = append(rows, fmt.Sprintf(`{"cve":%q,"epss":"0.5","percentile":"0.9","date":"2026-12-03"}`, id))
		}
		_, _ = fmt.Fprintf(w, `{"data":[%s]}`, strings.Join(rows, ","))
	})
	ids := make([]string, 150)
	for i := range ids {
		ids[i] = fmt.Sprintf("CVE-2026-%d", 1000+i)
	}
	got, err := f.EPSS(context.Background(), ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(sizes) != 2 || sizes[0] != 100 || sizes[1] != 50 {
		t.Errorf("batches = %v", sizes)
	}
	if len(got) != 135 {
		t.Errorf("scores = %d, want 135", len(got))
	}
	if _, ok := got["CVE-2026-1007"]; ok {
		t.Error("unknown id present")
	}
	if m, err := f.EPSS(context.Background(), nil); err != nil || len(m) != 0 || len(sizes) != 2 {
		t.Errorf("empty input: %v %v, requests %d", m, err, len(sizes))
	}
}

func TestErrors(t *testing.T) {
	f := feeds(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/redhat/CVE-2026-2.json":
			_, _ = w.Write([]byte(`{"threat_severity":"Low","cvss3":{"cvss3_base_score":"high"}}`))
		case r.URL.Path == "/redhat/CVE-2026-3.json":
			_, _ = w.Write([]byte(`{"threat_severity":"Moderate"}`))
		case r.URL.Path == "/redhat/CVE-2026-4.json":
			w.WriteHeader(http.StatusInternalServerError)
		case r.URL.Path == "/epss" && r.URL.Query().Get("cve") == "CVE-2026-9":
			_, _ = w.Write([]byte(`{"data":[{"cve":"CVE-2026-9","epss":"x","percentile":"0.1"}]}`))
		case r.URL.Path == "/epss" && r.URL.Query().Get("cve") == "CVE-2026-8":
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			_, _ = w.Write([]byte(`{malformed`))
		}
	})
	ctx := context.Background()
	if _, err := f.KEV(ctx); err == nil {
		t.Error("KEV malformed: no error")
	}
	for _, id := range []string{"CVE-2026-1", "CVE-2026-9", "CVE-2026-8"} {
		if _, err := f.EPSS(ctx, []string{id}); err == nil {
			t.Errorf("EPSS %s: no error", id)
		}
	}
	if n, err := f.Nuclei(ctx); err != nil || len(n) != 0 {
		t.Errorf("nuclei malformed lines: %v %v", n, err)
	}
	for _, id := range []string{"CVE-2026-1", "CVE-2026-2", "CVE-2026-4", "not-a-cve", "CVE-2026-1/../x"} {
		if _, ok, err := f.RedHat(ctx, id); err == nil || ok {
			t.Errorf("RedHat %s: ok=%v err=%v", id, ok, err)
		}
	}
	r, ok, err := f.RedHat(ctx, "cve-2026-3")
	if err != nil || !ok || r.Severity != source.SeverityMedium || r.Score != 0 {
		t.Errorf("RedHat without cvss3: %+v %v %v", r, ok, err)
	}

	dead := Feeds{HTTP: source.NewClient(nil), KEVURL: "http://127.0.0.1:1/k", NucleiURL: "http://127.0.0.1:1/n"}
	if _, err := dead.KEV(ctx); err == nil {
		t.Error("KEV unreachable: no error")
	}
	if _, err := dead.Nuclei(ctx); err == nil {
		t.Error("nuclei unreachable: no error")
	}
}

func TestDefaults(t *testing.T) {
	if or("", "d") != "d" || or("u", "d") != "u" {
		t.Error("or")
	}
	if !day("2026-13-01").IsZero() {
		t.Error("bad day parsed")
	}
	f := feeds(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"cve":"CVE-2026-5","epss":"0.1","percentile":"0.2","date":"2026-12-03"}]}`))
	})
	f.EPSSURL += "?envelope=false"
	if m, err := f.EPSS(context.Background(), []string{"CVE-2026-5"}); err != nil || m["CVE-2026-5"].Score != 0.1 {
		t.Errorf("EPSS with query in URL: %v %v", m, err)
	}
}
