package hook

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
)

// advise stores an advisory, and with it the vuln and its aliases.
func advise(t *testing.T, st *store.Store, id string, aliases ...string) {
	t.Helper()
	if _, _, err := st.UpsertAdvisory(t.Context(), source.Advisory{Source: "osv", ID: id, Aliases: aliases,
		Summary: "s"}, t0); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, st *store.Store, vulnID, kind, text string, at time.Time) {
	t.Helper()
	if err := st.PutLLMOutput(t.Context(), store.LLMOutput{VulnID: vulnID, Kind: kind, Model: "m", InputHash: text,
		Output: text, CreatedAt: at}); err != nil {
		t.Fatal(err)
	}
}

func findings(ids ...string) string {
	var fs []string
	for _, id := range ids {
		fs = append(fs, fmt.Sprintf(`{"vuln_id":%q}`, id))
	}
	return `{"schema":1,"findings":[` + strings.Join(fs, ",") + `]}`
}

func runTexts(t *testing.T, d *Deliverer) {
	t.Helper()
	if err := d.RunTexts(t.Context()); err != nil {
		t.Fatalf("RunTexts: %v", err)
	}
}

// A pushed vuln's text follows once it is written, once per text; a vuln never pushed and the other kind stay here.
func TestTexts(t *testing.T) {
	st := openStore(t)
	e := newEndpoint(t, always(http.StatusAccepted))
	c := &clock{t: t0}
	d := newDeliverer(st, e.srv.URL, e.srv.Client(), c)
	advise(t, st, "CVE-2026-1")
	advise(t, st, "CVE-2026-2")
	queue(t, st, "a", findings("CVE-2026-1", "CVE-2026-1"), t0)
	run(t, d)
	runTexts(t, d)
	if n := len(e.requests()); n != 1 {
		t.Fatalf("requests before a text = %d, want the findings only", n)
	}

	write(t, st, "CVE-2026-1", "plain", "It breaks.", t0)
	write(t, st, "CVE-2026-1", "needs", "network access", t0)
	write(t, st, "CVE-2026-2", "plain", "Never pushed.", t0)
	runTexts(t, d)
	runTexts(t, d)
	reqs := e.requests()
	if len(reqs) != 2 {
		t.Fatalf("requests = %d, want the text once", len(reqs))
	}
	want := `{"schema":1,"findings":[],"texts":[{"vuln_id":"CVE-2026-1","plain":"It breaks.",` +
		`"written_at":"2026-12-01T12:00:00Z"}]}`
	if reqs[1].body != want {
		t.Errorf("body = %s\nwant %s", reqs[1].body, want)
	}

	write(t, st, "CVE-2026-1", "plain", "It breaks badly.", t0.Add(time.Hour))
	runTexts(t, d)
	if reqs = e.requests(); len(reqs) != 3 || !strings.Contains(reqs[2].body, "It breaks badly.") {
		t.Errorf("after a new text: %+v", reqs)
	}
}

// A vuln renamed after its push is explained under the id the receiver knows, and under the new one once it is pushed
// with that.
func TestTexts_renamedVuln(t *testing.T) {
	st := openStore(t)
	e := newEndpoint(t, always(http.StatusAccepted))
	d := newDeliverer(st, e.srv.URL, e.srv.Client(), &clock{t: t0})
	advise(t, st, "GHSA-AAAA")
	queue(t, st, "a", findings("GHSA-AAAA"), t0)
	advise(t, st, "CVE-2026-1", "GHSA-AAAA")
	write(t, st, "CVE-2026-1", "plain", "It breaks.", t0)
	runTexts(t, d)
	reqs := e.requests()
	if len(reqs) != 2 || !strings.Contains(reqs[1].body, `"vuln_id":"GHSA-AAAA"`) {
		t.Fatalf("requests = %+v, want the text under the pushed id", reqs)
	}
	queue(t, st, "b", findings("CVE-2026-1"), t0)
	runTexts(t, d)
	if reqs = e.requests(); len(reqs) != 4 || !strings.Contains(reqs[3].body, `"vuln_id":"CVE-2026-1"`) ||
		strings.Contains(reqs[3].body, "GHSA-AAAA") {
		t.Errorf("requests = %+v, want the text under the new id too", reqs)
	}
}

// Many texts go in several deliveries, each under the receiver's limit; a failed one is retried like any other.
func TestTexts_chunksAndRetry(t *testing.T) {
	st := openStore(t)
	e := newEndpoint(t, func(n int, _ *http.Request) int {
		if n == 2 {
			return http.StatusInternalServerError
		}
		return http.StatusAccepted
	})
	c := &clock{t: t0}
	d := newDeliverer(st, e.srv.URL, e.srv.Client(), c)
	var ids []string
	for i := range textsPerDelivery + 1 {
		id := fmt.Sprintf("CVE-2026-%d", 1000+i)
		advise(t, st, id)
		write(t, st, id, "plain", strings.Repeat("<", 600), t0)
		ids = append(ids, id)
	}
	queue(t, st, "a", findings(ids...), t0)
	runTexts(t, d)
	reqs := e.requests()
	if len(reqs) != 3 {
		t.Fatalf("requests = %d, want the findings and two deliveries of texts", len(reqs))
	}
	for i, r := range reqs {
		if len(r.body) > 256<<10 {
			t.Errorf("request %d has %d bytes", i, len(r.body))
		}
	}
	c.add(5 * time.Minute)
	run(t, d)
	if reqs = e.requests(); len(reqs) != 4 || reqs[3].body != reqs[1].body {
		t.Errorf("requests = %d, want the failed texts again", len(reqs))
	}
}

// A text given up goes again, and so does an unchanged one once its vuln is pushed anew: the receiver may have dropped
// it by then.
func TestTexts_again(t *testing.T) {
	st := openStore(t)
	down := true
	e := newEndpoint(t, func(int, *http.Request) int {
		if down {
			return http.StatusForbidden
		}
		return http.StatusAccepted
	})
	c := &clock{t: t0}
	d := newDeliverer(st, e.srv.URL, e.srv.Client(), c)
	advise(t, st, "CVE-2026-1")
	write(t, st, "CVE-2026-1", "plain", "It breaks.", t0)
	queue(t, st, "a", findings("CVE-2026-1"), t0)
	if err := st.MarkHookSent(t.Context(), pending(t, st)[0].ID, t0); err != nil {
		t.Fatal(err)
	}
	runTexts(t, d)
	c.add(MaxAge)
	run(t, d)
	if p := pending(t, st); len(p) != 0 {
		t.Fatalf("pending = %+v, want the texts given up", p)
	}
	down = false
	sent := len(e.requests())
	runTexts(t, d)
	runTexts(t, d)
	if n := len(e.requests()) - sent; n != 1 {
		t.Fatalf("requests after the give-up = %d, want the text once more", n)
	}

	queue(t, st, "b", findings("CVE-2026-1"), c.now())
	runTexts(t, d)
	runTexts(t, d)
	reqs := e.requests()[sent:]
	if len(reqs) != 3 || !strings.Contains(reqs[2].body, "It breaks.") {
		t.Errorf("requests = %+v, want the new findings and the text again", reqs)
	}
}

// Texts that went out do not hide findings that did not: the source stays failing until those are through.
func TestTexts_keepFailedState(t *testing.T) {
	st := openStore(t)
	e := newEndpoint(t, func(n int, _ *http.Request) int {
		if n == 1 {
			return http.StatusInternalServerError
		}
		return http.StatusAccepted
	})
	c := &clock{t: t0}
	d := newDeliverer(st, e.srv.URL, e.srv.Client(), c)
	advise(t, st, "CVE-2026-1")
	write(t, st, "CVE-2026-1", "plain", "It breaks.", t0)
	queue(t, st, "a", findings("CVE-2026-1"), t0)
	run(t, d)
	runTexts(t, d)
	if ss, err := st.SourceState(t.Context(), Source); err != nil || ss.ErrText == "" || len(e.requests()) != 2 {
		t.Errorf("source state = %+v, %v after %d requests; want still failing", ss, err, len(e.requests()))
	}
	c.add(5 * time.Minute)
	run(t, d)
	if ss, err := st.SourceState(t.Context(), Source); err != nil || ss.ErrText != "" {
		t.Errorf("source state = %+v, %v; want ok", ss, err)
	}
}

func TestTexts_noURL(t *testing.T) {
	st := openStore(t)
	advise(t, st, "CVE-2026-1")
	write(t, st, "CVE-2026-1", "plain", "It breaks.", t0)
	queue(t, st, "a", findings("CVE-2026-1"), t0)
	runTexts(t, newDeliverer(st, "", nil, &clock{t: t0}))
	if p := pending(t, st); len(p) != 1 {
		t.Errorf("pending = %+v, want no texts queued", p)
	}
}
