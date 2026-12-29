package poll

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
)

// bare is an advisory on litellm that says nothing in words.
func bare(id string, sev source.Severity, aliases ...string) source.Advisory {
	a := pypiAdvisory(SrcOSV, id, aliases, sev, vercmp.Range{Introduced: "1.0", Fixed: "1.83.7"})
	a.Summary = ""
	return a
}

// textsAsked returns the CVEs asked about since the last call.
func (f *fake) textsAsked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.textAsked
	f.textAsked = nil
	return out
}

func (e *env) vuln(t *testing.T, id string) store.Vuln {
	t.Helper()
	v, ok, err := e.st.Vuln(ctx, id)
	if err != nil || !ok {
		t.Fatalf("vuln %s = %v, %v", id, ok, err)
	}
	return v
}

func TestTexts(t *testing.T) {
	e := newEnv(t, litellmProduct)
	described := bare("CVE-2026-3", source.SeverityHigh)
	described.Details = "Has details."
	unaffected := bare("CVE-2026-4", source.SeverityHigh)
	unaffected.Affected[0].Ranges = []vercmp.Range{{Fixed: "1.0"}}
	e.src.add("litellm", SrcOSV, bare("PYSEC-2026-1", source.SeverityHigh, "CVE-2026-1"),
		bare("PYSEC-2026-2", source.SeverityMedium, "CVE-2026-2"), described, unaffected,
		bare("PYSEC-2026-5", source.SeverityHigh), // no CVE
		bare("CVE-2026-6", source.SeverityHigh))   // OSV's own record is here already
	e.src.texts = map[string]CVEText{"CVE-2026-1": {Summary: "Header leak", Details: "Long text.", URL: "https://osv.dev/x"}}
	e.run(t, e.p.PassFast)
	if got := e.src.textsAsked(); !slices.Equal(got, []string{"CVE-2026-1", "CVE-2026-2"}) {
		t.Fatalf("asked = %v", got)
	}
	if v := e.vuln(t, "CVE-2026-1"); v.Summary != "Header leak" || v.Details != "Long text." {
		t.Errorf("vuln = %+v", v)
	}
	// Found: never again. Not found: a day later.
	e.run(t, e.p.PassFast)
	if got := e.src.textsAsked(); len(got) != 0 {
		t.Errorf("asked again at once: %v", got)
	}
	e.clk.add(textRetryMissing)
	e.src.texts["CVE-2026-2"] = CVEText{Details: "Published now."}
	e.run(t, e.p.PassFast)
	if got := e.src.textsAsked(); !slices.Equal(got, []string{"CVE-2026-2"}) {
		t.Errorf("asked after a day = %v", got)
	}
	if v := e.vuln(t, "CVE-2026-2"); v.Details != "Published now." {
		t.Errorf("vuln = %+v", v)
	}
}

func TestTexts_failures(t *testing.T) {
	e := newEnv(t, litellmProduct)
	e.src.textErr = map[string]error{}
	for i := range 5 {
		id := fmt.Sprintf("CVE-2026-%d", i+1)
		e.src.add("litellm", SrcOSV, bare("PYSEC-2026-"+id, source.SeverityHigh, id))
		e.src.textErr[id] = errors.New("status 500")
	}
	passes := e.changes.Load()
	e.run(t, e.p.PassFast) // a failed lookup fails neither the pass nor the source
	if e.changes.Load() == passes || !e.p.fastOK["litellm"] || e.state(t, SrcOSV).LastErr != nil {
		t.Error("the pass did not go through")
	}
	if got := e.src.textsAsked(); len(got) != maxTextFailures {
		t.Errorf("asked = %v, want %d", got, maxTextFailures)
	}
	e.run(t, e.p.PassFast) // the failed ones rest, the others get their turn
	if got := e.src.textsAsked(); len(got) != 5-maxTextFailures {
		t.Errorf("second pass asked = %v", got)
	}
	e.clk.add(textRetryFailed)
	e.src.textErr = map[string]error{}
	for i := range 5 {
		e.src.textErr[fmt.Sprintf("CVE-2026-%d", i+1)] = &source.StatusError{Code: http.StatusTooManyRequests}
	}
	e.run(t, e.p.PassFast)
	if got := e.src.textsAsked(); len(got) != 1 {
		t.Errorf("asked after a rate limit: %v", got)
	}
}

func TestTexts_bounded(t *testing.T) {
	e := newEnv(t, litellmProduct)
	for i := range maxTexts + 3 {
		e.src.add("litellm", SrcOSV, bare(fmt.Sprintf("PYSEC-%d", i), source.SeverityHigh, fmt.Sprintf("CVE-2026-%d", i+1)))
	}
	for _, want := range []int{maxTexts, 3, 0} {
		e.run(t, e.p.PassFast)
		if got := e.src.textsAsked(); len(got) != want {
			t.Errorf("asked %d, want %d", len(got), want)
		}
	}
}

// A stored text is fetched again after a week: a rewritten one is replaced, a rejected CVE's goes, a failed lookup
// keeps it and asks again after an hour.
func TestTexts_refresh(t *testing.T) {
	e := newEnv(t, litellmProduct)
	e.src.add("litellm", SrcOSV, bare("DEBIAN-CVE-2026-1", source.SeverityHigh, "CVE-2026-1"))
	e.src.texts = map[string]CVEText{"CVE-2026-1": {Details: "Initial description"}}
	step := func(name string, wait time.Duration, asked int, want string) {
		t.Helper()
		e.clk.add(wait)
		e.run(t, e.p.PassFast)
		if got := e.src.textsAsked(); len(got) != asked {
			t.Errorf("%s: asked = %v, want %d", name, got, asked)
		}
		if v := e.vuln(t, "CVE-2026-1"); v.Details != want {
			t.Errorf("%s: details = %q, want %q", name, v.Details, want)
		}
	}
	step("first", 0, 1, "Initial description")
	e.src.texts["CVE-2026-1"] = CVEText{Details: "Rewritten"}
	step("within the week", textRefresh-2*time.Minute, 0, "Initial description")
	e.src.textErr = map[string]error{"CVE-2026-1": errors.New("status 500")}
	step("source down", 2*time.Minute, 1, "Initial description")
	e.src.textErr = nil
	step("resting", 0, 0, "Initial description")
	step("rewritten", textRetryFailed, 1, "Rewritten")
	step("fresh again", 0, 0, "Rewritten")
	delete(e.src.texts, "CVE-2026-1")
	step("rejected", textRefresh, 1, "")
	step("resting after the rejection", 0, 0, "")
	e.src.texts["CVE-2026-1"] = CVEText{Details: "Back"}
	step("back", textRetryMissing, 1, "Back")

	// The product's own record gains details: they win, and nobody fetches the unused text.
	described := bare("DEBIAN-CVE-2026-1", source.SeverityHigh, "CVE-2026-1")
	described.Details = "Debian's description"
	e.src.add("litellm", SrcOSV, described)
	step("described", textRefresh, 0, "Debian's description")
}

// A text the store refuses costs that text only: the pass goes on to the other texts and to its end.
func TestTexts_storeRefuses(t *testing.T) {
	e := newEnv(t, litellmProduct)
	e.src.texts = map[string]CVEText{}
	for i := range 2 {
		id := fmt.Sprintf("CVE-2026-%d", i+1)
		e.src.add("litellm", SrcOSV, bare("PYSEC-2026-"+id, source.SeverityHigh, id))
		e.src.texts[id] = CVEText{Details: "Words"}
	}
	if _, err := e.st.DB().ExecContext(ctx, `CREATE TRIGGER refuse BEFORE INSERT ON source_record
		WHEN NEW.source_id = 'CVE-2026-1' BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	passes := 0
	e.p.o.AfterPass = func(context.Context) { passes++ }
	e.run(t, e.p.PassFast)
	if got := e.src.textsAsked(); len(got) != 2 || passes != 1 {
		t.Errorf("asked = %v, finished passes = %d", got, passes)
	}
	if e.vuln(t, "CVE-2026-1").Details != "" || e.vuln(t, "CVE-2026-2").Details != "Words" {
		t.Error("the wrong text was stored")
	}
	e.run(t, e.p.PassFast)
	if got := e.src.textsAsked(); len(got) != 0 {
		t.Errorf("asked again at once: %v", got)
	}
	e.clk.add(textRetryFailed)
	e.run(t, e.p.PassFast)
	if got := e.src.textsAsked(); !slices.Equal(got, []string{"CVE-2026-1"}) || passes != 3 {
		t.Errorf("asked after an hour = %v, finished passes = %d", got, passes)
	}
	// Nor does a fault reading what to look up, only the context's end.
	if _, err := e.st.DB().ExecContext(ctx, `ALTER TABLE source_record RENAME COLUMN text_only TO gone`); err != nil {
		t.Fatal(err)
	}
	if err := e.p.ingestTexts(ctx, e.p.begin()); err != nil {
		t.Errorf("a store fault ended the pass: %v", err)
	}
	done, cancel := context.WithCancel(ctx)
	cancel()
	if err := e.p.ingestTexts(done, e.p.begin()); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled = %v", err)
	}
}

// OSV's record of the CVE is stored under another vuln: no second copy, no lookup, no merge.
func TestTexts_recordUnderAnotherVuln(t *testing.T) {
	e := newEnv(t, litellmProduct)
	if _, _, err := e.st.UpsertAdvisory(ctx, source.Advisory{Source: SrcOSV, ID: "OSV-OTHER", Details: "Other"}, e.clk.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB().ExecContext(ctx, `INSERT INTO source_record (source, source_id, vuln_id, details, fetched_at)
		VALUES (?, 'CVE-2026-1', 'OSV-OTHER', 'Its words', 0)`, SrcOSV); err != nil {
		t.Fatal(err)
	}
	e.src.add("litellm", SrcOSV, bare("PYSEC-2026-1", source.SeverityHigh, "CVE-2026-1"))
	e.src.texts = map[string]CVEText{"CVE-2026-1": {Details: "Words"}}
	e.run(t, e.p.PassFast)
	if got := e.src.textsAsked(); len(got) != 0 {
		t.Errorf("asked = %v", got)
	}
	if e.vuln(t, "CVE-2026-1").Text() != "" || e.vuln(t, "OSV-OTHER").ID != "OSV-OTHER" {
		t.Error("the vulns were mixed")
	}
}

// realTexts is the fake with the real CVEText.
type realTexts struct {
	*fake
	live Sources
}

func (r realTexts) CVEText(ctx context.Context, cve string) (CVEText, bool, error) {
	return r.live.CVEText(ctx, cve)
}

// A CVE's own record rates it higher, names other ids and affects every version: only its words are taken.
func TestTexts_onlyTheText(t *testing.T) {
	const record = `{"id":"%s","summary":"","details":"Header leak in the proxy.","aliases":["CVE-2026-9","GHSA-x"],
		"published":"2020-01-01T00:00:00Z","modified":"2026-12-02T00:00:00Z",
		"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
		"database_specific":{"severity":"CRITICAL","cwe_ids":["CWE-1"]},%s
		"affected":[{"package":{"ecosystem":"PyPI","name":"litellm"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/vulns/CVE-2026-1":
			_, _ = fmt.Fprintf(w, record, "CVE-2026-1", "")
		case "/v1/vulns/CVE-2026-2":
			_, _ = fmt.Fprintf(w, record, "CVE-2026-2", `"withdrawn":"2026-12-01T00:00:00Z",`)
		case "/v1/vulns/CVE-2026-4":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	e := newEnv(t, litellmProduct)
	live := NewSources(source.NewClient(srv.Client()), SourceConfig{OSVURL: srv.URL})
	e.src.add("litellm", SrcOSV, bare("PYSEC-2026-1", source.SeverityMedium, "CVE-2026-1"))
	e.scan(t)
	before, vulnBefore := e.findings(t, store.FindingQuery{}), e.vuln(t, "CVE-2026-1")
	if len(before) != 1 || before[0].Level != store.LevelWatch {
		t.Fatalf("findings = %+v", before)
	}
	changes := len(e.activity(t, "level-up"))
	e.p.o.Sources = realTexts{fake: e.src, live: live}
	e.clk.add(textRetryMissing)
	e.run(t, e.p.PassFast)
	e.scan(t) // the judge has the record by now

	v := e.vuln(t, "CVE-2026-1")
	if v.Details != "Header leak in the proxy." {
		t.Fatalf("no text: %+v", v)
	}
	v.Details = ""
	if !reflect.DeepEqual(v, vulnBefore) {
		t.Errorf("more than the text changed:\n%+v\n%+v", v, vulnBefore)
	}
	after := e.findings(t, store.FindingQuery{})
	for i := range after {
		after[i].LastSeen = before[i].LastSeen
	}
	if !reflect.DeepEqual(after, before) || len(e.activity(t, "level-up")) != changes {
		t.Errorf("findings moved:\n%+v\n%+v", after, before)
	}
	if as, err := e.st.Aliases(ctx, "CVE-2026-1"); err != nil || !slices.Equal(as, []string{"PYSEC-2026-1"}) {
		t.Errorf("aliases = %v, %v", as, err)
	}
	recs, err := e.st.Records(ctx, "CVE-2026-1")
	if err != nil || len(recs) != 2 {
		t.Fatalf("records = %+v, %v", recs, err)
	}
	if r := recs[0]; r.SourceID != "CVE-2026-1" || r.Severity != source.SeverityNone || len(r.Affected) != 0 ||
		r.URL != "https://osv.dev/vulnerability/CVE-2026-1" || !r.Modified.IsZero() {
		t.Errorf("record = %+v", r)
	}

	for id, wantErr := range map[string]bool{"CVE-2026-2": false, "CVE-2026-3": false, "CVE-2026-4": true} {
		if text, ok, err := live.CVEText(ctx, id); ok || (err != nil) != wantErr {
			t.Errorf("%s = %+v, %v, %v", id, text, ok, err)
		}
	}
}

// Once a product's own fetch brings the CVE's record with everything in it, that one counts.
func TestTexts_fullRecordTakesOver(t *testing.T) {
	e := newEnv(t, litellmProduct)
	e.src.add("litellm", SrcOSV, bare("PYSEC-2026-1", source.SeverityMedium, "CVE-2026-1"))
	e.src.texts = map[string]CVEText{"CVE-2026-1": {Details: "Header leak."}}
	e.run(t, e.p.PassFast)
	full := bare("CVE-2026-1", source.SeverityHigh)
	full.Details, full.Modified = "Header leak in the proxy.", time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	e.src.add("litellm", SrcOSV, full)
	e.run(t, e.p.PassFast)
	if v := e.vuln(t, "CVE-2026-1"); v.Severity != source.SeverityHigh || v.Details != "Header leak in the proxy." {
		t.Errorf("vuln = %+v", v)
	}
	if f := one(t, e.findings(t, store.FindingQuery{})); f.Level != store.LevelSoon {
		t.Errorf("level = %s", f.Level)
	}
}
