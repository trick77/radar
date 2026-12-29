package store

import (
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
)

func putText(t *testing.T, s *Store, r SourceRecord, now time.Time) bool {
	t.Helper()
	changed, err := s.PutText(t.Context(), r, now)
	if err != nil {
		t.Fatalf("PutText(%s): %v", r.SourceID, err)
	}
	return changed
}

func inUse(t *testing.T, s *Store) []SourceRecord {
	t.Helper()
	rs, err := s.TextsInUse(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestPutText(t *testing.T) {
	s := open(t)
	full := source.Advisory{Source: "osv", ID: "DEBIAN-CVE-2026-1", Aliases: []string{"CVE-2026-1"}, Severity: source.SeverityHigh}
	id, _ := upsert(t, s, full, t0)
	text := SourceRecord{Source: "osv", SourceID: "CVE-2026-1", VulnID: id, Details: "Initial description"}
	if !putText(t, s, text, t0) || putText(t, s, text, t0.Add(time.Hour)) {
		t.Error("changed must be true for a new text, false for the same one")
	}
	if v := vuln(t, s, id); v.Details != "Initial description" || v.Severity != source.SeverityHigh {
		t.Errorf("vuln = %+v", v)
	}
	if rs := inUse(t, s); len(rs) != 1 || rs[0].VulnID != id || !rs[0].FetchedAt.Equal(t0.Add(time.Hour)) {
		t.Errorf("in use = %+v", rs)
	}
	// A full record's words win although its id sorts later, details over the text's summary too.
	text.Summary = "Initial summary"
	putText(t, s, text, t0)
	full.Details = "Debian's description"
	upsert(t, s, full, t0)
	if v := vuln(t, s, id); v.Details != "Debian's description" || v.Summary != "" || len(inUse(t, s)) != 0 {
		t.Errorf("vuln = %+v, in use %v", v, inUse(t, s))
	}
	full.Details = ""
	upsert(t, s, full, t0)
	if v := vuln(t, s, id); v.Summary != "Initial summary" {
		t.Errorf("vuln without the full record's words = %+v", v)
	}
	if err := s.DropText(t.Context(), "osv", "CVE-2026-1"); err != nil {
		t.Fatal(err)
	}
	if v := vuln(t, s, id); v.Text() != "" || v.Severity != source.SeverityHigh {
		t.Errorf("vuln after the drop = %+v", v)
	}
}

func TestPutText_fullRecord(t *testing.T) {
	s := open(t)
	id, _ := upsert(t, s, source.Advisory{Source: "osv", ID: "PYSEC-1", Aliases: []string{"CVE-2026-1"}}, t0)
	text := SourceRecord{Source: "osv", SourceID: "CVE-2026-1", VulnID: id, Details: "Words"}
	putText(t, s, text, t0)
	// An answer about no tracked package has nothing to clear, and brings no severity along.
	other := source.Advisory{Source: "osv", ID: "CVE-2026-1", Severity: source.SeverityCritical, Details: "Else",
		Complete: []source.PackageRef{{Ecosystem: "PyPI", Name: "x"}}}
	if _, changed := upsert(t, s, other, t0); changed || vuln(t, s, id).Severity != source.SeverityNone {
		t.Errorf("a text-only record was filled: %+v", vuln(t, s, id))
	}
	other.Complete = nil
	upsert(t, s, other, t0)
	// Now it is a full record: neither written over nor dropped.
	if putText(t, s, text, t0) {
		t.Error("a full record was written over")
	}
	if err := s.DropText(t.Context(), "osv", "CVE-2026-1"); err != nil {
		t.Fatal(err)
	}
	if v := vuln(t, s, id); v.Details != "Else" || v.Severity != source.SeverityCritical || len(inUse(t, s)) != 0 {
		t.Errorf("vuln = %+v", v)
	}
}

// A text never takes another vuln's record, nor makes one vuln of two.
func TestPutText_otherVuln(t *testing.T) {
	s := open(t)
	a, _ := upsert(t, s, source.Advisory{Source: "osv", ID: "CVE-2026-1"}, t0)
	b, _ := upsert(t, s, source.Advisory{Source: "ghsa", ID: "CVE-2026-2"}, t0)
	if putText(t, s, SourceRecord{Source: "osv", SourceID: "CVE-2026-1", VulnID: b, Details: "Words"}, t0) {
		t.Error("the other vuln's record was taken")
	}
	if vuln(t, s, a).ID == vuln(t, s, b).ID || vuln(t, s, a).Details != "" || vuln(t, s, b).Details != "" {
		t.Error("the vulns were mixed")
	}
	if ok, err := s.HasRecord(t.Context(), "osv", "cve-2026-1"); err != nil || !ok {
		t.Errorf("HasRecord = %v, %v", ok, err)
	}
	if ok, err := s.HasRecord(t.Context(), "osv", "CVE-2026-2"); err != nil || ok {
		t.Errorf("HasRecord of another source = %v, %v", ok, err)
	}
	if _, err := s.PutText(t.Context(), SourceRecord{Source: "osv", SourceID: "CVE-2026-9", VulnID: "CVE-2026-9"}, t0); err == nil {
		t.Error("a text without a vuln was stored")
	}
}
