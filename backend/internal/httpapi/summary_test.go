package httpapi

import (
	"strings"
	"testing"
	"time"

	"github.com/trick77/radar/internal/alert"
	"github.com/trick77/radar/internal/llm"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
)

func TestRowSummary(t *testing.T) {
	long := strings.TrimSpace(strings.Repeat("overflow, ", 60))
	for name, c := range map[string]struct{ summary, title, details, want string }{
		"summary wins":      {"Header leak", "A title", "Something else. And more.", "Header leak"},
		"then the title":    {"", "A title", "Something else. And more.", "A title"},
		"a description":     {long, "A title", "", "A title"},
		"all empty":         {"", "", "", ""},
		"blank":             {" ", "", "\n", ""},
		"one sentence":      {"", "", "Stack guard\n  bypass", "Stack guard bypass"},
		"first sentence":    {"", "", "Stack guard bypass.\n\nThe impact is high. More.", "Stack guard bypass."},
		"stops inside":      {"", "", "Foo 2.1, e.g. bar v. 3 of foo.c, leaks! Fix it.", "Foo 2.1, e.g. bar v. 3 of foo.c, leaks!"},
		"cut at a word":     {"", "", long, strings.TrimSuffix(strings.Repeat("overflow, ", 19), ", ") + "…"},
		"one word too long": {"", "", strings.Repeat("é", 500), strings.Repeat("é", rowSummaryRunes-1) + "…"},
	} {
		got := rowSummary(store.Vuln{Summary: c.summary, Details: c.details}, c.title)
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
		if n := len([]rune(got)); n > rowSummaryRunes {
			t.Errorf("%s: %d runes", name, n)
		}
	}
}

// TestRowSummary_everyRow: a vuln with details only is described in every row and found by that text, by the language
// model's title once there is one, while its own page keeps what the source wrote and MCP carries neither.
func TestRowSummary_everyRow(t *testing.T) {
	t.Run("first sentence", func(t *testing.T) { testEveryRow(t, "", "Stack guard bypass.") })
	t.Run("title", func(t *testing.T) { testEveryRow(t, "Guard bypass in nptl", "Guard bypass in nptl") })
}

// TestTitle_ofAnotherText: a title is shown only with the details it was written for, also after a merge.
func TestTitle_ofAnotherText(t *testing.T) {
	fx := newFixture(t)
	put := func(a source.Advisory) string {
		t.Helper()
		a.Source = "osv"
		id, _, err := fx.st.UpsertAdvisory(ctx, a, now)
		must(t, err)
		return id
	}
	shown := func(id string) string {
		t.Helper()
		r, err := newReader(ctx, fx.st, now)
		must(t, err)
		vi, err := r.vuln(id)
		must(t, err)
		return rowSummary(vi.vuln, vi.title)
	}
	id := put(source.Advisory{ID: "OSV-B", Details: "Old text."})
	must(t, fx.st.PutLLMOutput(ctx, store.LLMOutput{VulnID: id, Kind: llm.KindTitle, Output: "Old title",
		InputHash: llm.TitleHash("Old text."), CreatedAt: now}))
	if got := shown(id); got != "Old title" {
		t.Fatalf("shown = %q", got)
	}
	// Merged into an older vuln whose own text wins: the title moves along and must not describe it.
	first, _, err := fx.st.UpsertAdvisory(ctx, source.Advisory{Source: "osv", ID: "OSV-A", Details: "Text of A."},
		now.Add(-time.Hour))
	must(t, err)
	if merged := put(source.Advisory{ID: "OSV-C", Aliases: []string{"OSV-A", "OSV-B"}}); merged != first {
		t.Fatalf("merged into %s", merged)
	}
	if o, ok, err := fx.st.LLMOutput(ctx, first, llm.KindTitle); err != nil || !ok || o.Output != "Old title" {
		t.Fatalf("the title did not move: %+v, %v", o, err)
	}
	if got := shown(first); got != "Text of A." {
		t.Errorf("after the merge = %q", got)
	}
	put(source.Advisory{ID: "OSV-A", Details: "Old text."})
	if got := shown(first); got != "Old title" {
		t.Errorf("with its own text again = %q", got)
	}
	put(source.Advisory{ID: "OSV-A", Details: "Rewritten."})
	if got := shown(first); got != "Rewritten." {
		t.Errorf("after a rewrite = %q", got)
	}
}

// TestTextOnlyRecord: a text Radar fetched by id is one of the vuln's records but no event in its history.
func TestTextOnlyRecord(t *testing.T) {
	fx := newFixture(t)
	id, _, err := fx.st.UpsertAdvisory(ctx, source.Advisory{Source: "ghsa", ID: "GHSA-1", Aliases: []string{"CVE-2026-77"}}, now)
	must(t, err)
	_, err = fx.st.PutText(ctx, store.SourceRecord{Source: "osv", SourceID: id, VulnID: id, Details: "Words"}, now)
	must(t, err)
	var d VulnDetail
	fx.getJSON(t, "/api/v1/vulns/"+id, &d)
	if d.Details != "Words" || len(d.Records) != 2 || len(d.Timeline) != 1 || d.Timeline[0].Text != "First seen at ghsa" {
		t.Errorf("details %q, records %+v, timeline %+v", d.Details, d.Records, d.Timeline)
	}
}

// TestRowSummary_description: a vuln whose only summary is a whole description (NVD) shows its title in the row and
// on its page, and is still found by a word of the description.
func TestRowSummary_description(t *testing.T) {
	fx := newFixture(t)
	desc := "BCMath bccomp() writes past the end of its buffer." + strings.Repeat(" More of the same.", 8)
	id, _, err := fx.st.UpsertAdvisory(ctx, source.Advisory{Source: "nvd", ID: "CVE-2026-17544", Summary: desc}, now)
	must(t, err)
	must(t, fx.st.PutLLMOutput(ctx, store.LLMOutput{VulnID: id, Kind: llm.KindTitle, Output: "Out-of-bounds write",
		InputHash: llm.TitleHash(desc), CreatedAt: now}))
	f := fx.f1
	f.ID, f.VulnID = 0, id
	_, _, err = fx.st.SaveFinding(ctx, &f)
	must(t, err)
	for _, q := range []string{"bccomp", "out-of-bounds"} {
		var list FindingList
		fx.getJSON(t, "/api/v1/findings?q="+q, &list)
		if len(list.Findings) != 1 || list.Findings[0].Summary != "Out-of-bounds write" {
			t.Errorf("q=%s: findings = %+v", q, list.Findings)
		}
	}
	var d VulnDetail
	fx.getJSON(t, "/api/v1/vulns/"+id, &d)
	if d.Title != "Out-of-bounds write" || d.Summary != desc {
		t.Errorf("page: title %q, summary %q", d.Title, d.Summary)
	}
}

func testEveryRow(t *testing.T, title, want string) {
	t.Helper()
	fx := newFixture(t)
	const details = "Stack guard bypass. LONG-DETAILS."
	id, _, err := fx.st.UpsertAdvisory(ctx, source.Advisory{Source: "osv", ID: "DEBIAN-CVE-2019-1010022",
		Details: details}, now)
	must(t, err)
	if title != "" {
		must(t, fx.st.PutLLMOutput(ctx, store.LLMOutput{VulnID: id, Kind: llm.KindTitle, Output: title,
			InputHash: llm.TitleHash(details), CreatedAt: now}))
	}
	f := fx.f1
	f.ID, f.VulnID, f.Component = 0, id, "glibc"
	_, _, err = fx.st.SaveFinding(ctx, &f)
	must(t, err)
	must(t, fx.st.ResolveFinding(ctx, fx.f1.ID, now))
	_, err = fx.st.PutReleaseChecks(ctx, "boot", []store.ReleaseCheck{
		{Component: "spring-boot", Version: "3.5.0", Affected: []string{id}, Complete: true, CheckedAt: now}})
	must(t, err)

	if n := fx.overviewRow(t, "litellm").Newest; n == nil || n.VulnID != id || n.Summary != want {
		t.Errorf("newest = %+v", n)
	}
	var list FindingList
	fx.getJSON(t, "/api/v1/findings?q=guard+bypass", &list)
	if len(list.Findings) != 1 || list.Findings[0].Summary != want {
		t.Errorf("findings = %+v", list.Findings)
	}
	var boot ProductDetail
	fx.getJSON(t, "/api/v1/products/boot", &boot)
	if got := boot.VersionVulns[id].Summary; got != want {
		t.Errorf("version vuln = %q", got)
	}
	var d VulnDetail
	fx.getJSON(t, "/api/v1/vulns/"+id, &d)
	if d.Title != title || d.Summary != "" || d.Details != "Stack guard bypass. LONG-DETAILS." {
		t.Errorf("page: title %q, summary %q, details %q", d.Title, d.Summary, d.Details)
	}
	var mute MuteState
	fx.getJSON(t, "/api/v1/mute/"+alert.Token(secret, f.ID), &mute)
	if mute.Finding == nil || mute.Finding.Summary != want {
		t.Errorf("mute = %+v", mute.Finding)
	}
	for tool, args := range map[string]map[string]any{"list_findings": {}, "get_vulnerability": {"id": id}} {
		r := fx.call(t, tool, args)
		if all := r.text() + string(r.Structured); r.IsError || !strings.Contains(all, id) ||
			strings.Contains(all, "Stack guard") || strings.Contains(all, "nptl") {
			t.Errorf("%s = %s", tool, all)
		}
	}
}
