package httpapi

import (
	"strings"
	"testing"

	"github.com/trick77/radar/internal/alert"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
)

func TestRowSummary(t *testing.T) {
	long := strings.TrimSpace(strings.Repeat("overflow, ", 60))
	for name, c := range map[string]struct{ summary, title, details, want string }{
		"summary wins":      {"Header leak", "A title", "Something else. And more.", "Header leak"},
		"then the title":    {"", "A title", "Something else. And more.", "A title"},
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

func testEveryRow(t *testing.T, title, want string) {
	t.Helper()
	fx := newFixture(t)
	id, _, err := fx.st.UpsertAdvisory(ctx, source.Advisory{Source: "osv", ID: "DEBIAN-CVE-2019-1010022",
		Details: "Stack guard bypass. LONG-DETAILS."}, now)
	must(t, err)
	if title != "" {
		must(t, fx.st.PutLLMOutput(ctx, store.LLMOutput{VulnID: id, Kind: "title", Output: title, CreatedAt: now}))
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
