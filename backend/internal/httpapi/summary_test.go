package httpapi

import (
	"strings"
	"testing"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
)

func TestRowSummary(t *testing.T) {
	long := strings.TrimSpace(strings.Repeat("overflow, ", 60))
	for name, c := range map[string]struct{ summary, details, want string }{
		"summary wins":      {"Header leak", "Something else. And more.", "Header leak"},
		"both empty":        {"", "", ""},
		"blank":             {" ", "\n", ""},
		"one sentence":      {"", "Stack guard\n  bypass", "Stack guard bypass"},
		"first sentence":    {"", "Stack guard bypass.\n\nThe impact is high. More.", "Stack guard bypass."},
		"stops inside":      {"", "Foo 2.1, e.g. bar v. 3 of foo.c, leaks! Fix it.", "Foo 2.1, e.g. bar v. 3 of foo.c, leaks!"},
		"cut at a word":     {"", long, strings.TrimSuffix(strings.Repeat("overflow, ", 19), ", ") + "…"},
		"one word too long": {"", strings.Repeat("é", 500), strings.Repeat("é", rowSummaryRunes-1) + "…"},
	} {
		got := rowSummary(store.Vuln{Summary: c.summary, Details: c.details})
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
		if n := len([]rune(got)); n > rowSummaryRunes {
			t.Errorf("%s: %d runes", name, n)
		}
	}
}

// TestRowSummary_everyRow: a vuln with details only is described in every row and found by that text, while its own
// page and MCP keep what the source wrote.
func TestRowSummary_everyRow(t *testing.T) {
	fx := newFixture(t)
	id, _, err := fx.st.UpsertAdvisory(ctx, source.Advisory{Source: "osv", ID: "DEBIAN-CVE-2019-1010022",
		Details: "Stack guard bypass. LONG-DETAILS."}, now)
	must(t, err)
	f := fx.f1
	f.ID, f.VulnID, f.Component = 0, id, "glibc"
	_, _, err = fx.st.SaveFinding(ctx, &f)
	must(t, err)
	must(t, fx.st.ResolveFinding(ctx, fx.f1.ID, now))
	_, err = fx.st.PutReleaseChecks(ctx, "boot", []store.ReleaseCheck{
		{Component: "spring-boot", Version: "3.5.0", Affected: []string{id}, Complete: true, CheckedAt: now}})
	must(t, err)

	const want = "Stack guard bypass."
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
	if d.Summary != "" || d.Details != "Stack guard bypass. LONG-DETAILS." {
		t.Errorf("page: summary %q, details %q", d.Summary, d.Details)
	}
	for tool, args := range map[string]map[string]any{"list_findings": {}, "get_vulnerability": {"id": id}} {
		r := fx.call(t, tool, args)
		if all := r.text() + string(r.Structured); r.IsError || !strings.Contains(all, id) ||
			strings.Contains(all, "Stack guard") {
			t.Errorf("%s = %s", tool, all)
		}
	}
}
