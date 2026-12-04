package alert

import (
	"fmt"
	"strings"
	"testing"

	"github.com/trick77/radar/internal/store"
)

func sampleInput() findingInput {
	return findingInput{
		finding: store.Finding{ID: 42, VulnID: "CVE-2026-42208", ProductID: "litellm", Component: "litellm",
			Running: "1.82.0", Version: "1.82.0", Verdict: store.VerdictAffected, FixedIn: "1.83.7",
			Level: store.LevelNow, Triggers: []string{"kev", "critical", "epss"}},
		product: store.Product{ID: "litellm", Name: "LiteLLM"},
		vuln:    store.Vuln{ID: "CVE-2026-42208", Summary: "SQL Injection in Proxy API key verification"},
		signal:  store.Signal{EPSS: 0.8949},
	}
}

func TestFindingMessage(t *testing.T) {
	secret := []byte("k")
	in := sampleInput()
	title, body := findingMessage(in, findingLinks("https://radar.example.org", secret, in.finding))
	if want := "Patch now: LiteLLM 1.82.0" + titleSep + "CVE-2026-42208"; title != want {
		t.Errorf("title = %q, want %q", title, want)
	}
	want := strings.Join([]string{
		"SQL Injection in Proxy API key verification",
		"Why: exploited in the wild (CISA KEV), critical severity, EPSS 89%",
		"Affected: litellm 1․82․0",
		"Fix: upgrade to 1․83․7 or later",
		"Details: https://radar.example.org/v/CVE-2026-42208",
		"Mute: https://radar.example.org/m/" + Token(secret, 42),
	}, "\n")
	if body != want {
		t.Errorf("body =\n%s\nwant\n%s", body, want)
	}
}

func TestFindingMessage_variants(t *testing.T) {
	in := sampleInput()
	in.finding.Level = store.LevelSoon
	in.finding.Triggers = []string{"high"}
	in.finding.Version = "4.1.0"
	in.finding.FixedIn = ""
	in.finding.Verdict = store.VerdictUnknown
	in.vuln.Summary = ""
	in.vuln.Details = "Details\nover two lines"
	in.escalated = []string{"high"}
	title, body := findingMessage(in, links{})
	if !strings.HasPrefix(title, "Patch soon: ") {
		t.Errorf("title = %q", title)
	}
	for _, want := range []string{"Escalated: high severity\nDetails over two lines\n", "(running 1.82.0)",
		"No fixed version known yet", "Affectedness could not be verified"} {
		if !strings.Contains(body, want) {
			t.Errorf("body %q lacks %q", body, want)
		}
	}
	if strings.Contains(body, "https://") {
		t.Errorf("links without a public URL: %q", body)
	}

	count := func(n int) *int { return &n }
	for _, c := range []struct {
		known   *int
		cleanIn string
		want    string
	}{
		{count(2), "1.83.9", "Fix: upgrade to 1․83․9 (1․83․7 fixes this but has 2 known vulnerabilities; 1․83․9 has none known)"},
		{count(1), "1.83.7", "Fix: upgrade to 1․83․7 or later (it has 1 other known vulnerability)"},
		{count(3), "", "Fix: upgrade to 1․83․7 or later (it has 3 other known vulnerabilities)"},
		{count(0), "", "Fix: upgrade to 1․83․7 or later"},
	} {
		in := sampleInput()
		in.finding.FixKnown, in.finding.CleanIn = c.known, c.cleanIn
		if _, body := findingMessage(in, links{}); !strings.HasSuffix(body, "\n"+c.want) {
			t.Errorf("fix known %d, clean %q: body %q lacks %q", *c.known, c.cleanIn, body, c.want)
		}
	}
}

func TestFindingMessage_capKeepsLinks(t *testing.T) {
	in := sampleInput()
	in.vuln.Summary = strings.Repeat("a", 5000)
	l := findingLinks("https://radar.example.org", []byte("k"), in.finding)
	title, body := findingMessage(in, l)
	if n := runes(title) + runes(body); n > maxText {
		t.Errorf("length = %d, want <= %d", n, maxText)
	}
	if !strings.Contains(body, "a…\n") || !strings.Contains(body, "\nDetails: "+l.details+"\n") ||
		!strings.HasSuffix(body, "\nMute: "+l.mute) {
		t.Errorf("body = %q", body)
	}

	// No room for a summary: it goes, then the title is clipped.
	in.product.Name = strings.Repeat("P", 2000)
	title, body = findingMessage(in, l)
	if n := runes(title) + runes(body); n > maxText {
		t.Errorf("length = %d", n)
	}
	if strings.Contains(body, "aaa") || !strings.HasSuffix(title, "…") || !strings.HasSuffix(body, l.mute) {
		t.Errorf("title %q body %q", title, body)
	}
}

func TestReason(t *testing.T) {
	for trigger, want := range map[string]string{
		"exploit":     "public exploit available",
		"compromised": "release reported as compromised",
		"high":        "high severity",
		"odd:thing":   "odd∶thing",
	} {
		if got := reason(trigger, store.Signal{}); got != want {
			t.Errorf("reason(%q) = %q, want %q", trigger, got, want)
		}
	}
	if triggerRank("odd") != len(strength) || triggerRank("kev") != 1 {
		t.Error("triggerRank")
	}
}

func TestBaselineMessage(t *testing.T) {
	var listed []listedFinding
	for i := range 7 {
		listed = append(listed, listedFinding{finding: store.Finding{VulnID: fmt.Sprintf("CVE-2026-%d", i)},
			summary: strings.Repeat("s", 500)})
	}
	listed[0].summary = ""
	title, body := baselineMessage(store.Product{Name: "LiteLLM"}, levelCounts{now: 7, watch: 2}, listed)
	if title != "Radar watches LiteLLM" {
		t.Errorf("title = %q", title)
	}
	lines := strings.Split(body, "\n")
	if lines[0] != "Open findings: 7 now, 0 soon, 2 watch" || lines[1] != "Patch now:" || lines[2] != "- CVE-2026-0" ||
		len(lines) != 8 || lines[7] != "…and 2 more" {
		t.Errorf("lines = %q", lines)
	}
	if runes(title)+runes(body) > maxText {
		t.Error("too long")
	}
	_, body = baselineMessage(store.Product{Name: "PHP"}, levelCounts{}, nil)
	if body != "No open findings." {
		t.Errorf("empty body = %q", body)
	}
}

func TestFitLines(t *testing.T) {
	if got := fitLines("t", []string{"a", "b"}); got != "a\nb" {
		t.Errorf("fit = %q", got)
	}
	if got := fitLines(strings.Repeat("t", maxText-3), []string{"aaaa", "b"}); got != "…a…" {
		t.Errorf("overfull = %q", got)
	}
	// 100 lines of 19 characters under a 1-character title: 49 fit beside the "…and 51 more" line.
	var lines []string
	for i := range 100 {
		lines = append(lines, fmt.Sprintf("line %014d", i))
	}
	got := fitLines("t", lines)
	if want := strings.Join(lines[:49], "\n") + "\n…and 51 more"; got != want {
		t.Errorf("overflow = %q, want %q", got, want)
	}
	if runes("t")+runes(got) > maxText {
		t.Errorf("overflow length %d", runes("t")+runes(got))
	}
	if got := clip("abc", 0); got != "" {
		t.Errorf("clip 0 = %q", got)
	}
}
