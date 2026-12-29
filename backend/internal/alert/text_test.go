package alert

import (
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

// A summary too long for a message drops findings to patch from the end, then those to shield; it never drops a
// finding without counting it and leaves no heading without one.
func TestSummaryMessage_cut(t *testing.T) {
	text := strings.Repeat("s", 135)
	list := func(nNow, nShield int) (out []listedFinding) {
		for i := range nNow + nShield {
			id := "CVE-1-" + string(rune('A'+i))
			out = append(out, listedFinding{finding: store.Finding{VulnID: id}, summary: text, shield: i >= nNow})
		}
		return out
	}
	line := func(id string) string { return "\n- CVE-1-" + id + " " + text }
	const shield, now = "\nNo fix yet, take offline or shield:", "\nPatch now:"
	for _, tt := range []struct {
		name         string
		nNow, nShie  int
		notes        []string
		title, wants string
	}{
		{"both cut", 5, 2, nil, "T", shield + line("F") + line("G") + now + line("A") + line("B") + line("C") + line("D") +
			"\n…and 1 more"},
		{"over the cap and cut", 7, 2, nil, "T", shield + line("H") + line("I") + now + line("A") + line("B") + line("C") +
			line("D") + "\n…and 3 more"},
		{"nothing to patch fits", 5, 7, []string{strings.Repeat("n", 100)}, "T", "\n" + strings.Repeat("n", 100) + shield +
			line("F") + line("G") + line("H") + line("I") + line("J") + "\n…and 2 more" + "\n…and 5 to patch now"},
		{"only to patch", 7, 0, nil, "T", now + line("A") + line("B") + line("C") + line("D") + line("E") + "\n…and 2 more"},
		{"no finding fits", 1, 1, nil, strings.Repeat("T", 860), "\n…and 1 to shield\n…and 1 to patch now"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			title, body := summaryMessage(store.Product{}, tt.title, levelCounts{now: tt.nNow, noFix: tt.nShie}, list(tt.nNow, tt.nShie), tt.notes)
			counts := levelCounts{now: tt.nNow, noFix: tt.nShie}
			if want := "Open findings: " + counts.String() + tt.wants; body != want {
				t.Errorf("body =\n%s\nwant\n%s", body, want)
			}
			if n := runes(title) + runes(body); n > maxText {
				t.Errorf("length = %d", n)
			}
		})
	}
	if _, body := summaryMessage(store.Product{}, strings.Repeat("T", maxText-10), levelCounts{now: 1}, list(1, 0), nil); runes(body) != 10 {
		t.Errorf("body = %q", body)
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
}
