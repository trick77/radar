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
