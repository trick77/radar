package alert

import (
	"strings"
	"testing"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
)

// The language model's title is for the UI's rows: a push and the hook say what the source wrote.
func TestTitleIsNeverSent(t *testing.T) {
	e := newEnv(t)
	e.a.o.Hook = true
	own := e.ownImage("radar")
	e.baselined("litellm")
	ctx := t.Context()
	for _, id := range []string{"GHSA-1", "CVE-2026-1"} {
		if _, _, err := e.st.UpsertAdvisory(ctx, source.Advisory{Source: "osv", ID: id,
			Details: "Stack guard bypass. More.", Severity: source.SeverityCritical}, e.now); err != nil {
			t.Fatal(err)
		}
		if err := e.st.PutLLMOutput(ctx, store.LLMOutput{VulnID: id, Kind: "title", Output: "MODEL TITLE",
			CreatedAt: e.now}); err != nil {
			t.Fatal(err)
		}
	}
	e.ownFinding(own, "GHSA-1", store.LevelNow, "0.23.0", "critical")
	e.finding("litellm", "CVE-2026-1", store.LevelNow, false, "critical")
	e.run()
	e.wantPushes(2)
	for _, m := range e.snd.sent {
		if !strings.Contains(m.Body, "Stack guard bypass") || strings.Contains(m.Title+m.Body, "MODEL TITLE") {
			t.Errorf("push = %+v", m)
		}
	}
	if h := e.wantHooks(1); strings.Contains(h[0].Payload, "MODEL TITLE") {
		t.Errorf("hook = %s", h[0].Payload)
	}
	if texts, err := e.st.UnsentHookTexts(ctx, 10); err != nil || len(texts) != 0 {
		t.Errorf("hook texts = %+v, %v", texts, err)
	}
}
