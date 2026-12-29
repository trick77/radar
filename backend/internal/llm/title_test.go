package llm

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/trick77/toolkit/llmwire"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
)

// untitled stores a vuln without a summary and an open finding on it.
func (e *env) untitled(id, details string) {
	e.t.Helper()
	if _, _, err := e.st.UpsertAdvisory(e.t.Context(), source.Advisory{Source: "osv", ID: id, Details: details,
		Severity: source.SeverityHigh}, e.now); err != nil {
		e.t.Fatal(err)
	}
	e.finding(id, store.LevelSoon)
}

// titleCalls is how many titles were asked for since the last call.
func (e *env) titleCalls() int {
	n := 0
	for _, c := range e.chat.calls {
		if c.kind == KindTitle {
			n++
		}
	}
	e.chat.calls = nil
	return n
}

func TestTitle(t *testing.T) {
	e := newEnv(t, 0)
	e.untitled("CVE-2026-1", "Stack guard bypass in nptl.")
	e.advisory("CVE-2026-2", "Has a summary.") // from its source
	e.finding("CVE-2026-2", store.LevelNow)
	e.untitled("CVE-2026-3", " \n") // nothing to write from
	e.chat.answers = map[string]string{KindTitle: "Stack guard bypass in nptl.\n"}
	e.run()
	if first := e.chat.calls[0]; first.kind != KindTitle || !strings.Contains(first.user, "Stack guard bypass") ||
		strings.Contains(first.user, "CVE-2026-1") {
		t.Errorf("first call = %+v", first)
	}
	if n := e.titleCalls(); n != 1 {
		t.Errorf("titles asked = %d, want 1", n)
	}
	if o, ok := e.output("CVE-2026-1", KindTitle); !ok || o.Output != "Stack guard bypass in nptl" || o.Model != "fake-model" {
		t.Errorf("title = %+v, %v", o, ok)
	}
	for _, id := range []string{"CVE-2026-2", "CVE-2026-3"} {
		if o, ok := e.output(id, KindTitle); ok {
			t.Errorf("%s has a title: %+v", id, o)
		}
	}

	e.run()
	if n := e.titleCalls(); n != 0 {
		t.Errorf("unchanged text asked again: %d", n)
	}
	e.untitled("CVE-2026-1", "Another flaw entirely.")
	e.chat.answers[KindTitle] = "Another flaw in nptl"
	e.run()
	if o, _ := e.output("CVE-2026-1", KindTitle); e.titleCalls() != 1 || o.Output != "Another flaw in nptl" {
		t.Errorf("title after a new text = %+v", o)
	}
	// The model's word that the text names no flaw is an answer, kept until the text changes.
	e.untitled("CVE-2026-1", "See the vendor's page.")
	e.chat.answers[KindTitle] = ` "" `
	e.run()
	e.run()
	if o, ok := e.output("CVE-2026-1", KindTitle); e.titleCalls() != 1 || !ok || o.Output != "" {
		t.Errorf("title of a text without a flaw = %+v", o)
	}
}

func TestTitle_refusedRestsAlone(t *testing.T) {
	e := newEnv(t, 0)
	e.untitled("CVE-2026-1", "Stack guard bypass.")
	e.chat.answers = map[string]string{KindTitle: "**Stack guard bypass**"}
	e.run()
	if _, ok := e.output("CVE-2026-1", KindTitle); ok || e.titleCalls() != 1 {
		t.Error("a title with markup was kept")
	}
	if _, ok := e.output("CVE-2026-1", KindPlain); !ok {
		t.Error("a refused title held up the texts")
	}
	e.chat.answers[KindTitle] = "Stack guard bypass"
	e.run()
	if n := e.titleCalls(); n != 0 {
		t.Errorf("asked again within the pause: %d", n)
	}
	e.now = e.now.Add(failPause)
	e.run()
	if o, _ := e.output("CVE-2026-1", KindTitle); o.Output != "Stack guard bypass" {
		t.Errorf("title after the pause = %+v", o)
	}
}

func TestTitle_budget(t *testing.T) {
	e := newEnv(t, 1)
	for i := range DefaultMaxTitles + 3 {
		e.untitled(fmt.Sprintf("CVE-2026-%d", i+1), "Stack guard bypass.")
	}
	e.chat.answers = map[string]string{KindTitle: "Stack guard bypass"}
	for i, want := range []int{DefaultMaxTitles, 3, 0} {
		e.run()
		if n := e.titleCalls(); n != want {
			t.Errorf("run %d: titles asked = %d, want %d", i, n, want)
		}
	}
	e.untitled("CVE-2026-99", "Stack guard bypass.")
	e.chat.errs = []error{fmt.Errorf("call: %w", llmwire.ErrRateLimited)}
	if err := e.s.Run(t.Context()); !errors.Is(err, llmwire.ErrRateLimited) || len(e.chat.calls) != 1 {
		t.Errorf("Run = %v after %d calls, want rate limited after 1", err, len(e.chat.calls))
	}
}

func TestTitle_modelDown(t *testing.T) {
	e := newEnv(t, 1)
	for i := range maxTitleFailures + 2 {
		e.untitled(fmt.Sprintf("CVE-2026-%d", i+1), "Stack guard bypass.")
		e.chat.errs = append(e.chat.errs, errors.New("upstream 502"))
	}
	e.run()
	if n := e.titleCalls(); n != maxTitleFailures {
		t.Errorf("titles asked = %d, want %d", n, maxTitleFailures)
	}
	e.chat.errs = nil
	e.run() // the failed ones rest, the others get their turn
	if n := e.titleCalls(); n != 2 {
		t.Errorf("titles asked in the next run = %d, want 2", n)
	}
}

func TestCheckTitle(t *testing.T) {
	ids := []string{"GO-2026-0001", "CVE-2026-1"}
	for raw, want := range map[string]string{
		"Out-of-bounds write in bccomp() via crafted operand and scale": "Out-of-bounds write in bccomp() via crafted operand and scale",
		`"Header leak in the proxy."`:                                   "Header leak in the proxy",
		`Injection through the "q" parameter`:                           `Injection through the "q" parameter`,
		"TLS 1.3 session\u202e reuse":                                   "TLS 1.3 session reuse",
		`""`:                                                            "",
	} {
		if got, err := checkTitle(raw, ids); err != nil || got != want {
			t.Errorf("%q = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", " \n", "Header leak\nin the proxy", strings.Repeat("overflow ", 11), "Leak in `foo`",
		"<b>Header leak</b>", "Header leak (cve-2026-77)", "GO-2026-0001 header leak", "Header leak in 1.82.0", "None", "1 2"} {
		if got, err := checkTitle(raw, ids); err == nil {
			t.Errorf("%q kept as %q", raw, got)
		}
	}
}
