package llm

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"unicode/utf8"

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

// A refused answer rests until the details change, across the pause and a restart; it holds up nothing else.
func TestTitle_refused(t *testing.T) {
	e := newEnv(t, 0)
	e.untitled("CVE-2026-1", "Stack guard bypass.")
	e.chat.answers = map[string]string{KindTitle: "Fixed in 1.2.3"}
	e.run()
	if o, ok := e.output("CVE-2026-1", KindTitle); !ok || o.Output != "" || e.titleCalls() != 1 {
		t.Errorf("refused title = %+v, %v", o, ok)
	}
	if _, ok := e.output("CVE-2026-1", KindPlain); !ok {
		t.Error("a refused title held up the texts")
	}
	e.chat.answers[KindTitle] = "Stack guard bypass"
	e.now = e.now.Add(failPause)
	e.s = New(e.s.o)
	e.run()
	if n := e.titleCalls(); n != 0 {
		t.Errorf("the same text asked about again: %d", n)
	}
	e.untitled("CVE-2026-1", "Stack guard bypass in nptl.")
	e.run()
	if o, _ := e.output("CVE-2026-1", KindTitle); o.Output != "Stack guard bypass" {
		t.Errorf("title of the new text = %+v", o)
	}
}

// An answer that is too long is asked for once more, shorter; one too long again is cut at a word and kept.
func TestTitle_tooLongAskedAgain(t *testing.T) {
	long := "Out-of-bounds write " + strings.Repeat("in the decoder ", 6) + "via crafted input"
	e := newEnv(t, 0)
	e.untitled("CVE-2026-1", "Stack guard bypass.")
	e.chat.answers = map[string]string{KindTitle: long, KindTitle + " again": "Out-of-bounds write in the decoder"}
	e.run()
	if o, _ := e.output("CVE-2026-1", KindTitle); o.Output != "Out-of-bounds write in the decoder" {
		t.Errorf("title = %+v", o)
	}
	if n := e.titleCalls(); n != 2 {
		t.Errorf("titles asked = %d, want 2", n)
	}
	var logs bytes.Buffer
	e.s.o.Log = slog.New(slog.NewTextHandler(&logs, nil))
	e.untitled("CVE-2026-2", "Heap overflow.")
	e.chat.answers[KindTitle+" again"] = long
	e.run()
	if n := e.titleCalls(); n != 2 {
		t.Errorf("titles asked = %d, want 2", n)
	}
	o, _ := e.output("CVE-2026-2", KindTitle)
	kept, cut := strings.CutSuffix(o.Output, "…")
	if !cut || utf8.RuneCountInString(o.Output) > maxTitle || !strings.HasPrefix(long, kept+" ") {
		t.Errorf("title too long twice = %q, want %q cut at a word", o.Output, long)
	}
	if want := fmt.Sprintf("level=INFO msg=\"llm title cut\" vuln=CVE-2026-2 runes=%d\n", len(long)); !strings.HasSuffix(logs.String(), want) ||
		strings.Contains(logs.String(), "refused") {
		t.Errorf("log = %q, want %q", logs.String(), want)
	}
	e.run()
	if n := e.titleCalls(); n != 0 {
		t.Errorf("a cut title asked for again: %d", n)
	}
}

// A cut title keeps the rules of any other; what cannot be cut at a word is refused. Neither is asked for again.
func TestTitle_cutRefused(t *testing.T) {
	filler := strings.Repeat(" in the decoder", 6)
	for name, long := range map[string]string{
		"advisory id": "Overflow of CVE-2026-77" + filler,
		"version":     "Overflow in 1.82.0" + filler,
		"no space":    strings.Repeat("overflow", 12) + filler,
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, 0)
			var logs bytes.Buffer
			e.s.o.Log = slog.New(slog.NewTextHandler(&logs, nil))
			e.untitled("CVE-2026-1", "Stack guard bypass.")
			e.chat.answers = map[string]string{KindTitle: long}
			e.run()
			e.run()
			if n := e.titleCalls(); n != 2 {
				t.Errorf("titles asked = %d, want 2", n)
			}
			if o, ok := e.output("CVE-2026-1", KindTitle); !ok || o.Output != "" {
				t.Errorf("title = %+v, %v; want an empty one", o, ok)
			}
			want := fmt.Sprintf("level=WARN msg=\"llm title refused\" vuln=CVE-2026-1 runes=%d ", len(long))
			if strings.Count(logs.String(), want) != 1 || strings.Contains(logs.String(), "title cut") {
				t.Errorf("log = %q, want %q once", logs.String(), want)
			}
		})
	}
}

func TestCutTitle(t *testing.T) {
	head := strings.Repeat("overflow ", 9) // 81 runes, the space included
	for in, want := range map[string]string{
		head + "decoder and more": head + "decoder…",
		// The word and its "…" just fit, and just do not.
		head + "decoders and more":                  head + "decoders…",
		head + "decoders1 and more":                 strings.TrimSpace(head) + "…",
		head + "a, something":                       head + "a…",
		head + "a ( something":                      head + "a…",
		head + `a: " something`:                     head + "a…",
		head + "a() something":                      head + "a()…",
		strings.Repeat("überlauf ", 11):             strings.TrimSpace(strings.Repeat("überlauf ", 10)) + "…",
		strings.Repeat("x", maxTitle) + " y":        "",
		"<b>" + head + "in the decoder</b>":         "",
		"overflow " + strings.Repeat("x", maxTitle): "", // one word says nothing
	} {
		got, err := cutTitle(strings.TrimSpace(in), nil)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%q = %q, %v; want %q", in, got, err, want)
		}
		if n := utf8.RuneCountInString(got); n > maxTitle {
			t.Errorf("%q is %d runes long", got, n)
		}
	}
}

// A summary that is a whole description (NVD) is no title: one is written from it, or from the details beside it.
func TestTitle_ofADescription(t *testing.T) {
	desc := strings.TrimSpace(strings.Repeat("The decoder writes past its buffer. ", 6))
	if TitleText(store.Vuln{Summary: "Header leak", Details: "More."}) != "" ||
		TitleText(store.Vuln{Summary: "two\nlines"}) != "two\nlines" ||
		TitleText(store.Vuln{Summary: desc}) != desc || TitleText(store.Vuln{Summary: desc, Details: "More."}) != "More." ||
		TitleText(store.Vuln{}) != "" {
		t.Error("TitleText")
	}
	e := newEnv(t, 0)
	if _, _, err := e.st.UpsertAdvisory(t.Context(), source.Advisory{Source: "nvd", ID: "CVE-2026-1", Summary: desc,
		Severity: source.SeverityHigh}, e.now); err != nil {
		t.Fatal(err)
	}
	e.finding("CVE-2026-1", store.LevelNow)
	e.chat.answers = map[string]string{KindTitle: "Out-of-bounds write in the decoder"}
	e.run()
	e.run()
	if o, _ := e.output("CVE-2026-1", KindTitle); o.Output != "Out-of-bounds write in the decoder" ||
		o.InputHash != TitleHash(desc) || e.titleCalls() != 1 {
		t.Errorf("title of a description = %+v", o)
	}
}

// A title the rules before wrote holds; one they left empty is asked for again, once.
func TestTitle_rulesBefore(t *testing.T) {
	for _, rules := range []string{"", " rules 2"} {
		t.Run("rules"+rules, func(t *testing.T) {
			e := newEnv(t, 0)
			e.untitled("CVE-2026-1", "Stack guard bypass.")
			e.untitled("CVE-2026-2", "Heap overflow.")
			for id, out := range map[string]string{"CVE-2026-1": "Stack guard bypass", "CVE-2026-2": ""} {
				v, _, err := e.st.Vuln(t.Context(), id)
				if err != nil {
					t.Fatal(err)
				}
				if err := e.st.PutLLMOutput(t.Context(), store.LLMOutput{VulnID: id, Kind: KindTitle, Model: "old",
					InputHash: inputHash(append(titleInput(v.Details), rules...)), Output: out, CreatedAt: e.now}); err != nil {
					t.Fatal(err)
				}
			}
			e.chat.answers = map[string]string{KindTitle: "Heap overflow in the parser"}
			e.run()
			e.run()
			if n := e.titleCalls(); n != 1 {
				t.Errorf("titles asked = %d, want 1", n)
			}
			if o, _ := e.output("CVE-2026-1", KindTitle); o.Output != "Stack guard bypass" || o.Model != "old" {
				t.Errorf("kept title = %+v", o)
			}
			if o, _ := e.output("CVE-2026-2", KindTitle); o.Output != "Heap overflow in the parser" {
				t.Errorf("title asked again = %+v", o)
			}
		})
	}
}

// A failed call stores nothing: the vuln is asked about again after the pause.
func TestTitle_failedCallRests(t *testing.T) {
	e := newEnv(t, 0)
	e.untitled("CVE-2026-1", "Stack guard bypass.")
	e.chat.answers = map[string]string{KindTitle: "Stack guard bypass"}
	e.chat.errs = []error{errors.New("upstream 502")}
	e.run()
	e.chat.errs = nil
	e.run()
	if _, ok := e.output("CVE-2026-1", KindTitle); ok || e.titleCalls() != 1 {
		t.Error("asked again within the pause")
	}
	e.now = e.now.Add(failPause)
	e.run()
	if o, _ := e.output("CVE-2026-1", KindTitle); o.Output != "Stack guard bypass" || o.InputHash != TitleHash("Stack guard bypass.") {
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
		"Prototype pollution via __proto__ in merge()":                  "Prototype pollution via __proto__ in merge()",
		"__proto__ pollution through __proto__":                         "__proto__ pollution through __proto__",
		"Stored XSS via <script> in the comment field":                  "Stored XSS via <script> in the comment field",
		"Injection via filter[] and {{template}} | $(cmd) #anchor":      "Injection via filter[] and {{template}} | $(cmd) #anchor",
		"DSA-signature forgery in verify()":                             "DSA-signature forgery in verify()",
		"Admin port bound to 0.0.0.0 by default":                        "Admin port bound to 0.0.0.0 by default",
		"Path traversal via ..":                                         "Path traversal via ..",
		"Wildcard match of *.example.com":                               "Wildcard match of *.example.com",
		"**Header leak in the proxy.**":                                 "Header leak in the proxy",
		"## *Header leak*":                                              "Header leak",
		`"__Header leak__"`:                                             "Header leak",
		"`Header leak`":                                                 "Header leak",
		"Leak in `foo` via **bar**":                                     "Leak in foo via bar",
	} {
		if got, err := checkTitle(raw, ids); err != nil || got != want {
			t.Errorf("%q = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", " \n", "Header leak\nin the proxy", strings.Repeat("overflow ", 11), "[Header leak](https://x.example)",
		"<b>Header leak</b>", "Header leak (cve-2026-77)", "Header leak, GHSA-aaaa-bbbb-cccc", "``` Header leak", "GO-2026-0001 header leak", "Header leak in 1.82.0", "None", "1 2"} {
		if got, err := checkTitle(raw, ids); err == nil {
			t.Errorf("%q kept as %q", raw, got)
		}
	}
}
