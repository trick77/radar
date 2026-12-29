// Package llm writes a language model's short texts about vulns with open findings: "in plain words", "what an
// attacker needs" and a title for a vuln whose sources give none. The texts are for display only; nothing reads them to decide levels, alerts or matches.
package llm

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/toolkit/llmwire"

	"github.com/trick77/radar/internal/store"
)

// DefaultMaxPerRun is how many vulns one Run writes texts for when Options.MaxPerRun is not set.
const DefaultMaxPerRun = 5

// callTimeout bounds one model call.
const callTimeout = 2 * time.Minute

// Chat is the one call the summariser needs; Wire adapts an llmwire client to it.
type Chat interface {
	// Complete sends one system and one user message and returns the answer and the model that wrote it.
	Complete(ctx context.Context, system, user string, maxTokens int) (text, model string, err error)
}

// Options configures a Summariser.
type Options struct {
	Store *store.Store
	Chat  Chat
	// Log defaults to slog.Default().
	Log *slog.Logger
	// Now defaults to time.Now.
	Now func() time.Time
	// MaxPerRun caps the vulns one Run writes texts for; DefaultMaxPerRun when 0 or less.
	MaxPerRun int
	// MaxTitles caps the titles one Run asks for, failures included; DefaultMaxTitles when 0 or less.
	MaxTitles int
	// OnChange is called at the end of a Run that wrote a text; may be nil.
	OnChange func()
}

// failPause is how long a vuln whose texts failed is skipped, so the next ones are reached.
const failPause = 6 * time.Hour

// attemptsPerSlot caps the vulns one Run asks about at this many times MaxPerRun, failures included.
const attemptsPerSlot = 3

// Summariser writes the texts; see Run.
type Summariser struct {
	o Options
	// failed maps a vuln whose texts failed (its titleKey: its title) to when; in memory, a restart tries it again.
	mu     sync.Mutex
	failed map[string]time.Time
}

// New returns a Summariser with o's defaults filled in.
func New(o Options) *Summariser {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MaxPerRun <= 0 {
		o.MaxPerRun = DefaultMaxPerRun
	}
	if o.MaxTitles <= 0 {
		o.MaxTitles = DefaultMaxTitles
	}
	return &Summariser{o: o, failed: map[string]time.Time{}}
}

// Run writes the missing or outdated titles (titles, with a budget of their own), then the
// missing or outdated texts for vulnerabilities with open findings, at most MaxPerRun
// vulnerabilities per call, most urgent level first. A text is outdated when the hash of its input differs from the
// stored one. A failed or empty answer stores nothing, is logged once per vuln and does not count against
// MaxPerRun; the vuln is then skipped for six hours so the next ones are reached. At most 3×MaxPerRun vulns are
// asked about per call, failures included. A rate limit ends the run with an error.
func (s *Summariser) Run(ctx context.Context) error {
	ids, err := s.openVulns(ctx)
	if err != nil {
		return err
	}
	written, worked, attempts := 0, 0, 0
	defer func() {
		if written > 0 && s.o.OnChange != nil {
			s.o.OnChange()
		}
	}()
	if written, err = s.titles(ctx, ids); err != nil {
		return err
	}
	for _, id := range ids {
		if worked >= s.o.MaxPerRun || attempts >= attemptsPerSlot*s.o.MaxPerRun {
			break
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.pausing(id) {
			continue
		}
		n, did, failed, err := s.vuln(ctx, id)
		written += n
		if did {
			attempts++
		}
		if failed {
			s.fail(id)
		} else if did {
			worked++
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// pausing reports whether a vuln failed less than failPause ago; an older failure is forgotten.
func (s *Summariser) pausing(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.failed[id]
	if !ok {
		return false
	}
	if s.o.Now().Sub(at) < failPause {
		return true
	}
	delete(s.failed, id)
	return false
}

// fail records a vuln's failure now.
func (s *Summariser) fail(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failed[id] = s.o.Now()
}

// openVulns lists the ids of the vulns with an open finding, most urgent level first.
func (s *Summariser) openVulns(ctx context.Context) ([]string, error) {
	fs, err := s.o.Store.Findings(ctx, store.FindingQuery{})
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var ids []string
	for _, f := range fs {
		if !seen[f.VulnID] {
			seen[f.VulnID] = true
			ids = append(ids, f.VulnID)
		}
	}
	return ids, nil
}

// vuln writes the vuln's missing or outdated texts. It returns how many it wrote, whether the model was asked at
// all and whether an answer failed or came back empty; the error is a store fault, a rate limit or the context's
// end.
func (s *Summariser) vuln(ctx context.Context, id string) (written int, asked, failed bool, err error) {
	v, ok, err := s.o.Store.Vuln(ctx, id)
	if err != nil || !ok {
		return 0, false, false, err
	}
	in, err := buildInput(ctx, s.o.Store, v)
	if err != nil {
		return 0, false, false, err
	}
	data, err := in.encode()
	if err != nil {
		return 0, false, false, err
	}
	hash := inputHash(data)
	var todo []string
	for _, kind := range kinds {
		have, ok, err := s.o.Store.LLMOutput(ctx, v.ID, kind)
		if err != nil {
			return 0, false, false, err
		}
		if !ok || have.InputHash != hash {
			todo = append(todo, kind)
		}
	}
	if len(todo) == 0 {
		return 0, false, false, nil
	}
	user := userPrompt(data)
	for _, kind := range todo {
		text, model, err := s.ask(ctx, kind, user)
		if err != nil {
			if errors.Is(err, llmwire.ErrRateLimited) {
				return written, true, false, fmt.Errorf("llm: rate limited at %s: %w", v.ID, err)
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return written, true, false, ctxErr
			}
			// One line per vuln and run: the next kind would most likely fail the same way.
			s.o.Log.Warn("llm text not written", "vuln", v.ID, "kind", kind, logging.Err(err))
			return written, true, true, nil
		}
		if err := s.o.Store.PutLLMOutput(ctx, store.LLMOutput{VulnID: v.ID, Kind: kind, Model: model,
			InputHash: hash, Output: text, CreatedAt: s.o.Now()}); err != nil {
			return written, true, false, err
		}
		written++
	}
	return written, true, false, nil
}

// errEmpty is an answer with no text left after cleaning.
var errEmpty = errors.New("empty answer")

// ask asks the model for one kind and returns the cleaned answer.
func (s *Summariser) ask(ctx context.Context, kind, user string) (text, model string, err error) {
	lim := limits[kind]
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	raw, model, err := s.o.Chat.Complete(cctx, systemPrompt(kind), user, lim.tokens)
	if err != nil {
		return "", "", err
	}
	text = clean(raw, lim.runes)
	if text == "" {
		return "", "", errEmpty
	}
	return text, model, nil
}

// Wire is a Chat on an llmwire client.
type Wire struct {
	Client *llmwire.Client
	// Model is the registry id asked for; it is also the model reported when the answer names none.
	Model string
}

// Complete sends one plain-text chat call.
func (w Wire) Complete(ctx context.Context, system, user string, maxTokens int) (text, model string, err error) {
	resp, _, err := w.Client.Chat(ctx, llmwire.ChatRequest{
		Model:           w.Model,
		Messages:        []llmwire.Message{llmwire.System(system), llmwire.User(user)},
		Reasoning:       llmwire.ReasoningBalanced(),
		MaxAnswerTokens: &maxTokens,
		BestEffort:      true,
	})
	if err != nil {
		return "", "", err
	}
	return resp.Content, cmp.Or(resp.Model, w.Model), nil
}

// FromEnv builds the Chat for model with llmwire's own environment handling (LLMWIRE_<PROVIDER>_API_KEY and the
// provider's endpoint variables). No model or a missing key variable is no LLM (nil, nil): everything else works
// without one.
func FromEnv(model string, cfg llmwire.Config) (Chat, error) {
	if model == "" {
		return nil, nil
	}
	c, err := llmwire.FromEnv(model, cfg)
	var missing *llmwire.MissingEnvError
	if errors.As(err, &missing) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return Wire{Client: c, Model: model}, nil
}
