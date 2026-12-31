// Package composehook queues hook deliveries for the third-party images an own compose stack starts: one per open now
// or soon finding that can be patched, once the registry holds the fixed version's tag of the running variant. It goes
// by the stored state, not by alerts, so findings alerted long ago are pushed too.
package composehook

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/radar/internal/inventory"
	"github.com/trick77/radar/internal/patch"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
)

// Ecosystem marks a finding of a third-party image in the hook payload.
const Ecosystem = "compose-image"

const (
	// recheck is how long a finding waits for its tag before the registry is asked again.
	recheck = time.Hour
	// registryTimeout bounds one read of a repository's tags.
	registryTimeout = 60 * time.Second
	// maxField is the longest text field the receiver takes, in runes.
	maxField = 300
	// findingsPerDelivery keeps a delivery of findings well under the 256 KiB the receiver takes: a finding is a few
	// hundred bytes, which leaves each more than 2.5 KiB.
	findingsPerDelivery = 100
)

// Lister reads a repository's version tags; *registry.Client is one.
type Lister interface {
	Versions(ctx context.Context, repository string, valid func(tag string) (string, bool),
		less func(a, b string) bool) ([]string, bool, error)
}

// Options configure a Pass.
type Options struct {
	Store     *store.Store
	Registry  Lister           // nil (offline) = Run does nothing
	Hook      bool             // false (no hook endpoint) = Run does nothing
	PublicURL string           // base of the finding's url, "" leaves it out
	DropAfter time.Duration    // hosts silent this long do not count
	Log       *slog.Logger     // nil = discard
	Now       func() time.Time // nil = time.Now
}

// Pass queues the compose-image hook deliveries; its state is in the store.
type Pass struct{ o Options }

// New returns a Pass for o.
func New(o Options) *Pass {
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Pass{o: o}
}

// hookFinding is one finding of the payload, the same JSON as package alert's.
type hookFinding struct {
	Repo      string   `json:"repo"`
	Image     string   `json:"image"`
	ProductID string   `json:"product_id"`
	VulnID    string   `json:"vuln_id"`
	Level     string   `json:"level"`
	Triggers  []string `json:"triggers"`
	Ecosystem string   `json:"ecosystem"`
	Package   string   `json:"package"`
	Version   string   `json:"version"`
	FixedIn   string   `json:"fixed_in"`
	Running   string   `json:"running"`
	URL       string   `json:"url"`
}

// hookPayload is the JSON body of a delivery.
type hookPayload struct {
	Schema   int           `json:"schema"`
	Findings []hookFinding `json:"findings"`
}

// key identifies what is pushed once: a finding's fix for an image of a repo's stack.
type key struct{ repo, image, vulnID, fixedIn string }

func keyOf(h store.HookCompose) key { return key{h.Repo, h.Image, h.VulnID, h.FixedIn} }

// owed is a finding the hook is to hear of, tag the registry's tag with its fix once known.
type owed struct {
	key
	f     store.Finding
	query tagQuery
	tag   string
}

// row is o as stored, checked at now.
func (o owed) row(now time.Time) store.HookCompose {
	return store.HookCompose{Repo: o.repo, Image: o.image, VulnID: o.vulnID, FixedIn: o.fixedIn, Level: o.f.Level,
		Tag: o.tag, CheckedAt: now}
}

// tagQuery is one question to a registry: the lowest tag of the variant (prefix and suffix) in repository carrying
// fixedIn, within the release line a floating tag follows ("" = any).
type tagQuery struct {
	repository, prefix, line, suffix, fixedIn string
	scheme                                    vercmp.Scheme
}

// Run queues the deliveries, apart by repo, for the owed findings whose tag is out and not pushed yet at their level.
// The others wait and are looked up again after an hour. What was pushed of a vuln without an open finding is forgotten
// first, so one that opens again is pushed again. Only a store error is returned; a cancelled ctx is none.
func (p *Pass) Run(ctx context.Context) error {
	if !p.o.Hook || p.o.Registry == nil {
		return nil
	}
	if err := p.o.Store.PruneHookComposes(ctx); err != nil {
		return err
	}
	now := p.o.Now()
	items, err := p.owed(ctx, now)
	if err != nil {
		return err
	}
	if len(items) > 0 {
		due, err := p.due(ctx, items, now)
		if err != nil {
			return err
		}
		if cancelled(ctx) {
			return nil
		}
		if err := p.queue(ctx, due, now); err != nil {
			return err
		}
	}
	keep := make([]store.HookCompose, 0, len(items))
	for _, it := range items {
		keep = append(keep, it.row(now))
	}
	return p.o.Store.DeleteWaitingHookComposes(ctx, keep)
}

// cancelled reports whether ctx has ended: Run then stops without an error, the next pass picks up the rest.
func cancelled(ctx context.Context) bool { return ctx.Err() != nil }

// owed lists the findings the hook is to hear of, one per key (the highest level of several), ordered by key.
func (p *Pass) owed(ctx context.Context, now time.Time) ([]owed, error) {
	containers, err := p.o.Store.ComposeOwned(ctx, now.Add(-p.o.DropAfter))
	if err != nil || len(containers) == 0 {
		return nil, err
	}
	products, err := p.o.Store.Products(ctx)
	if err != nil {
		return nil, err
	}
	findings, err := p.o.Store.Findings(ctx, store.FindingQuery{})
	if err != nil {
		return nil, err
	}
	mutes, err := p.o.Store.Mutes(ctx)
	if err != nil {
		return nil, err
	}
	prods := map[string]store.Product{}
	for _, prod := range products {
		if prod.Origin == store.OriginFile && prod.BaselineAt != nil {
			prods[prod.ID] = prod
		}
	}
	byProduct := map[string][]store.Finding{}
	for _, f := range findings {
		if _, muted := mutes[f.ID]; !muted && (f.Level == store.LevelNow || f.Level == store.LevelSoon) {
			byProduct[f.ProductID] = append(byProduct[f.ProductID], f)
		}
	}
	fixes := map[string]patch.Product{}
	byKey := map[key]owed{}
	for _, c := range containers {
		prod, ok := prods[c.ProductID]
		if !ok || len(byProduct[c.ProductID]) == 0 {
			continue
		}
		fx, ok := fixes[prod.ID]
		if !ok {
			if fx, err = patch.Load(ctx, p.o.Store, prod); err != nil {
				return nil, err
			}
			fixes[prod.ID] = fx
		}
		for _, f := range byProduct[prod.ID] {
			it, ok := owes(c, prod, fx, f)
			if !ok {
				continue
			}
			if cur, dup := byKey[it.key]; !dup || store.LevelRank(f.Level) > store.LevelRank(cur.f.Level) {
				byKey[it.key] = it
			}
		}
	}
	out := make([]owed, 0, len(byKey))
	for _, it := range byKey {
		out = append(out, it)
	}
	slices.SortFunc(out, func(a, b owed) int {
		return cmp.Or(cmp.Compare(a.repo, b.repo), cmp.Compare(a.image, b.image), cmp.Compare(a.vulnID, b.vulnID),
			cmp.Compare(a.fixedIn, b.fixedIn))
	})
	return out, nil
}

// owes is what container c owes the hook for f, an unmuted now or soon finding of its product prod; false when f is
// not of the running version or the product itself, cannot be patched, or the image ref names no variant to look for
// or carries a text the receiver refuses.
func owes(c store.ComposeContainer, prod store.Product, fx patch.Product, f store.Finding) (owed, bool) {
	if f.Running != c.Version || f.FixedIn == "" || fx.Self == "" || f.Component != fx.Self || !fx.Patchable(f) {
		return owed{}, false
	}
	ref, ok := inventory.ParseRef(c.Image)
	if !ok || ref.Tag == "" && ref.Digest != "" {
		return owed{}, false
	}
	prefix, lead, suffix, ok := variant(tagOfRef(c.Image))
	if !ok || !leadFits(lead, f.Running) {
		return owed{}, false
	}
	image := withoutDigest(c.Image)
	for _, s := range []string{c.Repo, image, repoOf(image), f.VulnID, f.Running, f.FixedIn} {
		if !accepted(s) {
			return owed{}, false
		}
	}
	return owed{key: key{c.Repo, image, f.VulnID, f.FixedIn}, f: f, query: tagQuery{repository: ref.Repository(),
		prefix: prefix, line: lineOf(lead, f.Running), suffix: suffix, fixedIn: f.FixedIn,
		scheme: patch.Scheme(prod.Kind)}}, true
}

// accepted reports whether the receiver takes s as a field, by its own rule: no control characters, maxField runes at
// most. Images and repos come from agents and image labels, so one it refuses must not get into a delivery.
func accepted(s string) bool {
	return utf8.RuneCountInString(s) <= maxField &&
		!strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// due picks the items to push now, with their tag: the ones waiting whose tag is out, and the ones pushed at a lower
// level, by the tag they went with. What stays waiting is stored as checked at now. It ends early when ctx does.
func (p *Pass) due(ctx context.Context, items []owed, now time.Time) ([]owed, error) {
	rows, err := p.o.Store.HookComposes(ctx)
	if err != nil {
		return nil, err
	}
	stored := make(map[key]store.HookCompose, len(rows))
	for _, h := range rows {
		stored[keyOf(h)] = h
	}
	tags := tagReader{p: p, tags: map[tagQuery]string{}, failed: map[string]bool{}}
	var out []owed
	for _, it := range items {
		h, ok := stored[it.key]
		if ok && h.QueuedAt != nil {
			if store.LevelRank(it.f.Level) > store.LevelRank(h.Level) {
				it.tag = h.Tag
				out = append(out, it)
			}
			continue
		}
		if ok && now.Sub(h.CheckedAt) < recheck {
			continue
		}
		it.tag = tags.lowest(ctx, it.query)
		if cancelled(ctx) {
			return nil, nil
		}
		if it.tag != "" {
			out = append(out, it)
			continue
		}
		p.o.Log.Debug("no tag with the fix yet", "repository", it.query.repository, "prefix", it.query.prefix,
			"line", it.query.line, "suffix", it.query.suffix, "vuln", it.vulnID, "fixed_in", it.fixedIn)
		if err := p.o.Store.PutHookComposeCheck(ctx, it.row(now)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// tagReader asks the registries for one Run: each query once, a repository that failed not again.
type tagReader struct {
	p      *Pass
	tags   map[tagQuery]string
	failed map[string]bool
}

// lowest is the tag of the lowest version answering q, "" when there is none or the repository cannot be read.
func (r tagReader) lowest(ctx context.Context, q tagQuery) string {
	if tag, ok := r.tags[q]; ok {
		return tag
	}
	if r.failed[q.repository] {
		return ""
	}
	valid, tagOf := tagRule(q)
	compare := func(a, b string) int {
		c, _ := vercmp.Compare(q.scheme, a, b) // both passed valid
		return c
	}
	rctx, cancel := context.WithTimeout(ctx, registryTimeout)
	defer cancel()
	versions, found, err := r.p.o.Registry.Versions(rctx, q.repository, valid,
		func(a, b string) bool { return compare(a, b) < 0 })
	if err != nil {
		r.failed[q.repository] = true
		if ctx.Err() == nil {
			r.p.o.Log.Warn("registry tags not read", "repository", q.repository, logging.Err(err))
		}
		return ""
	}
	tag := ""
	if found && len(versions) > 0 {
		tag = tagOf(slices.MinFunc(versions, compare))
	}
	r.tags[q] = tag
	return tag
}

// queue queues the deliveries of due, which is ordered by repo: apart by repo, findingsPerDelivery each at most.
func (p *Pass) queue(ctx context.Context, due []owed, now time.Time) error {
	for len(due) > 0 {
		n := slices.IndexFunc(due, func(it owed) bool { return it.repo != due[0].repo })
		if n < 0 {
			n = len(due)
		}
		for items := range slices.Chunk(due[:n], findingsPerDelivery) {
			if err := p.queueDelivery(ctx, items, now); err != nil {
				return err
			}
		}
		due = due[n:]
	}
	return nil
}

// queueDelivery queues one delivery of items, all of one repo, with an activity each.
func (p *Pass) queueDelivery(ctx context.Context, items []owed, now time.Time) error {
	payload := hookPayload{Schema: 1}
	rows := make([]store.HookCompose, 0, len(items))
	acts := make([]store.Activity, 0, len(items))
	for _, it := range items {
		hf := hookFinding{Repo: it.repo, Image: it.image, ProductID: it.f.ProductID, VulnID: it.vulnID,
			Level: it.f.Level, Triggers: append([]string{}, it.f.Triggers...), Ecosystem: Ecosystem,
			Package: repoOf(it.image), Version: it.f.Running, FixedIn: it.fixedIn, Running: it.f.Running}
		if p.o.PublicURL != "" {
			hf.URL = p.o.PublicURL + "/v/" + url.PathEscape(it.vulnID)
		}
		payload.Findings = append(payload.Findings, hf)
		rows = append(rows, it.row(now))
		acts = append(acts, store.Activity{At: now, Kind: "hook-sent", ProductID: it.f.ProductID, VulnID: it.vulnID,
			Text: fmt.Sprintf("Sent to the hook for %s: %s on %s, tag %s", it.repo, it.vulnID, it.image, it.tag)})
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return p.o.Store.QueueComposeHook(ctx, rows, b, acts, now)
}
