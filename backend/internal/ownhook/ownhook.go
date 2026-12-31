// Package ownhook queues hook deliveries for the findings of the own images: each open now or soon finding that can be
// patched and whose fix is not released yet, once per running version. It goes by the stored state, not by alerts: an alert is held back for a version
// told of through another one, so a release that still has the vuln would never reach the receiver.
package ownhook

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"time"

	"github.com/trick77/radar/internal/hook"
	"github.com/trick77/radar/internal/patch"
	"github.com/trick77/radar/internal/store"
)

// Options configure a Pass.
type Options struct {
	Store     *store.Store
	Hook      bool             // false (no hook endpoint) = Run does nothing
	PublicURL string           // base of the finding's url, "" leaves it out
	Now       func() time.Time // nil = time.Now
}

// Pass queues the own images' hook deliveries; its state is in the store.
type Pass struct{ o Options }

// New returns a Pass for o.
func New(o Options) *Pass {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Pass{o: o}
}

// item is a finding to push.
type item struct {
	prod store.Product
	f    store.Finding
	hf   hook.Finding
}

// Run queues the deliveries, apart by repo, for the findings not pushed yet at their level. A resolved finding
// is forgotten first, so it is pushed again when it is back. Only a store error is returned.
func (p *Pass) Run(ctx context.Context) error {
	if !p.o.Hook {
		return nil
	}
	if err := p.o.Store.PruneHookFindings(ctx); err != nil {
		return err
	}
	items, err := p.due(ctx)
	if err != nil {
		return err
	}
	now := p.o.Now()
	for _, batch := range hook.Batches(items, func(it item) string { return it.prod.Repo }) {
		if err := p.queue(ctx, batch, now); err != nil {
			return err
		}
	}
	return nil
}

// due lists the findings to push now, ordered by repo.
func (p *Pass) due(ctx context.Context) ([]item, error) {
	products, err := p.products(ctx)
	if err != nil || len(products) == 0 {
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
	pushed, err := p.o.Store.HookFindings(ctx)
	if err != nil {
		return nil, err
	}
	// A mute holds for the vuln on the component, whatever the running version. The alerter copies it to a version that
	// just appeared, but its plan may have failed before this pass.
	type group struct{ product, vuln, component string }
	mutedAt := map[group]int{}
	for _, f := range findings {
		if m, ok := mutes[f.ID]; ok {
			g := group{f.ProductID, f.VulnID, f.Component}
			mutedAt[g] = max(mutedAt[g], store.LevelRank(m.Level))
		}
	}
	pkgs := map[string]map[string][]store.ComponentPackage{}
	var out []item
	for _, f := range findings {
		prod, ok := products[f.ProductID]
		if !ok || store.LevelRank(f.Level) <= store.LevelRank(pushed[f.ID].Level) {
			continue
		}
		if f.Deploy != "" {
			continue // fixed in the repo and released: the receiver would find nothing to do
		}
		if _, muted := mutes[f.ID]; muted ||
			mutedAt[group{f.ProductID, f.VulnID, f.Component}] >= store.LevelRank(f.Level) {
			continue
		}
		if a := patch.Action(f.Level, patch.ForProduct(prod).Patchable(f)); a != store.LevelNow && a != store.LevelSoon {
			continue
		}
		if _, ok := pkgs[prod.ID]; !ok {
			if pkgs[prod.ID], err = p.o.Store.ProductPackages(ctx, prod.ID); err != nil {
				return nil, err
			}
		}
		hf := p.finding(prod, f, pkgs[prod.ID][f.Component])
		if !hook.Accepted(hf.Repo, hf.Image, hf.ProductID, hf.VulnID, hf.Ecosystem, hf.Package, hf.Version, hf.FixedIn,
			hf.Running) {
			continue
		}
		out = append(out, item{prod: prod, f: f, hf: hf})
	}
	slices.SortFunc(out, func(a, b item) int {
		return cmp.Or(cmp.Compare(a.prod.Repo, b.prod.Repo), cmp.Compare(a.f.VulnID, b.f.VulnID),
			cmp.Compare(a.f.ID, b.f.ID))
	})
	return out, nil
}

// products is the own images whose findings may go, by id: baselined, every scan read, and of a known repo, without
// which the receiver refuses a finding.
func (p *Pass) products(ctx context.Context) (map[string]store.Product, error) {
	all, err := p.o.Store.Products(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]store.Product{}
	for _, prod := range all {
		if prod.Origin != store.OriginImage || prod.BaselineAt == nil || prod.Repo == "" {
			continue
		}
		scans, err := p.o.Store.ImageScans(ctx, prod.ID)
		if err != nil {
			return nil, err
		}
		if store.ScansDone(scans) {
			out[prod.ID] = prod
		}
	}
	return out, nil
}

func (p *Pass) finding(prod store.Product, f store.Finding, pkgs []store.ComponentPackage) hook.Finding {
	hf := hook.Finding{Repo: prod.Repo, Image: prod.Image, ProductID: prod.ID, VulnID: f.VulnID, Level: f.Level,
		Triggers: append([]string{}, f.Triggers...), Version: f.Version, FixedIn: f.FixedIn, Running: f.Running}
	if len(pkgs) > 0 {
		hf.Ecosystem, hf.Package = pkgs[0].Ecosystem, pkgs[0].Name
	}
	if p.o.PublicURL != "" {
		hf.URL = p.o.PublicURL + "/v/" + url.PathEscape(f.VulnID)
	}
	return hf
}

// queue queues one delivery of items, all of one repo, with one activity: one per finding would push the changes off
// the overview when a release has many.
func (p *Pass) queue(ctx context.Context, items []item, now time.Time) error {
	payload := hook.Payload{Schema: 1}
	rows := make([]store.HookFinding, 0, len(items))
	for _, it := range items {
		payload.Findings = append(payload.Findings, it.hf)
		rows = append(rows, store.HookFinding{FindingID: it.f.ID, Level: it.f.Level})
	}
	first := items[0]
	act := store.Activity{At: now, Kind: "hook-sent", ProductID: first.f.ProductID}
	if len(items) == 1 {
		act.VulnID = first.f.VulnID
		act.Text = fmt.Sprintf("Sent to the hook for %s: %s in %s %s, %s", first.prod.Repo, first.f.VulnID,
			first.prod.Name, first.f.Running, first.f.Component)
	} else {
		act.Text = fmt.Sprintf("Sent to the hook for %s: %d findings", first.prod.Repo, len(items))
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return p.o.Store.QueueFindingHook(ctx, rows, b, []store.Activity{act}, now)
}
