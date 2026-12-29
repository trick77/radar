// Package alert turns findings into push notifications: it plans which alerts the current findings call for, queues
// them in the store and sends them through the notification channels, retrying failed sends.
package alert

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/version"
	"github.com/trick77/toolkit/notify"

	"github.com/trick77/radar/internal/level"
	"github.com/trick77/radar/internal/patch"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
)

// MaxAge is how long an alert may stay unsent: older, it is given up (activity alert-failed once). Retries are spaced
// by time, not counted per pass: the passes of a short outage do not use them up.
const MaxAge = 72 * time.Hour

// retryAfter is the wait after the n-th failed attempt (n from 1): 5, 15, 60, 180 minutes, then every 6 hours.
func retryAfter(n int) time.Duration {
	steps := []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour, 3 * time.Hour}
	if n >= 1 && n <= len(steps) {
		return steps[n-1]
	}
	return 6 * time.Hour
}

// MaxSends caps the sends of one Run: a backlog drains over several passes instead of flooding the channels.
const MaxSends = 20

// Titles of the rows that record a trigger as covered without a push of its own.
const (
	coveredByBaseline  = "covered by the baseline summary"
	coveredByComponent = "covered by the summary for %s"
	coveredByPush      = "covered by the alert for %s"
	coveredByEarlier   = "covered by an earlier alert at this level"
	coveredBySibling   = "covered by the alert for another running version"
	resolvedText       = "resolved before sending"
	mutedText          = "muted before sending"
	pushedNoFix        = "pushed without a stable fix release"
	toldNoFix          = "told before, no stable fix release yet"
	toldPatchable      = "told with a fix"
	coveredByThisPlan  = "covered by the alert queued with it"
	coveredByGroup     = "covered by the push for %s"
)

// Dedup suffixes of a finding's rows besides its triggers: triggerNoFix marks a finding pushed without a stable
// fix, triggerFixed the push once one is released. triggerPatchable marks an exploited finding told with a fix,
// triggerShield the push when that fix is gone, and triggerRefixed the fix push after that one.
const (
	triggerNoFix     = "nofix"
	triggerFixed     = "fixed"
	triggerPatchable = "patchable"
	triggerShield    = "shield"
	triggerRefixed   = "refixed"
)

// Sender is the part of notify.Channels the alerter uses.
type Sender interface{ SendMessage(m notify.Message) error }

// Options configures an Alerter. Sender nil = alerts are planned and stored but never sent (no channel configured).
type Options struct {
	Store  *store.Store
	Sender Sender
	Log    *slog.Logger
	// PublicURL is the base of the links in a message, "https://radar.example.org" without a trailing slash; ""
	// leaves the links out.
	PublicURL string
	// Secret signs the mute links.
	Secret []byte
	// Now is time.Now when nil.
	Now func() time.Time
	// Hook is true when a hook endpoint is configured: alerts for own images with a patchable now or soon finding
	// queue a hook delivery with them.
	Hook bool
}

// Alerter plans and sends the alerts.
type Alerter struct {
	o Options
}

// New returns an Alerter with o's zero Log and Now defaulted.
func New(o Options) *Alerter {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	return &Alerter{o: o}
}

// Run plans and sends: call it after every poller pass. A failed plan does not keep the pending alerts from going
// out.
func (a *Alerter) Run(ctx context.Context) error {
	planErr := a.Plan(ctx)
	if planErr != nil {
		planErr = fmt.Errorf("plan alerts: %w", planErr)
	}
	sendErr := a.Send(ctx)
	if sendErr != nil {
		sendErr = fmt.Errorf("send alerts: %w", sendErr)
	}
	return errors.Join(planErr, sendErr)
}

// Test sends a test message through every channel.
func (a *Alerter) Test(_ context.Context) error {
	if a.o.Sender == nil {
		return errors.New("no notification channel configured (BACKEND_NOTIFY_URLS is empty)")
	}
	return a.o.Sender.SendMessage(notify.Message{
		Title:    "Radar test message",
		Body:     "Radar " + version.String() + " sent this test message: the channel works.",
		Severity: notify.Low,
	})
}

// planner is the state of one Plan.
type planner struct {
	a     *Alerter
	st    *store.Store
	now   time.Time
	vulns map[string]store.Vuln
	fixes map[string]patch.Product
	// pushed holds the findings this plan queued a push for.
	pushed map[int64]bool
	// alerts caches each finding's alert rows read in this plan; every alert write of the plan clears it.
	alerts map[int64][]store.Alert
	// comps caches a product's components by name.
	comps map[string]map[string]store.Component
	// scanNotes are the "Scan incomplete" lines of an own-image product's summary.
	scanNotes map[string][]string
	// groups collects the pushes of own-image findings by vuln: one push per vuln after the finding loop.
	groups map[string][]groupEntry
	// fixGroups collects the fix-available pushes of own-image findings by vuln, likewise.
	fixGroups map[string][]groupEntry
}

// Plan queues the alerts the current findings and network listings call for; it sends nothing.
func (a *Alerter) Plan(ctx context.Context) error {
	p := &planner{a: a, st: a.o.Store, now: a.o.Now(), vulns: map[string]store.Vuln{},
		fixes: map[string]patch.Product{}, pushed: map[int64]bool{}, alerts: map[int64][]store.Alert{},
		comps: map[string]map[string]store.Component{}, scanNotes: map[string][]string{},
		groups: map[string][]groupEntry{}, fixGroups: map[string][]groupEntry{}}
	prods, err := p.st.Products(ctx)
	if err != nil {
		return err
	}
	open, err := p.st.Findings(ctx, store.FindingQuery{})
	if err != nil {
		return err
	}
	byProduct := map[string][]store.Finding{}
	for _, f := range open {
		byProduct[f.ProductID] = append(byProduct[f.ProductID], f)
	}
	baselined := map[string]store.Product{}
	compBase := map[string]map[string]time.Time{}
	for _, prod := range prods {
		if prod.BaselineAt == nil {
			continue
		}
		if prod.Origin == store.OriginImage {
			done, err := p.scanned(ctx, prod.ID)
			if err != nil {
				return err
			}
			if !done {
				continue // contents still being read: no summary, no push on a partial picture
			}
		}
		baselined[prod.ID] = prod
		if err := p.baseline(ctx, prod, byProduct[prod.ID]); err != nil {
			return err
		}
		if compBase[prod.ID], err = p.st.ComponentBaselines(ctx, prod.ID); err != nil {
			return err
		}
		if err := p.components(ctx, prod, compBase[prod.ID], byProduct[prod.ID]); err != nil {
			return err
		}
	}
	mutes, err := p.st.Mutes(ctx)
	if err != nil {
		return err
	}
	// Open findings of one vuln on one component of a product, one per running version: a vuln told for one version
	// is not pushed again for another (second host, rolling upgrade).
	type siblingKey struct{ product, vuln, component string }
	same := map[siblingKey][]store.Finding{}
	for _, f := range open {
		k := siblingKey{f.ProductID, f.VulnID, f.Component}
		same[k] = append(same[k], f)
	}
	for _, f := range open {
		prod, ok := baselined[f.ProductID]
		if !ok {
			continue // the product's first ingest is still running: its summary comes once it is done
		}
		if _, ok := compBase[f.ProductID][f.Component]; !ok {
			// A bundled component of an own image has no summary of its own: its findings are new findings.
			bundled, err := p.bundled(ctx, prod, f.Component)
			if err != nil {
				return err
			}
			if !bundled {
				continue // a component added later still waits for its first complete scan, and then its summary
			}
		}
		m, muted := mutes[f.ID]
		var siblings []store.Finding
		for _, s := range same[siblingKey{f.ProductID, f.VulnID, f.Component}] {
			if s.ID != f.ID {
				siblings = append(siblings, s)
			}
		}
		if err := p.finding(ctx, prod, f, m, muted, siblings, mutes); err != nil {
			return err
		}
		_, muted = mutes[f.ID]
		if err := p.fixLost(ctx, prod, f, muted, siblings); err != nil {
			return err
		}
		if err := p.markNoFix(ctx, prod, f); err != nil {
			return err
		}
		if err := p.fixAppeared(ctx, prod, f, muted, siblings); err != nil {
			return err
		}
	}
	if err := p.pushGroups(ctx); err != nil {
		return err
	}
	if err := p.pushFixGroups(ctx); err != nil {
		return err
	}
	// After the groups: what they told counts as told.
	for _, f := range open {
		if prod, ok := baselined[f.ProductID]; ok {
			if err := p.markPatchable(ctx, prod, f); err != nil {
				return err
			}
		}
	}
	return p.network(ctx)
}

// scanned reads an own-image product's scans: done is false while none exists or a part of one is still pending.
// Once done, the parts read incompletely are kept as the summary's notes.
func (p *planner) scanned(ctx context.Context, productID string) (done bool, err error) {
	scans, err := p.st.ImageScans(ctx, productID)
	if err != nil || len(scans) == 0 {
		return false, err
	}
	for _, sc := range scans {
		if sc.SBOMStatus == "" || sc.NPMStatus == "" {
			return false, nil
		}
	}
	p.scanNotes[productID] = scanNotes(scans)
	return true, nil
}

// component is prod's component name; ok is false when there is none.
func (p *planner) component(ctx context.Context, prod store.Product, name string) (store.Component,
	bool, error) {
	byName, ok := p.comps[prod.ID]
	if !ok {
		comps, err := p.st.Components(ctx, prod.ID)
		if err != nil {
			return store.Component{}, false, err
		}
		byName = map[string]store.Component{}
		for _, c := range comps {
			byName[c.Name] = c
		}
		p.comps[prod.ID] = byName
	}
	c, ok := byName[name]
	return c, ok, nil
}

// bundled reports whether prod's component name is a package bundled in an own image.
func (p *planner) bundled(ctx context.Context, prod store.Product, name string) (bool, error) {
	c, ok, err := p.component(ctx, prod, name)
	return ok && c.Role == store.RoleBundled, err
}

// action is patch.Action of f, its patchability by patch.Product.Patchable, the rule the API goes by too.
func (p *planner) action(ctx context.Context, prod store.Product, f store.Finding) (string, error) {
	fx, err := p.fix(ctx, prod)
	if err != nil {
		return "", err
	}
	return patch.Action(f.Level, fx.Patchable(f)), nil
}

// released is the version that fixes f (patch.Product.Target), "" while there is nothing to install. ofComponent is
// true when no release list decided (a library, a product without stored releases): the version is the component's,
// which product release carries it is not known.
func (p *planner) released(ctx context.Context, prod store.Product, f store.Finding) (version string, ofComponent bool,
	err error) {
	fx, err := p.fix(ctx, prod)
	if err != nil {
		return "", false, err
	}
	sc := fx.Scheme
	if !fx.Bundled && f.Component != fx.Self {
		if sc, err = p.componentScheme(ctx, prod, f.Component); err != nil {
			return "", false, err
		}
	}
	version = fx.Target(f, sc)
	return version, version != "" && fx.Release(f) == "", nil
}

// componentScheme is the version scheme of a library of prod, by its first package; "" when it is not known.
func (p *planner) componentScheme(ctx context.Context, prod store.Product, name string) (vercmp.Scheme, error) {
	c, ok, err := p.component(ctx, prod, name)
	if err != nil || !ok {
		return "", err
	}
	pkgs, err := p.st.Packages(ctx, c.ID)
	if err != nil || len(pkgs) == 0 {
		return "", err
	}
	sc, _ := vercmp.ForEcosystem(pkgs[0].Ecosystem)
	return sc, nil
}

// hookFinding is one finding of a hook payload: identifiers and versions only, never advisory or LLM text.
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

// hookPayload is the JSON body of a hook delivery.
type hookPayload struct {
	Schema   int           `json:"schema"`
	Findings []hookFinding `json:"findings"`
}

// hookItem is a finding with its product, as a hook payload is made of.
type hookItem struct {
	prod store.Product
	f    store.Finding
}

// hookPayload is the hook delivery of an alert about items: their own-image findings that are now or soon and
// patchable. nil (no delivery) without a hook endpoint or when no item qualifies.
func (p *planner) hookPayload(ctx context.Context, items []hookItem) ([]byte, error) {
	if !p.a.o.Hook {
		return nil, nil
	}
	var out []hookFinding
	for _, it := range items {
		if it.prod.Origin != store.OriginImage {
			continue
		}
		action, err := p.action(ctx, it.prod, it.f)
		if err != nil {
			return nil, err
		}
		if action != store.LevelNow && action != store.LevelSoon {
			continue
		}
		hf := hookFinding{Repo: it.prod.Repo, Image: it.prod.Image, ProductID: it.prod.ID, VulnID: it.f.VulnID,
			Level: it.f.Level, Triggers: append([]string{}, it.f.Triggers...), Version: it.f.Version,
			FixedIn: it.f.FixedIn, Running: it.f.Running}
		if base := p.a.o.PublicURL; base != "" {
			hf.URL = base + "/v/" + url.PathEscape(it.f.VulnID)
		}
		c, ok, err := p.component(ctx, it.prod, it.f.Component)
		if err != nil {
			return nil, err
		}
		if ok {
			pkgs, err := p.st.Packages(ctx, c.ID)
			if err != nil {
				return nil, err
			}
			if len(pkgs) > 0 {
				hf.Ecosystem, hf.Package = pkgs[0].Ecosystem, pkgs[0].Name
			}
		}
		out = append(out, hf)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return json.Marshal(hookPayload{Schema: 1, Findings: out})
}

// pushGroups queues the collected own-image pushes: one per vuln over every finding of it due in this plan, the
// first finding's first fresh trigger its dedup, every other fresh trigger (and each no-fix marker) a covered row in
// the same transaction, with a hook delivery when one of them is patchable now or soon.
func (p *planner) pushGroups(ctx context.Context) error {
	for _, vulnID := range slices.Sorted(maps.Keys(p.groups)) {
		g := p.groups[vulnID]
		slices.SortFunc(g, func(x, y groupEntry) int {
			if c := strings.Compare(x.in.finding.ProductID, y.in.finding.ProductID); c != 0 {
				return c
			}
			return cmp.Compare(x.in.finding.ID, y.in.finding.ID)
		})
		first := g[0].in.finding
		title, body := groupMessage(g, p.a.o.PublicURL)
		cover := fmt.Sprintf(coveredByGroup, notify.Plain(vulnID, maxID))
		var rows []store.Alert
		items := make([]hookItem, 0, len(g))
		for i, e := range g {
			ts := e.keys()
			if i == 0 {
				ts = ts[1:]
			}
			for _, t := range ts {
				rows = append(rows, p.coveredRow(e.in.finding, t, cover))
			}
			if e.in.noFix {
				rows = append(rows, p.coveredRow(e.in.finding, triggerNoFix, pushedNoFix))
			}
			items = append(items, hookItem{e.in.product, e.in.finding})
		}
		payload, err := p.hookPayload(ctx, items)
		if err != nil {
			return err
		}
		if _, err := p.queueHook(ctx, &store.Alert{FindingID: first.ID, ProductID: first.ProductID,
			Dedup: findingDedup(first.ID, g[0].keys()[0]), Level: first.Level, Title: title, Body: body,
			CreatedAt: p.now, Covered: p.a.o.Sender == nil}, rows, payload); err != nil {
			return err
		}
	}
	return nil
}

// pushFixGroups queues the collected own-image fix-available pushes: one per vuln over every finding of it whose fix
// appeared in this plan, dedup by the first one's key, a covered row of its key for each other, with a hook
// delivery of those patchable now or soon, then the activity fix-available per finding.
func (p *planner) pushFixGroups(ctx context.Context) error {
	for _, vulnID := range slices.Sorted(maps.Keys(p.fixGroups)) {
		g := p.fixGroups[vulnID]
		slices.SortFunc(g, func(x, y groupEntry) int {
			return cmp.Or(strings.Compare(x.in.finding.ProductID, y.in.finding.ProductID),
				cmp.Compare(x.in.finding.ID, y.in.finding.ID))
		})
		first := g[0].in.finding
		title, body := groupMessage(g, p.a.o.PublicURL)
		cover := fmt.Sprintf(coveredByGroup, notify.Plain(vulnID, maxID))
		rows := make([]store.Alert, 0, len(g)-1)
		items := make([]hookItem, 0, len(g))
		for i, e := range g {
			if i > 0 {
				rows = append(rows, p.coveredRow(e.in.finding, e.key, cover))
			}
			items = append(items, hookItem{e.in.product, e.in.finding})
		}
		payload, err := p.hookPayload(ctx, items)
		if err != nil {
			return err
		}
		queued, err := p.queueHook(ctx, &store.Alert{FindingID: first.ID, ProductID: first.ProductID,
			Dedup: findingDedup(first.ID, g[0].key), Level: first.Level, Title: title, Body: body,
			CreatedAt: p.now, Covered: p.a.o.Sender == nil}, rows, payload)
		if err != nil {
			return err
		}
		if !queued {
			continue
		}
		for _, e := range g {
			f := e.in.finding
			text := fmt.Sprintf("%s on %s %s can now be patched: %s", f.VulnID, e.in.product.Name, f.Running,
				e.in.released)
			if err := p.st.AddActivity(ctx, store.Activity{At: p.now, Kind: "fix-available", ProductID: f.ProductID,
				VulnID: f.VulnID, Text: text}); err != nil {
				return err
			}
		}
	}
	return nil
}

// alertsFor is store.AlertsFor through the plan's cache: a finding's rows are read once per plan (as a sibling,
// too) until the plan writes an alert row. Callers must not change the slice.
func (p *planner) alertsFor(ctx context.Context, findingID int64) ([]store.Alert, error) {
	if rows, ok := p.alerts[findingID]; ok {
		return rows, nil
	}
	rows, err := p.st.AlertsFor(ctx, findingID)
	if err == nil {
		p.alerts[findingID] = rows
	}
	return rows, err
}

// coverAlert is store.CoverAlert; it clears the plan's alert cache.
func (p *planner) coverAlert(ctx context.Context, al *store.Alert) (bool, error) {
	clear(p.alerts)
	return p.st.CoverAlert(ctx, al)
}

// queueAlert is store.QueueAlert; it clears the plan's alert cache.
func (p *planner) queueAlert(ctx context.Context, al *store.Alert) (bool, error) {
	clear(p.alerts)
	return p.st.QueueAlert(ctx, al)
}

// queueSummary is store.QueueSummary; it clears the plan's alert cache.
func (p *planner) queueSummary(ctx context.Context, al *store.Alert, covered []store.Alert) (bool, error) {
	clear(p.alerts)
	return p.st.QueueSummary(ctx, al, covered)
}

// queueHook is store.QueueSummaryHook: queueSummary with a hook delivery of payload when it is not empty.
func (p *planner) queueHook(ctx context.Context, al *store.Alert, covered []store.Alert, payload []byte) (bool,
	error) {
	clear(p.alerts)
	return p.st.QueueSummaryHook(ctx, al, covered, payload, p.now)
}

// fix reads a product's patchability facts through the plan's cache.
func (p *planner) fix(ctx context.Context, prod store.Product) (patch.Product, error) {
	if fx, ok := p.fixes[prod.ID]; ok {
		return fx, nil
	}
	fx, err := patch.Load(ctx, p.st, prod)
	if err == nil {
		p.fixes[prod.ID] = fx
	}
	return fx, err
}

// input is what a push of f is made of: its vuln, signals and whether it has no stable fix yet.
func (p *planner) input(ctx context.Context, prod store.Product, f store.Finding) (findingInput, error) {
	in := findingInput{finding: f, product: prod}
	var err error
	if in.vuln, err = p.vuln(ctx, f.VulnID); err != nil {
		return in, err
	}
	if in.signal, err = p.st.Signal(ctx, f.VulnID); err != nil {
		return in, err
	}
	fx, err := p.fix(ctx, prod)
	if err != nil {
		return in, err
	}
	in.noFix = patch.Action(f.Level, fx.Patchable(f)) == patch.ActionNoFix
	in.shield = fx.Shield(f)
	if in.noFix {
		in.reason = fx.Reason(f)
	} else if rel := fx.Release(f); rel != f.FixedIn {
		in.upgradeTo = rel
	}
	return in, nil
}

// push queues a finding's push made of in. A push without a stable fix also stores the covered row with dedup
// suffix triggerNoFix: it is what makes fixAppeared push once that fix is released.
// Both are stored in one transaction: a push without its marker would never be followed by the fix push.
func (p *planner) push(ctx context.Context, al *store.Alert, in findingInput) error {
	var marker []store.Alert
	if in.noFix {
		marker = []store.Alert{p.coveredRow(in.finding, triggerNoFix, pushedNoFix)}
	}
	payload, err := p.hookPayload(ctx, []hookItem{{in.product, in.finding}})
	if err != nil {
		return err
	}
	al.Covered = p.a.o.Sender == nil
	queued, err := p.queueHook(ctx, al, marker, payload)
	if err == nil && queued {
		p.pushed[in.finding.ID] = true
	}
	return err
}

// markNoFix stores the no-fix marker, without a push, for a now or soon finding without a fix that was told before (a
// push or a summary's covered rows) but has no marker: a finding told as patchable by an older rule, before the marker
// existed, or while a fix looked released. The user knows the finding already; the marker only makes fixAppeared push
// once there is a fix. A muted one gets it too, or a fix that appears during the mute would never be told. The marker
// tells no level, so it carries the highest one told before: a rise during a mute must still push after it. A finding
// without any row goes through the normal push instead.
func (p *planner) markNoFix(ctx context.Context, prod store.Product, f store.Finding) error {
	if f.Level != store.LevelNow && f.Level != store.LevelSoon {
		return nil
	}
	action, err := p.action(ctx, prod, f)
	if err != nil || action != patch.ActionNoFix {
		return err
	}
	rows, err := p.alertsFor(ctx, f.ID)
	if err != nil || len(rows) == 0 {
		return err
	}
	if dedupSet(rows)[findingDedup(f.ID, triggerNoFix)] {
		return nil
	}
	return p.mark(ctx, f, triggerNoFix, toldNoFix, rows)
}

// mark stores a marker of f at the highest level its rows told, so that it does not count as telling another one.
func (p *planner) mark(ctx context.Context, f store.Finding, trigger, title string, rows []store.Alert) error {
	marker := p.coveredRow(f, trigger, title)
	marker.Level = slices.MaxFunc(rows, func(x, y store.Alert) int {
		return store.LevelRank(x.Level) - store.LevelRank(y.Level)
	}).Level
	_, err := p.coverAlert(ctx, &marker)
	return err
}

// dedupSet is the dedup keys of rows.
func dedupSet(rows []store.Alert) map[string]bool {
	have := map[string]bool{}
	for _, r := range rows {
		have[r.Dedup] = true
	}
	return have
}

// markPatchable stores, without a push, that an exploited now or soon finding was told with a fix; only then fixLost
// has something to tell. One told without a fix counts only once its fix push is out. A finding without that marker
// that has no fix was never told otherwise, or was told by a version that did not store it: the two cannot be told
// apart, so it stays silent.
func (p *planner) markPatchable(ctx context.Context, prod store.Product, f store.Finding) error {
	if f.Level != store.LevelNow && f.Level != store.LevelSoon || !slices.ContainsFunc(f.Triggers, level.Exploited) {
		return nil
	}
	action, err := p.action(ctx, prod, f)
	if err != nil || action == patch.ActionNoFix {
		return err
	}
	rows, err := p.alertsFor(ctx, f.ID)
	if err != nil || len(rows) == 0 {
		return err
	}
	have := dedupSet(rows)
	if have[findingDedup(f.ID, triggerPatchable)] ||
		have[findingDedup(f.ID, triggerNoFix)] && !have[findingDedup(f.ID, triggerFixed)] {
		return nil
	}
	return p.mark(ctx, f, triggerPatchable, toldPatchable, rows)
}

// fixLost pushes, once (dedup "f<id>:shield"), an exploited finding told with a fix that is gone (its release was
// yanked, the advisory dropped the fixed version): its product is now one to take offline or shield. Muted, told by a
// sibling or pushed in this plan already: as in fixAppeared.
func (p *planner) fixLost(ctx context.Context, prod store.Product, f store.Finding, muted bool,
	siblings []store.Finding) error {
	fx, err := p.fix(ctx, prod)
	if err != nil || !fx.Shield(f) {
		return err
	}
	rows, err := p.alertsFor(ctx, f.ID)
	if err != nil {
		return err
	}
	have := dedupSet(rows)
	if !have[findingDedup(f.ID, triggerPatchable)] || have[findingDedup(f.ID, triggerShield)] {
		return nil
	}
	sibTold, err := p.siblingHas(ctx, siblings, triggerShield)
	switch {
	case err != nil:
		return err
	case sibTold:
		return p.covered(ctx, f, triggerShield, coveredBySibling)
	case muted:
		return nil // told once the mute is lifted
	case p.pushed[f.ID]:
		return p.covered(ctx, f, triggerShield, coveredByThisPlan)
	}
	in, err := p.input(ctx, prod, f)
	if err != nil {
		return err
	}
	in.fixLost = true
	if prod.Origin == store.OriginImage {
		p.groups[f.VulnID] = append(p.groups[f.VulnID],
			groupEntry{in: in, fresh: freshTriggers(f, nil), key: triggerShield})
		p.pushed[f.ID] = true
		return nil
	}
	title, body := findingMessage(in, findingLinks(p.a.o.PublicURL, p.a.o.Secret, f))
	return p.push(ctx, &store.Alert{FindingID: f.ID, ProductID: f.ProductID, Dedup: findingDedup(f.ID, triggerShield),
		Level: f.Level, Title: title, Body: body, CreatedAt: p.now}, in)
}

// fixAppeared pushes a finding that was told without a fix once there is one to install, a stable release or, for a
// library, a fixed version of it (released): once (dedup "f<id>:fixed"), and once more after fixLost told that the fix
// is gone (dedup "f<id>:refixed"), with the activity fix-available. Only a
// finding with the no-fix marker (told "no fix yet" by a push, a summary or a sibling, or marked by markNoFix) gets it.
// A muted finding waits: nothing is stored, so the push follows once the mute is lifted. One pushed in this plan
// already, or whose sibling got the fix push, records it as covered instead. An own image's push is collected by vuln
// and queued with the others' after the finding loop (pushFixGroups).
func (p *planner) fixAppeared(ctx context.Context, prod store.Product, f store.Finding, muted bool,
	siblings []store.Finding) error {
	if f.Level != store.LevelNow && f.Level != store.LevelSoon {
		return nil
	}
	rel, ofComponent, err := p.released(ctx, prod, f)
	if err != nil || rel == "" {
		return err
	}
	rows, err := p.alertsFor(ctx, f.ID)
	if err != nil {
		return err
	}
	have, key := dedupSet(rows), triggerFixed
	if have[findingDedup(f.ID, triggerShield)] {
		key = triggerRefixed
	}
	if !have[findingDedup(f.ID, triggerNoFix)] || have[findingDedup(f.ID, key)] {
		return nil
	}
	sibTold, err := p.siblingHas(ctx, siblings, key)
	if err != nil {
		return err
	}
	var queued bool
	cover := func(title string) (bool, error) {
		return p.coverAlert(ctx, &store.Alert{FindingID: f.ID, ProductID: f.ProductID,
			Dedup: findingDedup(f.ID, key), Level: f.Level, Title: title, CreatedAt: p.now})
	}
	switch {
	case sibTold:
		queued, err = cover(coveredBySibling)
	case muted:
		return nil // told once the mute is lifted
	case p.pushed[f.ID]:
		queued, err = cover(coveredByThisPlan)
	default:
		in, ierr := p.input(ctx, prod, f)
		if ierr != nil {
			return ierr
		}
		in.released, in.ofComponent = rel, ofComponent
		if prod.Origin == store.OriginImage {
			// Told with every other own image whose fix of this vuln appeared in this plan (pushFixGroups), which
			// writes the activity too.
			fresh := slices.Clone(f.Triggers)
			if len(fresh) == 0 {
				fresh = []string{triggerFixed}
			}
			p.fixGroups[f.VulnID] = append(p.fixGroups[f.VulnID], groupEntry{in: in, fresh: fresh, key: key})
			return nil
		}
		title, body := findingMessage(in, findingLinks(p.a.o.PublicURL, p.a.o.Secret, f))
		queued, err = p.queue(ctx, &store.Alert{FindingID: f.ID, ProductID: f.ProductID,
			Dedup: findingDedup(f.ID, key), Level: f.Level, Title: title, Body: body, CreatedAt: p.now})
	}
	if err != nil || !queued {
		return err
	}
	if sibTold {
		return nil // the sibling's push wrote the activity
	}
	if ofComponent {
		rel = f.Component + " " + rel
	}
	text := fmt.Sprintf("%s on %s %s can now be patched: %s", f.VulnID, prod.Name, f.Running, rel)
	return p.st.AddActivity(ctx, store.Activity{At: p.now, Kind: "fix-available", ProductID: f.ProductID,
		VulnID: f.VulnID, Text: text})
}

// siblingHas reports whether a sibling already has its push of key (sent, pending or covered): that a fix of a vuln
// appeared or is gone is told once for all running versions.
func (p *planner) siblingHas(ctx context.Context, siblings []store.Finding, key string) (bool, error) {
	for _, s := range siblings {
		rows, err := p.alertsFor(ctx, s.ID)
		if err != nil {
			return false, err
		}
		if dedupSet(rows)[findingDedup(s.ID, key)] {
			return true, nil
		}
	}
	return false, nil
}

// vuln reads a vuln through the plan's cache.
func (p *planner) vuln(ctx context.Context, id string) (store.Vuln, error) {
	if v, ok := p.vulns[id]; ok {
		return v, nil
	}
	v, _, err := p.st.Vuln(ctx, id)
	if err == nil {
		p.vulns[id] = v
	}
	return v, err
}

// coveredRow is a finding's trigger recorded as already told: it never pushes later.
func (p *planner) coveredRow(f store.Finding, trigger, title string) store.Alert {
	return store.Alert{FindingID: f.ID, ProductID: f.ProductID, Dedup: findingDedup(f.ID, trigger), Level: f.Level,
		Title: title, CreatedAt: p.now}
}

// covered stores a finding's trigger as already sent: it never pushes later.
func (p *planner) covered(ctx context.Context, f store.Finding, trigger, title string) error {
	al := p.coveredRow(f, trigger, title)
	_, err := p.coverAlert(ctx, &al)
	return err
}

func findingDedup(findingID int64, trigger string) string {
	return fmt.Sprintf("f%d:%s", findingID, trigger)
}

// summarised is what a summary says about findings of prod: the counts per action, the findings it lists (`now` with a
// fix, and those to shield), and the covered rows of their triggers (and the no-fix marker of a finding without a
// fix).
func (p *planner) summarised(ctx context.Context, prod store.Product, fs []store.Finding, title string) (
	counts levelCounts, listed []listedFinding, cover []store.Alert, err error) {
	fx, err := p.fix(ctx, prod)
	if err != nil {
		return levelCounts{}, nil, nil, err
	}
	for _, f := range fs {
		action, shield := patch.Action(f.Level, fx.Patchable(f)), fx.Shield(f)
		counts.add(action)
		if f.Baseline {
			for _, t := range f.Triggers {
				cover = append(cover, p.coveredRow(f, t, title))
			}
			// Told "no fix yet" by the summary: the fix push follows once a stable release carries it.
			if action == patch.ActionNoFix {
				cover = append(cover, p.coveredRow(f, triggerNoFix, title))
			}
		}
		if action != store.LevelNow && !shield {
			continue
		}
		v, err := p.vuln(ctx, f.VulnID)
		if err != nil {
			return levelCounts{}, nil, nil, err
		}
		listed = append(listed, listedFinding{finding: f, summary: v.Summary, shield: shield})
	}
	return counts, listed, cover, nil
}

// baseline queues a product's summary once its first ingest is done and records every open baseline finding's
// triggers as covered by it, in one transaction. The dedup key carries the baseline time: a product removed and
// added again gets a summary of its own.
func (p *planner) baseline(ctx context.Context, prod store.Product, open []store.Finding) error {
	counts, listed, cover, err := p.summarised(ctx, prod, open, coveredByBaseline)
	if err != nil {
		return err
	}
	title, body := baselineMessage(prod, counts, listed, p.scanNotes[prod.ID])
	items := make([]hookItem, 0, len(open))
	for _, f := range open {
		items = append(items, hookItem{prod, f})
	}
	payload, err := p.hookPayload(ctx, items)
	if err != nil {
		return err
	}
	_, err = p.queueHook(ctx, &store.Alert{ProductID: prod.ID,
		Dedup: fmt.Sprintf("baseline:%s:%d", prod.ID, prod.BaselineAt.Unix()), Title: title, Body: body,
		CreatedAt: p.now, Covered: p.a.o.Sender == nil}, cover, payload)
	return err
}

// components summarises, once each, the first findings of the components added to a baselined product after its
// baseline (baselined later than the product), covering their triggers in the same transaction. A component without
// findings is recorded silently: nothing to tell.
func (p *planner) components(ctx context.Context, prod store.Product, compBase map[string]time.Time,
	open []store.Finding) error {
	for _, name := range slices.Sorted(maps.Keys(compBase)) {
		at := compBase[name]
		if !at.After(*prod.BaselineAt) {
			continue
		}
		// A package bundled in an own image gets no summary: its findings push as new ones.
		bundled, err := p.bundled(ctx, prod, name)
		if err != nil {
			return err
		}
		if bundled {
			continue
		}
		var fs []store.Finding
		for _, f := range open {
			if f.Component == name && f.Baseline {
				fs = append(fs, f)
			}
		}
		dedup := fmt.Sprintf("component:%s:%s:%d", prod.ID, name, at.Unix())
		if len(fs) == 0 {
			if _, err := p.coverAlert(ctx, &store.Alert{ProductID: prod.ID, Dedup: dedup,
				Title: "No findings for " + name, CreatedAt: p.now}); err != nil {
				return err
			}
			continue
		}
		counts, listed, cover, err := p.summarised(ctx, prod, fs, fmt.Sprintf(coveredByComponent, name))
		if err != nil {
			return err
		}
		title, body := componentMessage(prod, name, counts, listed)
		if _, err := p.queueSummary(ctx, &store.Alert{ProductID: prod.ID, Dedup: dedup, Title: title, Body: body,
			CreatedAt: p.now, Covered: p.a.o.Sender == nil}, cover); err != nil {
			return err
		}
	}
	return nil
}

// finding queues the push an open finding of a baselined product calls for, if any. siblings are the other open
// findings of the same vuln on the same component of the product (other running versions): what was told for them
// counts as told for f, and a sibling's mute covering f's level is copied to f. mutes is kept current as mutes are
// copied and cleared.
func (p *planner) finding(ctx context.Context, prod store.Product, f store.Finding, m store.Mute, muted bool,
	siblings []store.Finding, mutes map[int64]store.Mute) error {
	if f.Level != store.LevelNow && f.Level != store.LevelSoon {
		return nil
	}
	rows, err := p.alertsFor(ctx, f.ID)
	if err != nil {
		return err
	}
	if !muted && len(rows) == 0 {
		// A version that just appeared joins its siblings' mute; copied, not just honoured, so the mute outlives the
		// sibling's version (a resolve deletes its mute). Mutes are set and cleared for the whole group, so a
		// sibling never holds a mute the user lifted.
		if sm, ok := siblingMute(f, siblings, mutes); ok {
			sm.FindingID = f.ID
			if err := p.st.SetMute(ctx, sm); err != nil {
				return err
			}
			mutes[f.ID] = sm
			return nil
		}
	}
	have := map[string]bool{}
	topRank := 0
	for _, r := range rows {
		have[r.Dedup] = true
		topRank = max(topRank, store.LevelRank(r.Level))
	}
	told, sibTop, sibRows, err := p.siblingHistory(ctx, f, siblings)
	if err != nil {
		return err
	}
	// A sibling pushed without a stable fix told f the same: f gets the marker too, so the fix push still comes
	// when that sibling is gone (rolling upgrade). Not when f has rows of its own: it was told as it is, and if that was
	// with a fix, there is no news in it (markNoFix marks it otherwise).
	if d := findingDedup(f.ID, triggerNoFix); len(rows) == 0 && told[triggerNoFix] && !have[d] &&
		slices.ContainsFunc(f.Triggers, func(t string) bool { return told[t] }) {
		if err := p.covered(ctx, f, triggerNoFix, coveredBySibling); err != nil {
			return err
		}
		have[d] = true
		if told[triggerShield] { // so that both wait for the same fix push
			if err := p.covered(ctx, f, triggerShield, coveredBySibling); err != nil {
				return err
			}
		}
	}
	if muted {
		fresh := freshTriggers(f, have)
		unmuted, err := p.mutedFinding(ctx, prod, f, m, fresh, told, sibTop)
		if err != nil || !unmuted {
			return err
		}
		delete(mutes, f.ID) // unmute cleared the whole group
		for _, s := range siblings {
			delete(mutes, s.ID)
		}
		return nil
	}
	topRank = max(topRank, sibTop)
	for _, t := range f.Triggers {
		d := findingDedup(f.ID, t)
		if !told[t] || have[d] {
			continue
		}
		if err := p.covered(ctx, f, t, coveredBySibling); err != nil {
			return err
		}
		have[d] = true
	}
	fresh := freshTriggers(f, have)
	if len(fresh) == 0 {
		return nil
	}
	push := (len(rows) == 0 && !sibRows) || store.LevelRank(f.Level) > topRank
	// Evidence of exploitation pushes even a finding already pushed at its level.
	push = push || slices.ContainsFunc(fresh, level.Exploited)
	if !push {
		for _, t := range fresh {
			if err := p.covered(ctx, f, t, coveredByEarlier); err != nil {
				return err
			}
		}
		return nil
	}
	in, err := p.input(ctx, prod, f)
	if err != nil {
		return err
	}
	if len(rows) > 0 {
		in.escalated = fresh
	}
	if prod.Origin == store.OriginImage {
		// Pushed with every other own image due for the same vuln in this plan (pushGroups); counted as pushed now
		// so fixAppeared does not push it on its own as well.
		p.groups[f.VulnID] = append(p.groups[f.VulnID], groupEntry{in: in, fresh: fresh})
		p.pushed[f.ID] = true
		return nil
	}
	title, body := findingMessage(in, findingLinks(p.a.o.PublicURL, p.a.o.Secret, f))
	if err := p.push(ctx, &store.Alert{FindingID: f.ID, ProductID: f.ProductID,
		Dedup: findingDedup(f.ID, fresh[0]), Level: f.Level, Title: title, Body: body, CreatedAt: p.now},
		in); err != nil {
		return err
	}
	for _, t := range fresh[1:] {
		if err := p.covered(ctx, f, t, fmt.Sprintf(coveredByPush, fresh[0])); err != nil {
			return err
		}
	}
	return nil
}

// freshTriggers are f's triggers without a row in have, strongest first.
func freshTriggers(f store.Finding, have map[string]bool) []string {
	var fresh []string
	for _, t := range f.Triggers {
		if !have[findingDedup(f.ID, t)] && !slices.Contains(fresh, t) {
			fresh = append(fresh, t)
		}
	}
	slices.SortStableFunc(fresh, func(x, y string) int { return triggerRank(x) - triggerRank(y) })
	return fresh
}

// siblingMute is the highest sibling mute at or above f's level, if any.
func siblingMute(f store.Finding, siblings []store.Finding, mutes map[int64]store.Mute) (store.Mute, bool) {
	var (
		best  store.Mute
		found bool
	)
	for _, s := range siblings {
		sm, ok := mutes[s.ID]
		if !ok || store.LevelRank(f.Level) > store.LevelRank(sm.Level) {
			continue
		}
		if !found || store.LevelRank(sm.Level) > store.LevelRank(best.Level) {
			best, found = sm, true
		}
	}
	return best, found
}

// mutedFinding handles a muted finding and reports whether it unmuted it (and with it its siblings). A level above
// the mute lifts it: a sibling that already has a real push at f's level or above told this rise, so unless f has a
// strong fresh trigger no sibling told, f is unmuted without a push and its fresh triggers are covered by the
// sibling; otherwise it escalates. At or below the mute level, a fresh strong trigger (kev, exploit) no sibling told
// lifts it with one "Now exploited" push; one a sibling told was already pushed for the group, so f stays muted.
// Either way the outcome does not depend on which sibling the plan reaches first: the first one pushes and clears the
// group's mute, the others are no longer muted and see its rows.
func (p *planner) mutedFinding(ctx context.Context, prod store.Product, f store.Finding, m store.Mute,
	fresh []string, told map[string]bool, sibTop int) (bool, error) {
	var strong []string
	for _, t := range fresh {
		if level.Exploited(t) && !told[t] {
			strong = append(strong, t)
		}
	}
	if store.LevelRank(f.Level) <= store.LevelRank(m.Level) {
		if len(strong) == 0 {
			return false, nil
		}
		return true, p.escalation(ctx, prod, f, m, fresh, strong)
	}
	if sibTop < store.LevelRank(f.Level) || len(strong) > 0 {
		return true, p.escalation(ctx, prod, f, m, fresh, nil)
	}
	for _, t := range fresh {
		if err := p.covered(ctx, f, t, coveredBySibling); err != nil {
			return false, err
		}
	}
	return true, p.unmute(ctx, f, escalatedText(f, m))
}

// siblingHistory is what the alert rows of f's siblings told: the triggers of f told for a sibling (sent or covered),
// told[triggerNoFix] when a sibling was told without a stable fix, told[triggerShield] that its fix is gone, the highest level of any real sibling push (a row
// with a message, sent or pending: covered rows only record what a summary or another finding's push told, so they
// do not count as "pushed at this level"), and whether a sibling has rows at all.
func (p *planner) siblingHistory(ctx context.Context, f store.Finding, siblings []store.Finding) (
	told map[string]bool, top int, hasRows bool, err error) {
	told = map[string]bool{}
	for _, s := range siblings {
		rows, err := p.alertsFor(ctx, s.ID)
		if err != nil {
			return nil, 0, false, err
		}
		prefix := findingDedup(s.ID, "")
		for _, r := range rows {
			hasRows = true
			if r.Body != "" { // a real push, sent or pending; a covered row was never pushed for this sibling
				top = max(top, store.LevelRank(r.Level))
			}
			if t, ok := strings.CutPrefix(r.Dedup, prefix); ok &&
				(t == triggerNoFix || t == triggerShield || slices.Contains(f.Triggers, t)) {
				told[t] = true
			}
		}
	}
	return told, top, hasRows, nil
}

// escalation pushes a muted finding, then unmutes it and its siblings, the fresh triggers covered by the push. strong
// nil = its level rose above its mute: one push in any case, also when every current trigger was told before (dedup
// "f<id>:escalated:<level>:<unix of the mute>"), its body starting with "Escalated". strong set = the fresh strong
// triggers of a finding at or below its mute level: the push is the dedup row of the first of them, its body starting
// with "Now exploited".
func (p *planner) escalation(ctx context.Context, prod store.Product, f store.Finding, m store.Mute,
	fresh, strong []string) error {
	in, err := p.input(ctx, prod, f)
	if err != nil {
		return err
	}
	in.escalated = fresh
	if len(strong) > 0 {
		in.escalated = strong
	}
	if len(in.escalated) == 0 {
		in.escalated = f.Triggers
	}
	if len(in.escalated) == 0 {
		in.escalated = []string{"level " + f.Level}
	}
	l := findingLinks(p.a.o.PublicURL, p.a.o.Secret, f)
	var title, body, dedup, cover, text string
	if len(strong) > 0 {
		title, body = exploitedMessage(in, l)
		dedup = findingDedup(f.ID, strong[0])
		cover = fmt.Sprintf(coveredByPush, strong[0])
		text = fmt.Sprintf("%s on %s %s gained %s: unmuted", f.VulnID, f.Component, f.Version,
			strings.Join(strong, ", "))
	} else {
		title, body = findingMessage(in, l)
		dedup = fmt.Sprintf("f%d:escalated:%s:%d", f.ID, f.Level, m.MutedAt.Unix())
		cover = fmt.Sprintf(coveredByPush, "the escalation")
		text = escalatedText(f, m)
	}
	if err := p.push(ctx, &store.Alert{FindingID: f.ID, ProductID: f.ProductID, Dedup: dedup, Level: f.Level,
		Title: title, Body: body, CreatedAt: p.now}, in); err != nil {
		return err
	}
	for _, t := range fresh {
		if len(strong) > 0 && t == strong[0] {
			continue
		}
		if err := p.covered(ctx, f, t, cover); err != nil {
			return err
		}
	}
	return p.unmute(ctx, f, text)
}

// escalatedText is the "unmuted" activity text of a finding whose level rose above its mute m.
func escalatedText(f store.Finding, m store.Mute) string {
	return fmt.Sprintf("%s on %s %s escalated from %s to %s: unmuted", f.VulnID, f.Component, f.Version,
		m.Level, f.Level)
}

// unmute clears the mute of a finding and of its open siblings, and records the "unmuted" activity text.
func (p *planner) unmute(ctx context.Context, f store.Finding, text string) error {
	if _, err := p.st.ClearMuteGroup(ctx, f.ID); err != nil {
		return err
	}
	return p.st.AddActivity(ctx, store.Activity{At: p.now, Kind: "unmuted", ProductID: f.ProductID,
		VulnID: f.VulnID, Text: text})
}

// exploitedMessage is findingMessage with its head line "Now exploited: …" in place of "Escalated: …", within
// maxText: the longer head is taken from the summary line, then from the title.
func exploitedMessage(in findingInput, l links) (title, body string) {
	const escalated, exploited = "Escalated: ", "Now exploited: "
	title, body = findingMessage(in, l)
	body = exploited + strings.TrimPrefix(body, escalated)
	over := runes(title) + runes(body) - maxText
	if over <= 0 {
		return title, body
	}
	lines := strings.Split(body, "\n")
	// The line after the head is the summary unless the summary was left out: the fixed lines start with "Why: ".
	if len(lines) > 1 && !strings.HasPrefix(lines[1], "Why: ") && runes(lines[1]) > over+1 {
		lines[1] = clip(lines[1], runes(lines[1])-over)
		return title, strings.Join(lines, "\n")
	}
	return clip(title, runes(title)-over), body
}

// queue queues a push; without a channel it is stored as covered instead, so a channel configured later does not
// send a backlog. queued is false when its dedup existed already.
func (p *planner) queue(ctx context.Context, al *store.Alert) (queued bool, err error) {
	if p.a.o.Sender == nil {
		return p.coverAlert(ctx, al)
	}
	return p.queueAlert(ctx, al)
}

// Send delivers pending alerts, each on its own: one failing does not hold up the next. At most MaxSends go out per
// call. An alert tried before waits retryAfter its last attempt; one older than MaxAge is given up, also without a
// Sender (a backlog from before a channel was configured never goes out). Without a Sender nothing is sent. An alert
// whose finding resolved is given up, unless another running version still has the vuln open; so is one whose network
// listing resolved or is muted, or for a subnet's push all of them.
func (a *Alerter) Send(ctx context.Context) error {
	st := a.o.Store
	pending, err := st.PendingAlerts(ctx)
	if err != nil {
		return err
	}
	now := a.o.Now()
	sends := 0
	for _, al := range pending {
		if err := ctx.Err(); err != nil {
			return err
		}
		vulnID := ""
		if al.FindingID != 0 {
			f, ok, err := st.Finding(ctx, al.FindingID)
			if err != nil {
				return err
			}
			live := ok && f.ResolvedAt == nil
			if ok && !live {
				// Another running version still has the vuln: the alert covered it, so it still holds.
				if live, err = openSibling(ctx, st, f); err != nil {
					return err
				}
			}
			if !live {
				if err := st.GiveUpAlert(ctx, al.ID, resolvedText, now); err != nil {
					return err
				}
				continue
			}
			vulnID = f.VulnID
		}
		drop, err := netGiveUp(ctx, st, al)
		if err != nil {
			return err
		}
		if drop != "" {
			if err := st.GiveUpAlert(ctx, al.ID, drop, now); err != nil {
				return err
			}
			continue
		}
		if now.Sub(al.CreatedAt) >= MaxAge {
			if err := a.expire(ctx, al, vulnID, now); err != nil {
				return err
			}
			continue
		}
		if a.o.Sender == nil || sends >= MaxSends {
			continue
		}
		if al.LastAttempt != nil && now.Before(al.LastAttempt.Add(retryAfter(al.Attempts))) {
			continue
		}
		sends++
		if err := a.sendOne(ctx, al, vulnID); err != nil {
			return err
		}
	}
	return nil
}

// openSibling reports whether another open finding of f's product, vuln and component exists.
func openSibling(ctx context.Context, st *store.Store, f store.Finding) (bool, error) {
	open, err := st.Findings(ctx, store.FindingQuery{ProductID: f.ProductID, VulnID: f.VulnID})
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(open, func(o store.Finding) bool {
		return o.ID != f.ID && o.Component == f.Component
	}), nil
}

// sendOne sends one alert and records how it went; the error is the store's, never the channel's.
func (a *Alerter) sendOne(ctx context.Context, al store.Alert, vulnID string) error {
	st := a.o.Store
	sev := notify.Normal
	if al.Level == store.LevelNow {
		sev = notify.High
	}
	sendErr := a.o.Sender.SendMessage(notify.Message{Title: al.Title, Body: al.Body, Severity: sev})
	var se *notify.SendError
	if sendErr == nil || errors.As(sendErr, &se) && se.Partial {
		if sendErr != nil {
			a.o.Log.Warn("alert sent, some channels failed", "alert", al.ID, logging.Err(sendErr))
		}
		if err := st.MarkAlertSent(ctx, al.ID, a.o.Now()); err != nil {
			return err
		}
		return st.AddActivity(ctx, store.Activity{At: a.o.Now(), Kind: "alert-sent", ProductID: al.ProductID,
			VulnID: vulnID, Text: "Sent: " + al.Title})
	}
	a.o.Log.Warn("alert not sent", "alert", al.ID, "attempt", al.Attempts+1, logging.Err(sendErr))
	return st.MarkAlertFailed(ctx, al.ID, sendErr.Error(), a.o.Now())
}

// expire gives an alert older than MaxAge up and writes the alert-failed activity, once.
func (a *Alerter) expire(ctx context.Context, al store.Alert, vulnID string, now time.Time) error {
	text := al.LastError
	if text == "" {
		text = "never tried: no channel"
	}
	if err := a.o.Store.GiveUpAlert(ctx, al.ID, text, now); err != nil {
		return err
	}
	return a.o.Store.AddActivity(ctx, store.Activity{At: now, Kind: "alert-failed", ProductID: al.ProductID,
		VulnID: vulnID, Text: fmt.Sprintf("Not sent within %d hours (%d attempts): %s (%s)",
			int(MaxAge.Hours()), al.Attempts, al.Title, text)})
}
