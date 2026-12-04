// Package alert turns findings into push notifications: it plans which alerts the current findings call for, queues
// them in the store and sends them through the notification channels, retrying failed sends.
package alert

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/version"
	"github.com/trick77/toolkit/notify"

	"github.com/trick77/radar/internal/store"
)

// MaxAttempts is how often an alert is tried before it is given up.
const MaxAttempts = 5

// MaxSends caps the sends of one Run: a backlog drains over several passes instead of flooding the channels.
const MaxSends = 20

// Titles of the rows that record a trigger as covered without a push of its own.
const (
	coveredByBaseline  = "covered by the baseline summary"
	coveredByComponent = "covered by the summary for %s"
	coveredByPush      = "covered by the alert for %s"
	coveredByEarlier   = "covered by an earlier alert at this level"
	resolvedText       = "resolved before sending"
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
}

// Plan queues the alerts the current findings call for; it sends nothing.
func (a *Alerter) Plan(ctx context.Context) error {
	p := &planner{a: a, st: a.o.Store, now: a.o.Now(), vulns: map[string]store.Vuln{}}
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
	for _, f := range open {
		prod, ok := baselined[f.ProductID]
		if !ok {
			continue // the product's first ingest is still running: its summary comes once it is done
		}
		if _, ok := compBase[f.ProductID][f.Component]; !ok {
			continue // a component added later still waits for its first complete scan, and then its summary
		}
		m, muted := mutes[f.ID]
		if err := p.finding(ctx, prod, f, m, muted); err != nil {
			return err
		}
	}
	return p.digest(ctx, prods, baselined, byProduct)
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
	_, err := p.st.CoverAlert(ctx, &al)
	return err
}

func findingDedup(findingID int64, trigger string) string {
	return fmt.Sprintf("f%d:%s", findingID, trigger)
}

// summarised is what a summary says about findings: the counts per level and the `now` findings it lists, and the
// covered rows of their triggers.
func (p *planner) summarised(ctx context.Context, fs []store.Finding, title string) (counts levelCounts,
	listed []listedFinding, cover []store.Alert, err error) {
	for _, f := range fs {
		counts.add(f.Level)
		if f.Baseline {
			for _, t := range f.Triggers {
				cover = append(cover, p.coveredRow(f, t, title))
			}
		}
		if f.Level != store.LevelNow {
			continue
		}
		v, err := p.vuln(ctx, f.VulnID)
		if err != nil {
			return levelCounts{}, nil, nil, err
		}
		listed = append(listed, listedFinding{finding: f, summary: v.Summary})
	}
	return counts, listed, cover, nil
}

// baseline queues a product's summary once its first ingest is done and records every open baseline finding's
// triggers as covered by it, in one transaction. The dedup key carries the baseline time: a product removed and
// added again gets a summary of its own.
func (p *planner) baseline(ctx context.Context, prod store.Product, open []store.Finding) error {
	counts, listed, cover, err := p.summarised(ctx, open, coveredByBaseline)
	if err != nil {
		return err
	}
	title, body := baselineMessage(prod, counts, listed)
	_, err = p.st.QueueSummary(ctx, &store.Alert{ProductID: prod.ID,
		Dedup: fmt.Sprintf("baseline:%s:%d", prod.ID, prod.BaselineAt.Unix()), Title: title, Body: body,
		CreatedAt: p.now}, cover)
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
		var fs []store.Finding
		for _, f := range open {
			if f.Component == name && f.Baseline {
				fs = append(fs, f)
			}
		}
		dedup := fmt.Sprintf("component:%s:%s:%d", prod.ID, name, at.Unix())
		if len(fs) == 0 {
			if _, err := p.st.CoverAlert(ctx, &store.Alert{ProductID: prod.ID, Dedup: dedup,
				Title: "No findings for " + name, CreatedAt: p.now}); err != nil {
				return err
			}
			continue
		}
		counts, listed, cover, err := p.summarised(ctx, fs, fmt.Sprintf(coveredByComponent, name))
		if err != nil {
			return err
		}
		title, body := componentMessage(prod, name, counts, listed)
		if _, err := p.st.QueueSummary(ctx, &store.Alert{ProductID: prod.ID, Dedup: dedup, Title: title, Body: body,
			CreatedAt: p.now}, cover); err != nil {
			return err
		}
	}
	return nil
}

// finding queues the push an open finding of a baselined product calls for, if any.
func (p *planner) finding(ctx context.Context, prod store.Product, f store.Finding, m store.Mute, muted bool) error {
	if f.Level != store.LevelNow && f.Level != store.LevelSoon {
		return nil
	}
	unmuted := false
	if muted {
		if store.LevelRank(f.Level) <= store.LevelRank(m.Level) {
			return nil
		}
		if err := p.st.ClearMute(ctx, f.ID); err != nil {
			return err
		}
		text := fmt.Sprintf("%s on %s %s escalated from %s to %s: unmuted", f.VulnID, f.Component, f.Version,
			m.Level, f.Level)
		if err := p.st.AddActivity(ctx, store.Activity{At: p.now, Kind: "unmuted", ProductID: f.ProductID,
			VulnID: f.VulnID, Text: text}); err != nil {
			return err
		}
		unmuted = true
	}
	rows, err := p.st.AlertsFor(ctx, f.ID)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	topRank := 0
	for _, r := range rows {
		have[r.Dedup] = true
		topRank = max(topRank, store.LevelRank(r.Level))
	}
	var fresh []string
	for _, t := range f.Triggers {
		if !have[findingDedup(f.ID, t)] && !slices.Contains(fresh, t) {
			fresh = append(fresh, t)
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	slices.SortStableFunc(fresh, func(x, y string) int { return triggerRank(x) - triggerRank(y) })
	push := len(rows) == 0 || store.LevelRank(f.Level) > topRank
	for _, t := range fresh {
		push = push || strongTriggers[t]
	}
	if !push {
		for _, t := range fresh {
			if err := p.covered(ctx, f, t, coveredByEarlier); err != nil {
				return err
			}
		}
		return nil
	}
	in := findingInput{finding: f, product: prod}
	if in.vuln, err = p.vuln(ctx, f.VulnID); err != nil {
		return err
	}
	if in.signal, err = p.st.Signal(ctx, f.VulnID); err != nil {
		return err
	}
	if len(rows) > 0 || unmuted {
		in.escalated = fresh
	}
	title, body := findingMessage(in, findingLinks(p.a.o.PublicURL, p.a.o.Secret, f))
	if _, err := p.st.QueueAlert(ctx, &store.Alert{FindingID: f.ID, ProductID: f.ProductID,
		Dedup: findingDedup(f.ID, fresh[0]), Level: f.Level, Title: title, Body: body, CreatedAt: p.now}); err != nil {
		return err
	}
	for _, t := range fresh[1:] {
		if err := p.covered(ctx, f, t, fmt.Sprintf(coveredByPush, fresh[0])); err != nil {
			return err
		}
	}
	return nil
}

// digestHour is the hour (UTC) on Monday from which the week's digest is due.
const digestHour = 7

// digest queues the week's digest on the first plan at or after Monday 07:00 UTC, when a finding of a baselined
// product is open. Products still waiting for their first complete scan are left out: their findings are not news
// yet, and with none baselined there is no digest.
func (p *planner) digest(ctx context.Context, prods []store.Product, baselined map[string]store.Product,
	byProduct map[string][]store.Finding) error {
	now := p.now.UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	monday := day.AddDate(0, 0, -((int(day.Weekday()) + 6) % 7)).Add(digestHour * time.Hour)
	open := 0
	for id := range baselined {
		open += len(byProduct[id])
	}
	if open == 0 || now.Before(monday) {
		return nil
	}
	year, wk := now.ISOWeek()
	week := fmt.Sprintf("%d-W%02d", year, wk)
	var (
		total       levelCounts
		lines       []digestProduct
		nowFindings []digestFinding
	)
	for _, prod := range prods {
		fs := byProduct[prod.ID]
		if _, ok := baselined[prod.ID]; !ok || len(fs) == 0 {
			continue
		}
		dp := digestProduct{name: prod.Name}
		for _, f := range fs {
			total.add(f.Level)
			dp.counts.add(f.Level)
			if f.Level == store.LevelNow {
				nowFindings = append(nowFindings, digestFinding{vulnID: f.VulnID, product: prod.Name,
					running: f.Running})
			}
		}
		lines = append(lines, dp)
	}
	title, body := digestMessage(week, total, lines, nowFindings)
	_, err := p.st.QueueAlert(ctx, &store.Alert{Dedup: "digest:" + week, Title: title, Body: body,
		CreatedAt: p.now})
	return err
}

// Send delivers pending alerts, each on its own: one failing does not hold up the next. At most MaxSends go out per
// call; without a Sender nothing is sent.
func (a *Alerter) Send(ctx context.Context) error {
	if a.o.Sender == nil {
		return nil
	}
	st := a.o.Store
	pending, err := st.PendingAlerts(ctx, MaxAttempts)
	if err != nil {
		return err
	}
	sends := 0
	for _, al := range pending {
		if sends >= MaxSends {
			break
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		vulnID := ""
		if al.FindingID != 0 {
			f, ok, err := st.Finding(ctx, al.FindingID)
			if err != nil {
				return err
			}
			if !ok || f.ResolvedAt != nil {
				if err := a.giveUp(ctx, al, resolvedText); err != nil {
					return err
				}
				continue
			}
			vulnID = f.VulnID
		}
		sends++
		if err := a.sendOne(ctx, al, vulnID); err != nil {
			return err
		}
	}
	return nil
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
	if err := st.MarkAlertFailed(ctx, al.ID, sendErr.Error()); err != nil {
		return err
	}
	if al.Attempts+1 < MaxAttempts {
		return nil
	}
	return st.AddActivity(ctx, store.Activity{At: a.o.Now(), Kind: "alert-failed", ProductID: al.ProductID,
		VulnID: vulnID, Text: fmt.Sprintf("Not sent after %d attempts: %s (%s)", MaxAttempts, al.Title,
			sendErr.Error())})
}

// giveUp marks an alert failed with text and spends its remaining attempts: it is never tried again.
func (a *Alerter) giveUp(ctx context.Context, al store.Alert, text string) error {
	for range MaxAttempts - al.Attempts {
		if err := a.o.Store.MarkAlertFailed(ctx, al.ID, text); err != nil {
			return err
		}
	}
	return nil
}
