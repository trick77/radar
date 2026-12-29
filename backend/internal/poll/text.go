package poll

import (
	"context"
	"maps"
	"strings"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
)

// Bounds of the CVE text lookups of one fast pass.
const (
	// maxTexts caps the lookups, first ones and refreshes together.
	maxTexts = 40
	// maxTextFailures ends the lookups: the source is down, not one record odd.
	maxTextFailures = 3
)

// How long a CVE whose lookup gave no text rests.
const (
	textRetryMissing = 24 * time.Hour // a reserved CVE is published later
	textRetryFailed  = time.Hour      // also when the store refused the text
)

// textRefresh is how old a fetched text gets before it is fetched again: the regular fetches bring only the
// product's own records, so nothing else notices that the CVE was rewritten or rejected.
const textRefresh = 7 * 24 * time.Hour

// CVEText is what a CVE's own record says in words. It has no severity, aliases, dates or affected versions on
// purpose: a record fetched only for its text must not move a level or a verdict.
type CVEText struct {
	Summary string
	Details string
	URL     string
}

// textLookup is a CVE to ask about for the vuln vulnID; refresh is set when its text is stored already.
type textLookup struct {
	cve, vulnID string
	refresh     bool
}

// ingestTexts fetches the CVE's own OSV record for vulns with an open finding that no stored record describes, the
// most urgent first, and stores its words as a text-only record (store.PutText). Then it fetches those again that
// are in use and older than textRefresh, and drops one whose CVE has no text any more. A vuln without a text is asked
// about again after a day when nothing was found, after an hour when the lookup failed. The texts are for display:
// whatever goes wrong is logged and never holds up the pass and its alerts, the only error is the context's end.
func (p *Poller) ingestTexts(ctx context.Context, ps *pass) error {
	todo, err := p.textLookups(ctx, ps.now)
	if err != nil {
		if ctx.Err() == nil {
			p.o.Log.Warn("cve texts not looked up", logging.Err(err))
		}
		return ctx.Err()
	}
	open := make(map[string]bool, len(todo))
	for _, l := range todo {
		open[l.cve] = true
	}
	maps.DeleteFunc(p.textNext, func(id string, _ time.Time) bool { return !open[id] })
	asked, failures := 0, 0
	for _, l := range todo {
		if asked == maxTexts || failures == maxTextFailures {
			return nil
		}
		if ps.now.Before(p.textNext[l.cve]) {
			continue
		}
		if !l.refresh {
			// OSV's full record of the CVE is here, without words or under another vuln: a second one has no place, and
			// words are no reason to merge two vulns.
			known, err := p.o.Store.HasRecord(ctx, SrcOSV, l.cve)
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				p.o.Log.Warn("cve text not looked up", "cve", l.cve, logging.Err(err))
				p.textNext[l.cve] = ps.now.Add(textRetryFailed)
				continue
			}
			if known {
				continue
			}
		}
		asked++
		text, ok, err := p.o.Sources.CVEText(ctx, l.cve)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			p.o.Log.Warn("cve text lookup failed", "cve", l.cve, logging.Err(err))
			if source.RateLimited(err) {
				return nil
			}
			failures++
			p.textNext[l.cve] = ps.now.Add(textRetryFailed)
			continue
		}
		if !ok {
			p.textNext[l.cve] = ps.now.Add(textRetryMissing)
			if !l.refresh {
				continue
			}
		}
		changed, err := p.storeText(ctx, l, text, ok, ps.now)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			p.o.Log.Warn("cve text not stored", "cve", l.cve, logging.Err(err))
			p.textNext[l.cve] = ps.now.Add(textRetryFailed)
			continue
		}
		ps.changed = ps.changed || changed
	}
	return nil
}

// storeText stores l's text, or drops the stored one when the CVE has none any more (found is false).
func (p *Poller) storeText(ctx context.Context, l textLookup, text CVEText, found bool, now time.Time) (changed bool, err error) {
	if !found {
		return true, p.o.Store.DropText(ctx, SrcOSV, l.cve)
	}
	return p.o.Store.PutText(ctx, store.SourceRecord{Source: SrcOSV, SourceID: l.cve, VulnID: l.vulnID, URL: text.URL,
		Summary: text.Summary, Details: text.Details}, now)
}

// textLookups lists the lookups for vulns with an open finding: first the CVEs whose vuln has neither summary nor
// details, the most urgent first, then the texts due for a refresh, the oldest first. A vuln with a CVE alias always
// has a CVE id (store.UpsertAdvisory).
func (p *Poller) textLookups(ctx context.Context, now time.Time) ([]textLookup, error) {
	fs, err := p.o.Store.Findings(ctx, store.FindingQuery{})
	if err != nil {
		return nil, err
	}
	var ids []string
	open := map[string]bool{}
	for _, f := range fs {
		if !open[f.VulnID] && strings.HasPrefix(f.VulnID, "CVE-") {
			open[f.VulnID] = true
			ids = append(ids, f.VulnID)
		}
	}
	vulns, err := p.o.Store.VulnsByID(ctx, ids)
	if err != nil {
		return nil, err
	}
	var out []textLookup
	for _, id := range ids {
		if v, ok := vulns[id]; ok && strings.TrimSpace(v.Text()) == "" {
			out = append(out, textLookup{cve: id, vulnID: id})
		}
	}
	used, err := p.o.Store.TextsInUse(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range used {
		if open[r.VulnID] && now.Sub(r.FetchedAt) >= textRefresh {
			out = append(out, textLookup{cve: r.SourceID, vulnID: r.VulnID, refresh: true})
		}
	}
	return out, nil
}
