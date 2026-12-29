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
	// maxTexts caps the lookups.
	maxTexts = 40
	// maxTextFailures ends the lookups: the source is down, not one record odd.
	maxTextFailures = 3
)

// How long a CVE whose lookup gave no text rests.
const (
	textRetryMissing = 24 * time.Hour // a reserved CVE is published later
	textRetryFailed  = time.Hour
)

// CVEText is what a CVE's own record says in words. It has no severity, aliases, dates or affected versions on
// purpose: a record fetched only for its text must not move a level or a verdict.
type CVEText struct {
	Summary string
	Details string
	URL     string
}

// ingestTexts fetches the CVE's own OSV record for vulns with an open finding that no stored record describes, the
// most urgent first, and stores its text as an OSV record. A vuln is asked about until it has a text: again after a
// day when nothing was found, after an hour when the lookup failed. Only a store fault or the context's end is an
// error.
func (p *Poller) ingestTexts(ctx context.Context, ps *pass) error {
	todo, err := p.textless(ctx)
	if err != nil {
		return err
	}
	open := make(map[string]bool, len(todo))
	for _, id := range todo {
		open[id] = true
	}
	maps.DeleteFunc(p.textNext, func(id string, _ time.Time) bool { return !open[id] })
	asked, failures := 0, 0
	for _, id := range todo {
		if asked == maxTexts || failures == maxTextFailures {
			return nil
		}
		if ps.now.Before(p.textNext[id]) {
			continue
		}
		known, err := p.hasOSVRecord(ctx, id)
		if err != nil {
			return err
		}
		if known {
			continue // the regular fetches keep it up to date; writing over it would drop its severity
		}
		asked++
		text, ok, err := p.o.Sources.CVEText(ctx, id)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			p.o.Log.Warn("cve text lookup failed", "cve", id, logging.Err(err))
			if source.RateLimited(err) {
				return nil
			}
			failures++
			p.textNext[id] = ps.now.Add(textRetryFailed)
			continue
		}
		if !ok {
			p.textNext[id] = ps.now.Add(textRetryMissing)
			continue
		}
		_, changed, err := p.o.Store.UpsertAdvisory(ctx, source.Advisory{Source: SrcOSV, ID: id, Summary: text.Summary,
			Details: text.Details, URL: text.URL}, ps.now)
		if err != nil {
			return err
		}
		ps.changed = ps.changed || changed
	}
	return nil
}

// textless lists the CVEs with an open finding whose vuln has neither summary nor details, the most urgent first. A
// vuln with a CVE alias always has a CVE id (store.UpsertAdvisory).
func (p *Poller) textless(ctx context.Context) ([]string, error) {
	fs, err := p.o.Store.Findings(ctx, store.FindingQuery{})
	if err != nil {
		return nil, err
	}
	var ids []string
	seen := map[string]bool{}
	for _, f := range fs {
		if !seen[f.VulnID] && strings.HasPrefix(f.VulnID, "CVE-") {
			seen[f.VulnID] = true
			ids = append(ids, f.VulnID)
		}
	}
	vulns, err := p.o.Store.VulnsByID(ctx, ids)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, id := range ids {
		if v, ok := vulns[id]; ok && strings.TrimSpace(v.Text()) == "" {
			out = append(out, id)
		}
	}
	return out, nil
}

// hasOSVRecord reports whether OSV's record named id itself is stored.
func (p *Poller) hasOSVRecord(ctx context.Context, id string) (bool, error) {
	recs, err := p.o.Store.Records(ctx, id)
	if err != nil {
		return false, err
	}
	for _, r := range recs {
		if r.Source == SrcOSV && strings.EqualFold(r.SourceID, id) {
			return true, nil
		}
	}
	return false, nil
}
