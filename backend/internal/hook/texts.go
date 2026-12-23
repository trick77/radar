package hook

import (
	"context"
	"encoding/json"
	"time"
)

// textsPerDelivery keeps a delivery of texts well under the 256 KiB the receiver takes: a text is at most 600
// characters, of up to six bytes each once escaped.
const textsPerDelivery = 50

// textPayload is the JSON body of a delivery of texts: the format of a findings delivery, without findings.
type textPayload struct {
	Schema   int        `json:"schema"`
	Findings []struct{} `json:"findings"`
	Texts    []hookText `json:"texts"`
}

// hookText is a vuln's plain text, under the id its findings were pushed with.
type hookText struct {
	VulnID    string    `json:"vuln_id"`
	Plain     string    `json:"plain"`
	WrittenAt time.Time `json:"written_at"`
}

// RunTexts queues the plain texts of pushed vulns that are new or changed since they were last queued, and delivers
// what is due. A text goes on its own, after the findings: those are pushed before any text is written and must not
// wait for one.
func (d *Deliverer) RunTexts(ctx context.Context) error {
	if d.o.URL == "" {
		return nil
	}
	queued := false
	for {
		texts, err := d.o.Store.UnsentHookTexts(ctx, textsPerDelivery)
		if err != nil {
			return err
		}
		if len(texts) == 0 {
			break
		}
		p := textPayload{Schema: 1, Findings: []struct{}{}}
		for _, t := range texts {
			p.Texts = append(p.Texts, hookText{VulnID: t.VulnID, Plain: t.Text, WrittenAt: t.WrittenAt.UTC()})
		}
		payload, err := json.Marshal(p)
		if err != nil {
			return err
		}
		if err := d.o.Store.QueueHookTexts(ctx, texts, payload, d.o.Now()); err != nil {
			return err
		}
		queued = true
	}
	if !queued {
		return nil
	}
	return d.Run(ctx)
}
