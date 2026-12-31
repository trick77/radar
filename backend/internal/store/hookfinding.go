package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// HookFindings is every own-image finding pushed to the hook, by finding id.
func (s *Store) HookFindings(ctx context.Context) (map[int64]HookFinding, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT finding_id, level, queued_at FROM hook_finding`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[int64]HookFinding{}
	for rows.Next() {
		var h HookFinding
		var queued int64
		if err := rows.Scan(&h.FindingID, &h.Level, &queued); err != nil {
			return nil, err
		}
		h.QueuedAt = unixTime(queued)
		out[h.FindingID] = h
	}
	return out, rows.Err()
}

// QueueFindingHook queues a delivery of payload, marks the findings it carries as pushed at now with their Level, and
// adds acts to the activity feed, in one transaction. An empty payload or no rows is an error.
func (s *Store) QueueFindingHook(ctx context.Context, rows []HookFinding, payload []byte, acts []Activity,
	now time.Time) error {
	if len(payload) == 0 || len(rows) == 0 {
		return errors.New("store: finding hook without payload or rows")
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := insertHook(ctx, tx, payload, now); err != nil {
			return err
		}
		for _, h := range rows {
			if _, err := tx.ExecContext(ctx, `INSERT INTO hook_finding (finding_id, level, queued_at) VALUES (?, ?, ?)
				ON CONFLICT (finding_id) DO UPDATE SET level = excluded.level, queued_at = excluded.queued_at`,
				h.FindingID, h.Level, now.Unix()); err != nil {
				return err
			}
		}
		return insertActivities(ctx, tx, acts)
	})
}

// PruneHookFindings forgets the pushes of resolved findings: one that opens again is pushed again. A finding that is
// muted, downgraded or without a fixed version for a while keeps its row, so a source going back and forth does not
// push it each time.
func (s *Store) PruneHookFindings(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM hook_finding
		WHERE finding_id IN (SELECT id FROM finding WHERE resolved_at IS NOT NULL)`)
	return err
}

// moveHookFinding hands the push of the finding from over to the finding into, which stays when from goes; into's own
// is kept.
func moveHookFinding(ctx context.Context, tx *sql.Tx, into, from int64) error {
	_, err := tx.ExecContext(ctx, `UPDATE OR IGNORE hook_finding SET finding_id = ? WHERE finding_id = ?`, into, from)
	return err
}

func insertActivities(ctx context.Context, tx *sql.Tx, acts []Activity) error {
	for _, a := range acts {
		if _, err := tx.ExecContext(ctx, `INSERT INTO activity (at, kind, product_id, vuln_id, text)
			VALUES (?, ?, ?, ?, ?)`, a.At.Unix(), a.Kind, a.ProductID, a.VulnID, a.Text); err != nil {
			return err
		}
	}
	return nil
}
