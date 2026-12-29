package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// PutText stores r as a text-only record of the vuln r.VulnID and recomputes the vuln's text. Only r's key, URL,
// summary and details are read: whatever else it says is not stored. Unlike UpsertAdvisory
// it never creates, merges or renames a vuln and adds no alias: words must not decide which records belong together.
// A full record under the same key, or one of another vuln, is left as it is. changed is false when nothing but the
// fetch time changed.
func (s *Store) PutText(ctx context.Context, r SourceRecord, now time.Time) (changed bool, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		var (
			vulnID, url, summary, details string
			textOnly                      bool
		)
		err := tx.QueryRowContext(ctx, `SELECT vuln_id, url, summary, details, text_only FROM source_record
			WHERE source = ? AND source_id = ?`, r.Source, r.SourceID).Scan(&vulnID, &url, &summary, &details, &textOnly)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		case !textOnly || vulnID != r.VulnID:
			return nil
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO source_record (source, source_id, vuln_id, url, summary, details,
				text_only, fetched_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?)
			ON CONFLICT (source, source_id) DO UPDATE SET url = excluded.url, summary = excluded.summary,
				details = excluded.details, fetched_at = excluded.fetched_at`,
			r.Source, r.SourceID, r.VulnID, r.URL, r.Summary, r.Details, now.Unix()); err != nil {
			return err
		}
		changed = vulnID == "" || url != r.URL || summary != r.Summary || details != r.Details
		return recomputeVuln(ctx, tx, r.VulnID)
	})
	return changed && err == nil, err
}

// DropText deletes the text-only record (src, id) and recomputes its vuln's text; a full record stays.
func (s *Store) DropText(ctx context.Context, src, id string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var vulnID string
		err := tx.QueryRowContext(ctx, `DELETE FROM source_record WHERE source = ? AND source_id = ? AND text_only = 1
			RETURNING vuln_id`, src, id).Scan(&vulnID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return recomputeVuln(ctx, tx, vulnID)
	})
}

// TextsInUse lists the text-only records whose vuln has no words from any full record, the longest unfetched first;
// only their key, vuln and fetch time are read.
func (s *Store) TextsInUse(ctx context.Context) ([]SourceRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT t.source, t.source_id, t.vuln_id, t.fetched_at FROM source_record t
		WHERE t.text_only = 1 AND NOT EXISTS (SELECT 1 FROM source_record r WHERE r.vuln_id = t.vuln_id
			AND r.text_only = 0 AND r.withdrawn = 0 AND trim(r.summary || r.details, char(9, 10, 13, 32)) != '')
		ORDER BY t.fetched_at, t.source_id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []SourceRecord
	for rows.Next() {
		r := SourceRecord{TextOnly: true}
		var at int64
		if err := rows.Scan(&r.Source, &r.SourceID, &r.VulnID, &at); err != nil {
			return nil, err
		}
		r.FetchedAt = unixTime(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// HasRecord reports whether src's record id is stored, under whichever vuln; the id's case does not matter.
func (s *Store) HasRecord(ctx context.Context, src, id string) (ok bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM source_record
		WHERE source = ? AND source_id = ? COLLATE NOCASE)`, src, id).Scan(&ok)
	return ok, err
}
