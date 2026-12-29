package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// QueueAlert inserts a unless its Dedup already exists; queued is false then. It sets a.ID when queued.
func (s *Store) QueueAlert(ctx context.Context, a *Alert) (queued bool, err error) {
	a.Covered, a.SentAt = false, nil
	return insertAlert(ctx, s.db, a)
}

// CoverAlert stores a as covered: sent at a.CreatedAt without a push of its own, unless its Dedup already exists;
// queued is false then. It sets a.ID when stored.
func (s *Store) CoverAlert(ctx context.Context, a *Alert) (queued bool, err error) {
	asCovered(a)
	return insertAlert(ctx, s.db, a)
}

// QueueSummary queues summary and stores every alert of covered as covered (CoverAlert), in one transaction:
// either the summary and all its covered rows are stored or none. A summary with Covered set is itself stored as
// covered (no channel to push it through). A summary whose Dedup exists already stores nothing; queued is false
// then. A covered row whose Dedup exists is left as it is.
func (s *Store) QueueSummary(ctx context.Context, summary *Alert, covered []Alert) (queued bool, err error) {
	if summary.Covered {
		asCovered(summary)
	} else {
		summary.SentAt = nil
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if queued, err = insertAlert(ctx, tx, summary); err != nil || !queued {
			return err
		}
		for i := range covered {
			asCovered(&covered[i])
			if _, err := insertAlert(ctx, tx, &covered[i]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return queued, nil
}

// asCovered marks a as covered, sent at its creation.
func asCovered(a *Alert) {
	at := a.CreatedAt
	a.Covered, a.SentAt = true, &at
}

// insertAlert inserts a unless its Dedup exists and sets a.ID.
func insertAlert(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, a *Alert) (bool, error) {
	var findingID, listingID any
	if a.FindingID != 0 {
		findingID = a.FindingID
	}
	if a.ListingID != 0 {
		listingID = a.ListingID
	}
	err := q.QueryRowContext(ctx, `INSERT INTO alert (finding_id, listing_id, product_id, dedup, level, title, body,
			created_at, sent_at, covered)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (dedup) DO NOTHING RETURNING id`,
		findingID, listingID, a.ProductID, a.Dedup, a.Level, a.Title, a.Body, a.CreatedAt.Unix(), nullTimePtr(a.SentAt),
		boolInt(a.Covered)).Scan(&a.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

const alertCols = `id, finding_id, listing_id, product_id, dedup, level, title, body, created_at, sent_at, attempts,
	last_error, covered, last_attempt, gave_up_at`

// queryAlerts reads the alerts of a query over alertCols.
func (s *Store) queryAlerts(ctx context.Context, query string, args ...any) ([]Alert, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Alert
	for rows.Next() {
		var (
			a          Alert
			findingID  sql.NullInt64
			listingID  sql.NullInt64
			created    int64
			sent       sql.NullInt64
			last, gave sql.NullInt64
		)
		if err := rows.Scan(&a.ID, &findingID, &listingID, &a.ProductID, &a.Dedup, &a.Level, &a.Title, &a.Body,
			&created, &sent, &a.Attempts, &a.LastError, &a.Covered, &last, &gave); err != nil {
			return nil, err
		}
		a.ListingID = listingID.Int64
		a.FindingID, a.CreatedAt, a.SentAt = findingID.Int64, unixTime(created), ptrFromNull(sent)
		a.LastAttempt, a.GaveUpAt = ptrFromNull(last), ptrFromNull(gave)
		out = append(out, a)
	}
	return out, rows.Err()
}

// PendingAlerts lists the alerts neither sent nor given up, oldest first.
func (s *Store) PendingAlerts(ctx context.Context) ([]Alert, error) {
	return s.queryAlerts(ctx, `SELECT `+alertCols+` FROM alert WHERE sent_at IS NULL AND gave_up_at IS NULL
		ORDER BY created_at, id`)
}

// MarkAlertSent records an alert as sent at at.
func (s *Store) MarkAlertSent(ctx context.Context, id int64, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alert SET sent_at = ? WHERE id = ?`, at.Unix(), id)
	return err
}

// MarkAlertFailed counts a failed attempt to send an alert at at and keeps its error.
func (s *Store) MarkAlertFailed(ctx context.Context, id int64, errText string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alert SET attempts = attempts + 1, last_error = ?, last_attempt = ?
		WHERE id = ?`, errText, at.Unix(), id)
	return err
}

// GiveUpAlert drops an alert for good at at with text as its last error; an alert given up already keeps its time.
func (s *Store) GiveUpAlert(ctx context.Context, id int64, text string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alert SET gave_up_at = ?, last_error = ? WHERE id = ? AND gave_up_at IS NULL`,
		at.Unix(), text, id)
	return err
}

// AlertsFor lists a finding's alerts, oldest first.
func (s *Store) AlertsFor(ctx context.Context, findingID int64) ([]Alert, error) {
	return s.queryAlerts(ctx, `SELECT `+alertCols+` FROM alert WHERE finding_id = ? ORDER BY created_at, id`,
		findingID)
}

// AlertsForListing lists a network listing's alerts, oldest first.
func (s *Store) AlertsForListing(ctx context.Context, listingID int64) ([]Alert, error) {
	return s.queryAlerts(ctx, `SELECT `+alertCols+` FROM alert WHERE listing_id = ? ORDER BY created_at, id`,
		listingID)
}

// AddActivity appends an entry to the activity feed.
func (s *Store) AddActivity(ctx context.Context, a Activity) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO activity (at, kind, product_id, vuln_id, text) VALUES (?, ?, ?, ?, ?)`,
		a.At.Unix(), a.Kind, a.ProductID, a.VulnID, a.Text)
	return err
}

// RecentActivity lists the newest limit entries of the activity feed that are of none of the kinds in without, newest
// first.
func (s *Store) RecentActivity(ctx context.Context, limit int, without ...string) ([]Activity, error) {
	q, args := `SELECT id, at, kind, product_id, vuln_id, text FROM activity`, []any{}
	if len(without) > 0 {
		q += ` WHERE kind NOT IN (` + placeholders(len(without)) + `)`
		for _, k := range without {
			args = append(args, k)
		}
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY at DESC, id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Activity
	for rows.Next() {
		var (
			a  Activity
			at int64
		)
		if err := rows.Scan(&a.ID, &at, &a.Kind, &a.ProductID, &a.VulnID, &a.Text); err != nil {
			return nil, err
		}
		a.At = unixTime(at)
		out = append(out, a)
	}
	return out, rows.Err()
}
