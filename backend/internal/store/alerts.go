package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// QueueAlert inserts a unless its Dedup already exists; queued is false then. It sets a.ID when queued.
func (s *Store) QueueAlert(ctx context.Context, a *Alert) (queued bool, err error) {
	var findingID any
	if a.FindingID != 0 {
		findingID = a.FindingID
	}
	err = s.db.QueryRowContext(ctx, `INSERT INTO alert (finding_id, product_id, dedup, level, title, body, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (dedup) DO NOTHING RETURNING id`,
		findingID, a.ProductID, a.Dedup, a.Level, a.Title, a.Body, a.CreatedAt.Unix()).Scan(&a.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

const alertCols = `id, finding_id, product_id, dedup, level, title, body, created_at, sent_at, attempts, last_error`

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
			a         Alert
			findingID sql.NullInt64
			created   int64
			sent      sql.NullInt64
		)
		if err := rows.Scan(&a.ID, &findingID, &a.ProductID, &a.Dedup, &a.Level, &a.Title, &a.Body, &created, &sent,
			&a.Attempts, &a.LastError); err != nil {
			return nil, err
		}
		a.FindingID, a.CreatedAt, a.SentAt = findingID.Int64, unixTime(created), ptrFromNull(sent)
		out = append(out, a)
	}
	return out, rows.Err()
}

// PendingAlerts lists the alerts not sent yet and tried fewer than maxAttempts times, oldest first.
func (s *Store) PendingAlerts(ctx context.Context, maxAttempts int) ([]Alert, error) {
	return s.queryAlerts(ctx, `SELECT `+alertCols+` FROM alert WHERE sent_at IS NULL AND attempts < ?
		ORDER BY created_at, id`, maxAttempts)
}

// MarkAlertSent records an alert as sent at at.
func (s *Store) MarkAlertSent(ctx context.Context, id int64, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alert SET sent_at = ? WHERE id = ?`, at.Unix(), id)
	return err
}

// MarkAlertFailed counts a failed attempt to send an alert and keeps its error.
func (s *Store) MarkAlertFailed(ctx context.Context, id int64, errText string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alert SET attempts = attempts + 1, last_error = ? WHERE id = ?`,
		errText, id)
	return err
}

// AlertsFor lists a finding's alerts, oldest first.
func (s *Store) AlertsFor(ctx context.Context, findingID int64) ([]Alert, error) {
	return s.queryAlerts(ctx, `SELECT `+alertCols+` FROM alert WHERE finding_id = ? ORDER BY created_at, id`,
		findingID)
}

// AddActivity appends an entry to the activity feed.
func (s *Store) AddActivity(ctx context.Context, a Activity) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO activity (at, kind, product_id, vuln_id, text) VALUES (?, ?, ?, ?, ?)`,
		a.At.Unix(), a.Kind, a.ProductID, a.VulnID, a.Text)
	return err
}

// RecentActivity lists the newest limit entries of the activity feed, newest first.
func (s *Store) RecentActivity(ctx context.Context, limit int) ([]Activity, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, at, kind, product_id, vuln_id, text FROM activity
		ORDER BY at DESC, id DESC LIMIT ?`, limit)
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
