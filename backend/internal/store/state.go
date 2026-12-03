package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// SourceOK records a source's success at at and clears its error text; cursor "" keeps the stored cursor.
func (s *Store) SourceOK(ctx context.Context, src string, at time.Time, cursor string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO source_state (source, last_ok, cursor) VALUES (?, ?, ?)
		ON CONFLICT (source) DO UPDATE SET last_ok = excluded.last_ok, err_text = '',
			cursor = CASE excluded.cursor WHEN '' THEN source_state.cursor ELSE excluded.cursor END`,
		src, at.Unix(), cursor)
	return err
}

// SourceFailed records a source's failure at at with its error text.
func (s *Store) SourceFailed(ctx context.Context, src string, at time.Time, errText string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO source_state (source, last_err, err_text) VALUES (?, ?, ?)
		ON CONFLICT (source) DO UPDATE SET last_err = excluded.last_err, err_text = excluded.err_text`,
		src, at.Unix(), errText)
	return err
}

const sourceStateCols = `source, last_ok, last_err, err_text, cursor`

// scanSourceState reads a row of sourceStateCols.
func scanSourceState(row interface{ Scan(dest ...any) error }) (SourceState, error) {
	var (
		st          SourceState
		lastOK, bad sql.NullInt64
	)
	if err := row.Scan(&st.Source, &lastOK, &bad, &st.ErrText, &st.Cursor); err != nil {
		return SourceState{}, err
	}
	st.LastOK, st.LastErr = ptrFromNull(lastOK), ptrFromNull(bad)
	return st, nil
}

// SourceStates lists every source's state by source.
func (s *Store) SourceStates(ctx context.Context) ([]SourceState, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sourceStateCols+` FROM source_state ORDER BY source`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []SourceState
	for rows.Next() {
		st, err := scanSourceState(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// SourceState reads a source's state; the zero value when the source is unknown.
func (s *Store) SourceState(ctx context.Context, src string) (SourceState, error) {
	st, err := scanSourceState(s.db.QueryRowContext(ctx, `SELECT `+sourceStateCols+` FROM source_state
		WHERE source = ?`, src))
	if errors.Is(err, sql.ErrNoRows) {
		return SourceState{}, nil
	}
	return st, err
}

// SetBaseline records that a product's first full ingest finished at at.
func (s *Store) SetBaseline(ctx context.Context, productID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE product SET baseline_at = ? WHERE id = ?`, at.Unix(), productID)
	return err
}
