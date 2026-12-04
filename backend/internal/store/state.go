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

// SetBaseline records that a product's first full ingest finished at at; its current components are baselined
// with it.
func (s *Store) SetBaseline(ctx context.Context, productID string, at time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE product SET baseline_at = ? WHERE id = ?`, at.Unix(),
			productID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO component_baseline (product_id, component, baseline_at)
			SELECT product_id, name, ? FROM component WHERE product_id = ? ON CONFLICT DO NOTHING`, at.Unix(), productID)
		return err
	})
}

// SetBaselineFor records that a product's first full ingest finished at at; of its components only those named are
// baselined with it (the ones judged so far).
func (s *Store) SetBaselineFor(ctx context.Context, productID string, at time.Time, components []string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE product SET baseline_at = ? WHERE id = ?`, at.Unix(),
			productID); err != nil {
			return err
		}
		for _, c := range components {
			if _, err := tx.ExecContext(ctx, `INSERT INTO component_baseline (product_id, component, baseline_at)
				VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, productID, c, at.Unix()); err != nil {
				return err
			}
		}
		return nil
	})
}

// SetComponentBaseline records that the first complete scan of a component added to a baselined product finished
// at at; an existing baseline is kept.
func (s *Store) SetComponentBaseline(ctx context.Context, productID, component string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO component_baseline (product_id, component, baseline_at)
		VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, productID, component, at.Unix())
	return err
}

// ComponentBaselines maps the baselined components of a product to their baseline time.
func (s *Store) ComponentBaselines(ctx context.Context, productID string) (map[string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT component, baseline_at FROM component_baseline WHERE product_id = ?`,
		productID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]time.Time{}
	for rows.Next() {
		var (
			name string
			at   int64
		)
		if err := rows.Scan(&name, &at); err != nil {
			return nil, err
		}
		out[name] = unixTime(at)
	}
	return out, rows.Err()
}
