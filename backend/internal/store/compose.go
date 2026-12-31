package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// ComposeOwned lists the watchlist products' containers that share a compose project (same host and socket) with an
// own image whose repo is known, on the hosts seen since dropBefore. Only a container's primary product and only a
// known version count. Own images of different repos in one project give one row per repo.
func (s *Store) ComposeOwned(ctx context.Context, dropBefore time.Time) ([]ComposeContainer, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT t.product_id, t.version, t.image, op.repo
		FROM host_image t
			JOIN product tp ON tp.id = t.product_id AND tp.origin = ?
			JOIN host h ON h.id = t.host_id AND h.last_seen >= ?
			JOIN host_image o ON o.host_id = t.host_id AND o.socket = t.socket AND o.compose_project = t.compose_project
			JOIN product op ON op.id = o.product_id AND op.origin = ? AND op.repo <> ''
		WHERE t.version <> '' AND t.compose_project <> ''
		ORDER BY op.repo, t.image, t.product_id, t.version`, OriginFile, dropBefore.Unix(), OriginImage)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ComposeContainer
	for rows.Next() {
		var c ComposeContainer
		if err := rows.Scan(&c.ProductID, &c.Version, &c.Image, &c.Repo); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// HookComposes lists every compose-image finding owed or pushed to the hook, by repo, image, vuln and fixed version.
func (s *Store) HookComposes(ctx context.Context) ([]HookCompose, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT repo, image, vuln_id, fixed_in, level, tag, checked_at, queued_at
		FROM hook_compose ORDER BY repo, image, vuln_id, fixed_in`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []HookCompose
	for rows.Next() {
		var (
			h       HookCompose
			checked int64
			queued  sql.NullInt64
		)
		if err := rows.Scan(&h.Repo, &h.Image, &h.VulnID, &h.FixedIn, &h.Level, &h.Tag, &checked, &queued); err != nil {
			return nil, err
		}
		h.CheckedAt, h.QueuedAt = unixTime(checked), ptrFromNull(queued)
		out = append(out, h)
	}
	return out, rows.Err()
}

// PutHookComposeCheck records a registry check: h's Tag and CheckedAt. A new row waits (no level, not queued); a
// stored one keeps its level and queued_at. h's Level and QueuedAt are ignored.
func (s *Store) PutHookComposeCheck(ctx context.Context, h HookCompose) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO hook_compose (repo, image, vuln_id, fixed_in, tag, checked_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (repo, image, vuln_id, fixed_in) DO UPDATE SET tag = excluded.tag, checked_at = excluded.checked_at`,
		h.Repo, h.Image, h.VulnID, h.FixedIn, h.Tag, h.CheckedAt.Unix())
	return err
}

// QueueComposeHook queues a delivery of payload, marks the rows it carries as checked and queued at now with their
// Level and Tag, and adds acts to the activity feed, in one transaction. An empty payload or no rows is an error.
func (s *Store) QueueComposeHook(ctx context.Context, rows []HookCompose, payload []byte, acts []Activity,
	now time.Time) error {
	if len(payload) == 0 || len(rows) == 0 {
		return errors.New("store: compose hook without payload or rows")
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := insertHook(ctx, tx, nil, payload, now); err != nil {
			return err
		}
		for _, h := range rows {
			if _, err := tx.ExecContext(ctx, `INSERT INTO hook_compose (repo, image, vuln_id, fixed_in, level, tag,
				checked_at, queued_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (repo, image, vuln_id, fixed_in) DO UPDATE SET level = excluded.level, tag = excluded.tag,
					checked_at = excluded.checked_at, queued_at = excluded.queued_at`,
				h.Repo, h.Image, h.VulnID, h.FixedIn, h.Level, h.Tag, now.Unix(), now.Unix()); err != nil {
				return err
			}
		}
		for _, a := range acts {
			if _, err := tx.ExecContext(ctx, `INSERT INTO activity (at, kind, product_id, vuln_id, text)
				VALUES (?, ?, ?, ?, ?)`, a.At.Unix(), a.Kind, a.ProductID, a.VulnID, a.Text); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteWaitingHookComposes deletes the rows still waiting for a tag whose key (repo, image, vuln, fixed version) is
// not among keep. Queued rows stay until PruneHookComposes: they keep a finding from being pushed twice.
func (s *Store) DeleteWaitingHookComposes(ctx context.Context, keep []HookCompose) error {
	keys := make([][4]string, 0, len(keep)) // never nil: json_each('null') yields a NULL row, which would keep every row
	for _, h := range keep {
		keys = append(keys, [4]string{h.Repo, h.Image, h.VulnID, h.FixedIn})
	}
	b, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM hook_compose WHERE queued_at IS NULL
		AND (repo, image, vuln_id, fixed_in) NOT IN (SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]'),
			json_extract(value, '$[2]'), json_extract(value, '$[3]') FROM json_each(?))`, string(b))
	return err
}

// PruneHookComposes deletes the rows, queued or waiting, of the vulns without an open finding: one that opens again is
// pushed again. A muted or downgraded finding is still open and keeps its rows.
func (s *Store) PruneHookComposes(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM hook_compose
		WHERE vuln_id NOT IN (SELECT vuln_id FROM finding WHERE resolved_at IS NULL)`)
	return err
}

// moveHookComposes moves the rows of the vuln from to the vuln into, so a finding already pushed is not pushed again
// under its new id. Of two that collide a queued one stays, into's when both or neither are.
func moveHookComposes(ctx context.Context, tx *sql.Tx, into, from string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM hook_compose WHERE vuln_id = ? AND queued_at IS NULL
		AND (repo, image, fixed_in) IN (SELECT repo, image, fixed_in FROM hook_compose
			WHERE vuln_id = ? AND queued_at IS NOT NULL)`, into, from); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE OR IGNORE hook_compose SET vuln_id = ? WHERE vuln_id = ?`,
		into, from); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM hook_compose WHERE vuln_id = ?`, from)
	return err
}
