package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Finding levels, most urgent first.
const (
	LevelNow   = "now"
	LevelSoon  = "soon"
	LevelWatch = "watch"
)

// Finding verdicts.
const (
	VerdictAffected = "affected"
	VerdictUnknown  = "unknown"
)

// LevelRank orders levels: watch 1, soon 2, now 3, anything else 0.
func LevelRank(level string) int {
	switch level {
	case LevelWatch:
		return 1
	case LevelSoon:
		return 2
	case LevelNow:
		return 3
	default:
		return 0
	}
}

// levelRankSQL is LevelRank in SQL, over the column level.
const levelRankSQL = `CASE level WHEN 'now' THEN 3 WHEN 'soon' THEN 2 WHEN 'watch' THEN 1 ELSE 0 END`

// SaveFinding inserts f or updates the row with the same (vuln, product, component, running): version, verdict,
// fixed_in, clean_in, fix_known, level, triggers and last_seen are overwritten, resolved_at is cleared, first_seen and baseline are kept.
// Re-opening a resolved row deletes its alerts in the same transaction, so its triggers alert again.
// It sets f.ID (and f.FirstSeen, f.Baseline to the kept values) and reports whether the row is new (or was resolved
// before) and the level it had before ("" when new). A zero f.FirstSeen on a new row is f.LastSeen.
func (s *Store) SaveFinding(ctx context.Context, f *Finding) (isNew bool, prevLevel string, err error) {
	triggers, err := jsonList(f.Triggers)
	if err != nil {
		return false, "", err
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		var (
			id        int64
			level     string
			baseline  bool
			firstSeen int64
			resolved  sql.NullInt64
		)
		err := tx.QueryRowContext(ctx, `SELECT id, level, baseline, first_seen, resolved_at FROM finding
			WHERE vuln_id = ? AND product_id = ? AND component = ? AND running = ?`,
			f.VulnID, f.ProductID, f.Component, f.Running).Scan(&id, &level, &baseline, &firstSeen, &resolved)
		if errors.Is(err, sql.ErrNoRows) {
			if f.FirstSeen.IsZero() {
				f.FirstSeen = f.LastSeen
			}
			isNew, prevLevel = true, ""
			return tx.QueryRowContext(ctx, `INSERT INTO finding (vuln_id, product_id, component, running, version,
					verdict, fixed_in, clean_in, fix_known, deploy, level, triggers, baseline, first_seen, last_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`,
				f.VulnID, f.ProductID, f.Component, f.Running, f.Version, f.Verdict, f.FixedIn, f.CleanIn,
				nullInt(f.FixKnown), f.Deploy, f.Level, triggers, boolInt(f.Baseline), f.FirstSeen.Unix(),
				f.LastSeen.Unix()).Scan(&f.ID)
		}
		if err != nil {
			return err
		}
		isNew, prevLevel = resolved.Valid, level
		f.ID, f.Baseline, f.FirstSeen = id, baseline, unixTime(firstSeen)
		if resolved.Valid {
			// Re-opened: what was told before the resolve is old news, its triggers alert afresh.
			if _, err := tx.ExecContext(ctx, `DELETE FROM alert WHERE finding_id = ?`, id); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE finding SET version = ?, verdict = ?, fixed_in = ?, clean_in = ?,
			fix_known = ?, deploy = ?, level = ?, triggers = ?, last_seen = ?, resolved_at = NULL WHERE id = ?`,
			f.Version, f.Verdict, f.FixedIn, f.CleanIn, nullInt(f.FixKnown), f.Deploy, f.Level, triggers,
			f.LastSeen.Unix(), id)
		return err
	})
	if err != nil {
		return false, "", err
	}
	f.ResolvedAt = nil
	return isNew, prevLevel, nil
}

// ResolveFinding marks a finding resolved at at and drops its mute; a finding already resolved keeps its time.
func (s *Store) ResolveFinding(ctx context.Context, id int64, at time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE finding SET resolved_at = ? WHERE id = ? AND resolved_at IS NULL`,
			at.Unix(), id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM mute WHERE finding_id = ?`, id)
		return err
	})
}

// InheritFinding hands what finding from has been told and decided over to finding to, its successor after the
// running version changed: to takes from's baseline and first_seen, from's alerts move to to (dedup re-keyed
// "f<to>:<trigger>", a key to already holds stays where it is) and from's mute is copied unless to has one; from
// records to as its successor, so a mute link signed for from finds to. One transaction.
func (s *Store) InheritFinding(ctx context.Context, from, to int64) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE finding SET
				baseline = (SELECT baseline FROM finding WHERE id = ?),
				first_seen = (SELECT first_seen FROM finding WHERE id = ?)
			WHERE id = ? AND EXISTS (SELECT 1 FROM finding WHERE id = ?)`, from, from, to, from); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE finding SET successor_id = ? WHERE id = ? AND id != ?`,
			to, from, to); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE OR IGNORE alert SET finding_id = ?,
				dedup = 'f' || ? || substr(dedup, instr(dedup, ':'))
			WHERE finding_id = ?`, to, to, from); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO mute (finding_id, muted_at, level, note)
			SELECT ?, muted_at, level, note FROM mute WHERE finding_id = ? ON CONFLICT (finding_id) DO NOTHING`, to, from)
		return err
	})
}

const findingCols = `id, vuln_id, product_id, component, running, version, verdict, fixed_in, clean_in, fix_known,
	level, triggers, baseline, first_seen, last_seen, resolved_at, successor_id, deploy,
	COALESCE((SELECT v.upstream FROM component_version v WHERE v.product_id = finding.product_id
		AND v.component = finding.component AND v.running = finding.running), '')`

// nullInt is *n, NULL when nil.
func nullInt(n *int) any {
	if n == nil {
		return nil
	}
	return *n
}

// scanFinding reads a row of findingCols.
func scanFinding(row interface{ Scan(dest ...any) error }) (Finding, error) {
	var (
		f                   Finding
		triggers            string
		firstSeen, lastSeen int64
		resolved, successor sql.NullInt64
		fixKnown            sql.NullInt64
	)
	if err := row.Scan(&f.ID, &f.VulnID, &f.ProductID, &f.Component, &f.Running, &f.Version, &f.Verdict, &f.FixedIn,
		&f.CleanIn, &fixKnown, &f.Level, &triggers, &f.Baseline, &firstSeen, &lastSeen, &resolved,
		&successor, &f.Deploy, &f.Upstream); err != nil {
		return Finding{}, err
	}
	if fixKnown.Valid {
		n := int(fixKnown.Int64)
		f.FixKnown = &n
	}
	var err error
	if f.Triggers, err = decodeList[string](triggers); err != nil {
		return Finding{}, err
	}
	f.FirstSeen, f.LastSeen, f.ResolvedAt = unixTime(firstSeen), unixTime(lastSeen), ptrFromNull(resolved)
	f.SuccessorID = successor.Int64
	return f, nil
}

// maxSuccessors bounds how far LatestFinding follows successors.
const maxSuccessors = 100

// LatestFinding reads a finding by id and follows its successors to the newest one; ok is false when id is unknown.
// A chain that loops or is longer than 100 ends where it stands.
func (s *Store) LatestFinding(ctx context.Context, id int64) (f Finding, ok bool, err error) {
	f, ok, err = s.Finding(ctx, id)
	seen := map[int64]bool{}
	for i := 0; ok && err == nil && f.SuccessorID != 0 && i < maxSuccessors; i++ {
		seen[f.ID] = true
		if seen[f.SuccessorID] {
			break
		}
		next, found, nerr := s.Finding(ctx, f.SuccessorID)
		if nerr != nil {
			return Finding{}, false, nerr
		}
		if !found {
			break
		}
		f = next
	}
	return f, ok, err
}

// Finding reads a finding by id.
func (s *Store) Finding(ctx context.Context, id int64) (f Finding, ok bool, err error) {
	f, err = scanFinding(s.db.QueryRowContext(ctx, `SELECT `+findingCols+` FROM finding WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Finding{}, false, nil
	}
	if err != nil {
		return Finding{}, false, err
	}
	return f, true, nil
}

// FindingQuery filters Findings; the zero value is every open finding.
type FindingQuery struct {
	// ProductID and VulnID narrow to one product or vuln when set.
	ProductID, VulnID string
	// IncludeResolved lists resolved findings too.
	IncludeResolved bool
}

// Findings lists the findings q selects, by level rank descending, then first_seen descending.
func (s *Store) Findings(ctx context.Context, q FindingQuery) ([]Finding, error) {
	var (
		where []string
		args  []any
	)
	if !q.IncludeResolved {
		where = append(where, `resolved_at IS NULL`)
	}
	if q.ProductID != "" {
		where, args = append(where, `product_id = ?`), append(args, q.ProductID)
	}
	if q.VulnID != "" {
		where, args = append(where, `vuln_id = ?`), append(args, q.VulnID)
	}
	query := `SELECT ` + findingCols + ` FROM finding`
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, ` AND `) //nolint:gosec // G202: only fixed column conditions with "?" are joined
	}
	query += ` ORDER BY ` + levelRankSQL + ` DESC, first_seen DESC, id DESC`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Finding
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// SetMute mutes a finding, replacing an earlier mute.
func (s *Store) SetMute(ctx context.Context, m Mute) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO mute (finding_id, muted_at, level, note) VALUES (?, ?, ?, ?)
		ON CONFLICT (finding_id) DO UPDATE SET muted_at = excluded.muted_at, level = excluded.level,
			note = excluded.note`, m.FindingID, m.MutedAt.Unix(), m.Level, m.Note)
	return err
}

// openSiblingIDs selects the open findings of the same product, vuln and component as finding ?, other than it:
// the same vuln at other running versions.
const openSiblingIDs = `SELECT s.id FROM finding s JOIN finding f ON f.id = ?
	WHERE s.id != f.id AND s.resolved_at IS NULL AND s.product_id = f.product_id AND s.vuln_id = f.vuln_id
		AND s.component = f.component`

// OpenSiblings lists the open findings of f's product, vuln and component other than f, oldest first_seen first.
func (s *Store) OpenSiblings(ctx context.Context, f Finding) ([]Finding, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+findingCols+` FROM finding WHERE id IN (`+openSiblingIDs+`)
		ORDER BY first_seen, id`, f.ID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Finding
	for rows.Next() {
		sf, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sf)
	}
	return out, rows.Err()
}

// SetMuteGroup mutes m's finding and its open siblings (OpenSiblings) alike: one mute per vuln on a component,
// whichever running versions have it.
func (s *Store) SetMuteGroup(ctx context.Context, m Mute) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO mute (finding_id, muted_at, level, note)
		SELECT id, ?, ?, ? FROM finding WHERE id = ? OR id IN (`+openSiblingIDs+`)
		ON CONFLICT (finding_id) DO UPDATE SET muted_at = excluded.muted_at, level = excluded.level,
			note = excluded.note`, m.MutedAt.Unix(), m.Level, m.Note, m.FindingID, m.FindingID)
	return err
}

// ClearMuteGroup unmutes a finding and its open siblings; n is the number of mutes removed.
func (s *Store) ClearMuteGroup(ctx context.Context, findingID int64) (n int64, err error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM mute WHERE finding_id = ? OR finding_id IN (`+openSiblingIDs+`)`,
		findingID, findingID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ClearMute unmutes a finding.
func (s *Store) ClearMute(ctx context.Context, findingID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM mute WHERE finding_id = ?`, findingID)
	return err
}

// Mute reads a finding's mute.
func (s *Store) Mute(ctx context.Context, findingID int64) (m Mute, ok bool, err error) {
	var at int64
	err = s.db.QueryRowContext(ctx, `SELECT finding_id, muted_at, level, note FROM mute WHERE finding_id = ?`,
		findingID).Scan(&m.FindingID, &at, &m.Level, &m.Note)
	if errors.Is(err, sql.ErrNoRows) {
		return Mute{}, false, nil
	}
	if err != nil {
		return Mute{}, false, err
	}
	m.MutedAt = unixTime(at)
	return m, true, nil
}

// Mutes maps every muted finding's id to its mute.
func (s *Store) Mutes(ctx context.Context) (map[int64]Mute, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT finding_id, muted_at, level, note FROM mute`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[int64]Mute{}
	for rows.Next() {
		var (
			m  Mute
			at int64
		)
		if err := rows.Scan(&m.FindingID, &at, &m.Level, &m.Note); err != nil {
			return nil, err
		}
		m.MutedAt = unixTime(at)
		out[m.FindingID] = m
	}
	return out, rows.Err()
}

// PutSnapshot counts the open findings per product and level as the snapshot of day, replacing that day's rows. A
// product without open findings gets a zero row.
func (s *Store) PutSnapshot(ctx context.Context, day string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM snapshot WHERE day = ?`, day); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO snapshot (day, product_id, now, soon, watch)
			SELECT ?, p.id,
				count(CASE f.level WHEN 'now' THEN 1 END),
				count(CASE f.level WHEN 'soon' THEN 1 END),
				count(CASE f.level WHEN 'watch' THEN 1 END)
			FROM product p LEFT JOIN finding f ON f.product_id = p.id AND f.resolved_at IS NULL
			GROUP BY p.id`, day)
		return err
	})
}

// Snapshots lists the snapshots from fromDay on, of one product or, with productID "", of all; by day, then product.
func (s *Store) Snapshots(ctx context.Context, productID string, fromDay string) ([]Snapshot, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT day, product_id, now, soon, watch FROM snapshot
		WHERE day >= ? AND (? = '' OR product_id = ?) ORDER BY day, product_id`, fromDay, productID, productID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Snapshot
	for rows.Next() {
		var sn Snapshot
		if err := rows.Scan(&sn.Day, &sn.ProductID, &sn.Now, &sn.Soon, &sn.Watch); err != nil {
			return nil, err
		}
		out = append(out, sn)
	}
	return out, rows.Err()
}
