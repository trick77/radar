package store

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"github.com/trick77/radar/internal/source"
)

// PutReleases upserts a component's releases; a stored release keeps its first_seen. added lists the versions not
// stored before, in the order of rs.
func (s *Store) PutReleases(ctx context.Context, productID, component string, rs []source.Release, now time.Time) (added []string, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		added = nil
		for _, r := range rs {
			res, err := tx.ExecContext(ctx, `INSERT INTO release (product_id, component, version, published, prerelease,
					yanked, first_seen) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
				productID, component, r.Version, nullTime(r.Published), boolInt(r.Prerelease), boolInt(r.Yanked),
				now.Unix())
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n == 1 {
				added = append(added, r.Version)
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE release SET published = ?, prerelease = ?, yanked = ?
				WHERE product_id = ? AND component = ? AND version = ?`, nullTime(r.Published), boolInt(r.Prerelease),
				boolInt(r.Yanked), productID, component, r.Version); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return added, nil
}

// Releases lists a component's releases by version text (callers order them by their version scheme).
func (s *Store) Releases(ctx context.Context, productID, component string) ([]Release, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT product_id, component, version, published, prerelease, yanked,
		first_seen FROM release WHERE product_id = ? AND component = ? ORDER BY version`, productID, component)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Release
	for rows.Next() {
		var (
			r         Release
			published sql.NullInt64
			firstSeen int64
		)
		if err := rows.Scan(&r.ProductID, &r.Component, &r.Version, &published, &r.Prerelease, &r.Yanked,
			&firstSeen); err != nil {
			return nil, err
		}
		r.Published, r.FirstSeen = fromNull(published), unixTime(firstSeen)
		out = append(out, r)
	}
	return out, rows.Err()
}

// PutCycles replaces a product's release cycles with cs.
func (s *Store) PutCycles(ctx context.Context, productID string, cs []source.Cycle) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM cycle WHERE product_id = ?`, productID); err != nil {
			return err
		}
		for _, c := range cs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO cycle (product_id, line, released, eol, eol_known, latest, lts)
				VALUES (?, ?, ?, ?, ?, ?, ?)`, productID, c.Line, nullTime(c.Released), nullTime(c.EOL),
				boolInt(c.EOLKnown), c.Latest, boolInt(c.LTS)); err != nil {
				return err
			}
		}
		return nil
	})
}

// Cycles lists a product's release cycles, newest release first (unknown release dates last), then by line.
func (s *Store) Cycles(ctx context.Context, productID string) ([]Cycle, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT product_id, line, released, eol, eol_known, latest, lts FROM cycle
		WHERE product_id = ? ORDER BY released DESC NULLS LAST, line`, productID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Cycle
	for rows.Next() {
		var (
			c             Cycle
			released, eol sql.NullInt64
		)
		if err := rows.Scan(&c.ProductID, &c.Line, &released, &eol, &c.EOLKnown, &c.Latest, &c.LTS); err != nil {
			return nil, err
		}
		c.Released, c.EOL = fromNull(released), fromNull(eol)
		out = append(out, c)
	}
	return out, rows.Err()
}

// PutComponentVersions replaces the component versions a running product version carries with versions
// (component name → version).
func (s *Store) PutComponentVersions(ctx context.Context, productID, running string, versions map[string]string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM component_version WHERE product_id = ? AND running = ?`,
			productID, running); err != nil {
			return err
		}
		for component, version := range versions {
			if _, err := tx.ExecContext(ctx, `INSERT INTO component_version (product_id, component, running, version)
				VALUES (?, ?, ?, ?)`, productID, component, running, version); err != nil {
				return err
			}
		}
		return nil
	})
}

// ComponentVersions lists a product's component versions by running version, then component.
func (s *Store) ComponentVersions(ctx context.Context, productID string) ([]ComponentVersion, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT product_id, component, running, version FROM component_version
		WHERE product_id = ? ORDER BY running, component`, productID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ComponentVersion
	for rows.Next() {
		var cv ComponentVersion
		if err := rows.Scan(&cv.ProductID, &cv.Component, &cv.Running, &cv.Version); err != nil {
			return nil, err
		}
		out = append(out, cv)
	}
	return out, rows.Err()
}

// PutReleaseChecks replaces a product's release checks with checks, in one transaction. A set equal to the stored
// one (checked_at aside) writes nothing; changed reports whether the set was written.
func (s *Store) PutReleaseChecks(ctx context.Context, productID string, checks []ReleaseCheck) (changed bool, err error) {
	want := slices.Clone(checks)
	slices.SortFunc(want, func(a, b ReleaseCheck) int {
		return cmp.Or(strings.Compare(a.Component, b.Component), strings.Compare(a.Version, b.Version))
	})
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		have, err := releaseChecks(ctx, tx, productID)
		if err != nil {
			return err
		}
		if slices.EqualFunc(have, want, sameCheck) {
			changed = false
			return nil
		}
		changed = true
		if _, err := tx.ExecContext(ctx, `DELETE FROM release_check WHERE product_id = ?`, productID); err != nil {
			return err
		}
		for _, c := range want {
			affected, err := jsonList(c.Affected)
			if err != nil {
				return err
			}
			unknown, err := jsonList(c.Unknown)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO release_check (product_id, component, version, affected,
					unknown, complete, checked_at) VALUES (?, ?, ?, ?, ?, ?, ?)`, productID, c.Component, c.Version,
				affected, unknown, boolInt(c.Complete), c.CheckedAt.Unix()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return changed, nil
}

// sameCheck reports whether two release checks are equal, checked_at and product aside.
func sameCheck(a, b ReleaseCheck) bool {
	return a.Component == b.Component && a.Version == b.Version && a.Complete == b.Complete &&
		slices.Equal(a.Affected, b.Affected) && slices.Equal(a.Unknown, b.Unknown)
}

// ReleaseChecks lists a product's release checks by component, then version text.
func (s *Store) ReleaseChecks(ctx context.Context, productID string) ([]ReleaseCheck, error) {
	return releaseChecks(ctx, s.db, productID)
}

// releaseChecks reads a product's release checks through q, by component, then version text.
func releaseChecks(ctx context.Context, q interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}, productID string) ([]ReleaseCheck, error) {
	rows, err := q.QueryContext(ctx, `SELECT product_id, component, version, affected, unknown, complete, checked_at
		FROM release_check WHERE product_id = ? ORDER BY component, version`, productID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReleaseCheck
	for rows.Next() {
		var (
			c                 ReleaseCheck
			affected, unknown string
			checkedAt         int64
		)
		if err := rows.Scan(&c.ProductID, &c.Component, &c.Version, &affected, &unknown, &c.Complete,
			&checkedAt); err != nil {
			return nil, err
		}
		if c.Affected, err = decodeList[string](affected); err != nil {
			return nil, err
		}
		if c.Unknown, err = decodeList[string](unknown); err != nil {
			return nil, err
		}
		c.CheckedAt = unixTime(checkedAt)
		out = append(out, c)
	}
	return out, rows.Err()
}
