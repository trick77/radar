package store

import (
	"context"
	"database/sql"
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
