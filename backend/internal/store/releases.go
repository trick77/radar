package store

import (
	"cmp"
	"context"
	"database/sql"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/trick77/radar/internal/source"
)

// PutReleases upserts a component's releases; a stored release keeps its first_seen, and its published date when
// the new one is unknown. added lists the versions not stored before, the stored pre-releases now marked stable
// (a GitHub release promoted under the same tag) and the stored releases without an image that now have one, in the
// order of rs.
func (s *Store) PutReleases(ctx context.Context, productID, component string, rs []source.Release, now time.Time) (added []string, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		added = nil
		for _, r := range rs {
			res, err := tx.ExecContext(ctx, `INSERT INTO release (product_id, component, version, published, prerelease,
					yanked, no_image, first_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
				productID, component, r.Version, nullTime(r.Published), boolInt(r.Prerelease), boolInt(r.Yanked),
				boolInt(r.NoImage), now.Unix())
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n == 1 {
				added = append(added, r.Version)
				continue
			}
			var wasPre, wasNoImage bool
			if err := tx.QueryRowContext(ctx, `SELECT prerelease, no_image FROM release WHERE product_id = ?
				AND component = ? AND version = ?`, productID, component, r.Version).Scan(&wasPre, &wasNoImage); err != nil {
				return err
			}
			if wasPre && !r.Prerelease || wasNoImage && !r.NoImage {
				added = append(added, r.Version)
			}
			// No source takes a date back; an adapter that did not fetch one (the Go proxy past its newest releases,
			// a failed request) must not erase the stored one.
			if _, err := tx.ExecContext(ctx, `UPDATE release SET published = COALESCE(?, published), prerelease = ?, yanked = ?,
				no_image = ? WHERE product_id = ? AND component = ? AND version = ?`, nullTime(r.Published),
				boolInt(r.Prerelease), boolInt(r.Yanked), boolInt(r.NoImage), productID, component, r.Version); err != nil {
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

// ClearNoImage unmarks every stored release of a component without an image; n is how many were marked.
func (s *Store) ClearNoImage(ctx context.Context, productID, component string) (n int64, err error) {
	res, err := s.db.ExecContext(ctx, `UPDATE release SET no_image = 0 WHERE product_id = ? AND component = ?
		AND no_image = 1`, productID, component)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetNoImage sets the no_image flag of the stored releases of a component named in flags (version → flag); a
// version not stored is skipped. n is how many rows changed.
func (s *Store) SetNoImage(ctx context.Context, productID, component string, flags map[string]bool) (n int64, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		n = 0
		for _, v := range slices.Sorted(maps.Keys(flags)) {
			res, err := tx.ExecContext(ctx, `UPDATE release SET no_image = ? WHERE product_id = ? AND component = ?
				AND version = ? AND no_image != ?`, boolInt(flags[v]), productID, component, v, boolInt(flags[v]))
			if err != nil {
				return err
			}
			c, err := res.RowsAffected()
			if err != nil {
				return err
			}
			n += c
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// Releases lists a component's releases by version text (callers order them by their version scheme).
func (s *Store) Releases(ctx context.Context, productID, component string) ([]Release, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT product_id, component, version, published, prerelease, yanked,
		no_image, first_seen FROM release WHERE product_id = ? AND component = ? ORDER BY version`, productID, component)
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
			&r.NoImage, &firstSeen); err != nil {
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
	rows, err := s.db.QueryContext(ctx, `SELECT product_id, component, running, version, upstream FROM component_version
		WHERE product_id = ? ORDER BY running, component`, productID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ComponentVersion
	for rows.Next() {
		var cv ComponentVersion
		if err := rows.Scan(&cv.ProductID, &cv.Component, &cv.Running, &cv.Version, &cv.Upstream); err != nil {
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

// ReleaseCheckCounts sizes the release checks of a component's versions, keyed by version; a version without a
// check is absent.
func (s *Store) ReleaseCheckCounts(ctx context.Context, productID, component string, versions []string) (map[string]ReleaseCheckCount, error) {
	out := map[string]ReleaseCheckCount{}
	if len(versions) == 0 {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT version, json_array_length(affected), json_array_length(unknown),
		complete FROM release_check WHERE product_id = ? AND component = ?
		AND version IN (SELECT value FROM json_each(?))`, productID, component, jsonStrings(versions))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			v string
			c ReleaseCheckCount
		)
		if err := rows.Scan(&v, &c.Affected, &c.Unknown, &c.Complete); err != nil {
			return nil, err
		}
		out[v] = c
	}
	return out, rows.Err()
}

// PutCoreFetch stores f as the product's last core fetch of its version.
func (s *Store) PutCoreFetch(ctx context.Context, f CoreFetch) error {
	ids, err := jsonList(f.IDs)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO core_fetch (product_id, version, fetched_at, tried_at, fails, ids)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (product_id, version) DO UPDATE SET fetched_at = excluded.fetched_at,
		tried_at = excluded.tried_at, fails = excluded.fails, ids = excluded.ids`, f.ProductID, f.Version,
		nullTimePtr(f.FetchedAt), f.TriedAt.Unix(), f.Fails, ids)
	return err
}

// CoreFetches lists a product's core fetches by version text.
func (s *Store) CoreFetches(ctx context.Context, productID string) ([]CoreFetch, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT product_id, version, fetched_at, tried_at, fails, ids FROM core_fetch
		WHERE product_id = ? ORDER BY version`, productID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []CoreFetch
	for rows.Next() {
		var (
			f         CoreFetch
			fetchedAt sql.NullInt64
			triedAt   int64
			ids       string
		)
		if err := rows.Scan(&f.ProductID, &f.Version, &fetchedAt, &triedAt, &f.Fails, &ids); err != nil {
			return nil, err
		}
		if f.IDs, err = decodeList[string](ids); err != nil {
			return nil, err
		}
		f.FetchedAt, f.TriedAt = ptrFromNull(fetchedAt), unixTime(triedAt)
		out = append(out, f)
	}
	return out, rows.Err()
}

// PruneCoreFetches drops the product's core fetches of every version not in keep.
func (s *Store) PruneCoreFetches(ctx context.Context, productID string, keep []string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM core_fetch WHERE product_id = ?
		AND version NOT IN (SELECT value FROM json_each(?))`, productID, jsonStrings(keep))
	return err
}
