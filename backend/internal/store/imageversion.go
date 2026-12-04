package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ImageVersions lists every stored registry answer by repository, digest and product.
func (s *Store) ImageVersions(ctx context.Context) ([]ImageVersion, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT repository, digest, product_id, version, checked_at, searched
		FROM image_version ORDER BY repository, digest, product_id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ImageVersion
	for rows.Next() {
		var (
			iv      ImageVersion
			checked int64
		)
		if err := rows.Scan(&iv.Repository, &iv.Digest, &iv.ProductID, &iv.Version, &checked,
			&iv.Searched); err != nil {
			return nil, err
		}
		iv.CheckedAt = unixTime(checked)
		out = append(out, iv)
	}
	return out, rows.Err()
}

// ImageVersionOf reads the stored answer for a repository's digest under a product; false when it was never asked.
func (s *Store) ImageVersionOf(ctx context.Context, repository, digest, productID string) (ImageVersion, bool, error) {
	iv := ImageVersion{Repository: repository, Digest: digest, ProductID: productID}
	var checked int64
	err := s.db.QueryRowContext(ctx, `SELECT version, checked_at, searched FROM image_version
		WHERE repository = ? AND digest = ? AND product_id = ?`, repository, digest, productID).
		Scan(&iv.Version, &checked, &iv.Searched)
	if errors.Is(err, sql.ErrNoRows) {
		return ImageVersion{}, false, nil
	}
	if err != nil {
		return ImageVersion{}, false, err
	}
	iv.CheckedAt = unixTime(checked)
	return iv, true, nil
}

// PutImageVersion stores a registry answer for its product and, in the same transaction, gives the version to the
// given images (found by their primary key, each with its own product, version and version source) that still have
// none, then recomputes the agent running versions. The answer replaces the product's stored one; another product's
// answer for the same digest stays. Without images nothing is recomputed and versionsChanged is false.
func (s *Store) PutImageVersion(ctx context.Context, iv ImageVersion, images []HostImage, now,
	dropBefore time.Time) (versionsChanged bool, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO image_version (repository, digest, product_id, version,
			checked_at, searched) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (repository, digest, product_id) DO UPDATE SET version = excluded.version,
				checked_at = excluded.checked_at, searched = excluded.searched`,
			iv.Repository, iv.Digest, iv.ProductID, iv.Version, iv.CheckedAt.Unix(), iv.Searched); err != nil {
			return err
		}
		if len(images) == 0 {
			return nil
		}
		for _, im := range images {
			// version = '': a report that gave the container a version since it was read wins.
			if _, err := tx.ExecContext(ctx, `UPDATE host_image SET version = ?, version_source = ?
				WHERE host_id = ? AND socket = ? AND container = ? AND product_id = ? AND digest = ? AND version = ''`,
				im.Version, im.VersionSource, im.HostID, im.Socket, im.Container, im.ProductID, im.Digest); err != nil {
				return err
			}
		}
		versionsChanged, err = recomputeAgent(ctx, tx, now, dropBefore)
		return err
	})
	return versionsChanged, err
}

// DeleteOrphanImageVersions deletes the answers whose digest no host_image of their product holds any more and
// returns how many went. By digest and product, not repository: host_image keeps the image reference, not the
// normalised repository, and a sha256 digest names one content wherever it is stored.
func (s *Store) DeleteOrphanImageVersions(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM image_version WHERE NOT EXISTS (SELECT 1 FROM host_image h
		WHERE h.digest = image_version.digest AND h.product_id = image_version.product_id)`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
