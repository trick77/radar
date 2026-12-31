package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// PutImageRelease stores r as the newest release read of its product, replacing the one before.
func (s *Store) PutImageRelease(ctx context.Context, r ImageRelease) error {
	pkgs, err := json.Marshal(r.Packages)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO image_release (product_id, digest, version, packages, read_at)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT (product_id) DO UPDATE SET digest = excluded.digest,
			version = excluded.version, packages = excluded.packages, read_at = excluded.read_at`,
		r.ProductID, r.Digest, r.Version, string(pkgs), r.ReadAt.Unix())
	return err
}

// ImageRelease reads the newest release read of a product; ok is false when none is stored.
func (s *Store) ImageRelease(ctx context.Context, productID string) (r ImageRelease, ok bool, err error) {
	var (
		pkgs string
		at   int64
	)
	err = s.db.QueryRowContext(ctx, `SELECT product_id, digest, version, packages, read_at FROM image_release
		WHERE product_id = ?`, productID).Scan(&r.ProductID, &r.Digest, &r.Version, &pkgs, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return ImageRelease{}, false, nil
	}
	if err != nil {
		return ImageRelease{}, false, err
	}
	if err := json.Unmarshal([]byte(pkgs), &r.Packages); err != nil {
		return ImageRelease{}, false, err
	}
	r.ReadAt = unixTime(at)
	return r, true, nil
}

// DeleteImageRelease forgets the newest release read of a product.
func (s *Store) DeleteImageRelease(ctx context.Context, productID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM image_release WHERE product_id = ?`, productID)
	return err
}
