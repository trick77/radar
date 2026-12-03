// Package store opens Radar's SQLite database (pure-Go ncruces driver, kit's DSN), applies the embedded migrations
// and keeps the watchlist's rows in step with conf/watchlist.yaml. The row types live in model.go; docs/schema.md
// describes them.
package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	_ "github.com/ncruces/go-sqlite3/driver" // registers "sqlite3", with the SQLite build it bundles
	"github.com/trick77/ship/kit/migrate"
	"github.com/trick77/ship/kit/sqlitex"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Migrations is the embedded migrations directory, files at its root as kit's runner reads them.
func Migrations() fs.FS {
	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		panic(err) // embedded at build time; a programmer error
	}
	return sub
}

// Store is Radar's database.
type Store struct {
	db *sql.DB
}

// Open opens the database at path, creating its directory, migrated to the current schema.
func Open(ctx context.Context, path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite3", sqlitex.DSN(path))
	if err != nil {
		return nil, err
	}
	if _, err := migrate.Up(ctx, db, Migrations(), migrate.Options{Dialect: migrate.SQLite}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate %s: %w", path, err)
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// DB is the underlying handle, for the packages that keep their own tables here.
func (s *Store) DB() *sql.DB { return s.db }
