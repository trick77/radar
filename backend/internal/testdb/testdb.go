// Package testdb hands tests a database that is migrated already. Replaying every migration into a new SQLite file
// was most of what a small store test did; now a test binary replays them once and each test starts from a copy.
package testdb

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

var template struct {
	sync.Mutex
	data []byte
}

// Seed writes a migrated, empty database to path. open must open (and so migrate) the database at the path it is
// given; it runs once per test binary. It is a parameter because store's own tests cannot import a package that
// imports store.
func Seed(t *testing.T, path string, open func(path string) (io.Closer, error)) {
	t.Helper()
	template.Lock()
	defer template.Unlock()
	if template.data == nil {
		src := filepath.Join(t.TempDir(), "template.db")
		db, err := open(src)
		if err == nil {
			// The last connection to close checkpoints the WAL: the file alone is the whole database.
			err = db.Close()
		}
		if err == nil {
			template.data, err = os.ReadFile(src) //nolint:gosec // a file this test just wrote
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o750), os.WriteFile(path, template.data, 0o600)); err != nil {
		t.Fatal(err)
	}
}
