// Package storetest opens stores for the tests of the packages that use one.
package storetest

import (
	"context"
	"io"
	"path/filepath"
	"testing"

	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/testdb"
)

// Open returns an empty store on the current schema in the test's own directory, closed when the test ends.
func Open(t *testing.T) *store.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app.db")
	testdb.Seed(t, path, func(p string) (io.Closer, error) { return store.Open(context.Background(), p) })
	st, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}
