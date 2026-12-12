// Package migrations carries the SQL schema history inside the binary.
//
// Embedding rather than reading from disk keeps the promise of a single
// deployment artefact: the running binary can never disagree with the
// migration files someone left on the host.
package migrations

import (
	"embed"
	"fmt"
	"io/fs"
)

//go:embed all:sqlite
var files embed.FS

// For returns the migrations belonging to one SQL dialect.
func For(dialect string) (fs.FS, error) {
	sub, err := fs.Sub(files, dialect)
	if err != nil {
		return nil, fmt.Errorf("no migrations for dialect %q: %w", dialect, err)
	}
	return sub, nil
}
