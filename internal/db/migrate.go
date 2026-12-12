package db

import (
	"context"
	"fmt"
	"io/fs"
	"sort"
	"strings"
)

// Migration is one versioned schema change.
type Migration struct {
	Version string
	Name    string
	SQL     string
}

// Migrate applies every migration that has not been applied yet, in order.
//
// Each migration runs in its own transaction together with the journal entry,
// so a failure leaves the database either fully before or fully after that
// step - never half migrated with a lying version number.
func Migrate(ctx context.Context, d *DB, fsys fs.FS) (applied []string, err error) {
	if err := d.ensureJournal(ctx); err != nil {
		return nil, err
	}

	migrations, err := load(fsys)
	if err != nil {
		return nil, err
	}

	done, err := d.appliedVersions(ctx)
	if err != nil {
		return nil, err
	}

	for _, m := range migrations {
		if _, ok := done[m.Version]; ok {
			continue
		}
		if err := d.apply(ctx, m); err != nil {
			return applied, fmt.Errorf("migration %s (%s): %w", m.Version, m.Name, err)
		}
		applied = append(applied, m.Version+"_"+m.Name)
	}

	return applied, nil
}

func (d *DB) ensureJournal(ctx context.Context) error {
	const stmt = `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version     TEXT NOT NULL PRIMARY KEY,
			name        TEXT NOT NULL,
			applied_at  TEXT NOT NULL
		)`
	if _, err := d.ExecContext(ctx, stmt); err != nil {
		return fmt.Errorf("creating migration journal: %w", err)
	}
	return nil
}

func (d *DB) appliedVersions(ctx context.Context) (map[string]struct{}, error) {
	rows, err := d.QueryContext(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return nil, fmt.Errorf("reading migration journal: %w", err)
	}
	defer rows.Close()

	done := map[string]struct{}{}
	for rows.Next() {
		var version string
		if err := rows.Scan(&version); err != nil {
			return nil, err
		}
		done[version] = struct{}{}
	}
	return done, rows.Err()
}

func (d *DB) apply(ctx context.Context, m Migration) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Statements are split on semicolons at the end of a line. That is enough
	// for schema DDL and avoids pulling in a SQL parser; migrations therefore
	// must not contain triggers or procedure bodies with inline semicolons.
	for _, stmt := range splitStatements(m.SQL) {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("statement failed: %w\n%s", err, truncate(stmt, 200))
		}
	}

	if _, err := tx.ExecContext(ctx,
		"INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
		m.Version, m.Name, Now()); err != nil {
		return fmt.Errorf("recording migration: %w", err)
	}

	return tx.Commit()
}

// load reads every *.up.sql file and sorts it by version. Down migrations are
// present in the repository for review but are not applied automatically -
// rolling a schema back on a live DNS control plane is a deliberate act.
func load(fsys fs.FS) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("reading migrations: %w", err)
	}

	var migrations []Migration
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".up.sql") {
			continue
		}

		version, title, ok := strings.Cut(strings.TrimSuffix(name, ".up.sql"), "_")
		if !ok {
			return nil, fmt.Errorf("migration %q does not follow <version>_<name>.up.sql", name)
		}

		content, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", name, err)
		}

		migrations = append(migrations, Migration{
			Version: version,
			Name:    title,
			SQL:     string(content),
		})
	}

	sort.Slice(migrations, func(i, j int) bool {
		return migrations[i].Version < migrations[j].Version
	})

	return migrations, nil
}

func splitStatements(script string) []string {
	var statements []string
	var current strings.Builder

	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "--") {
			continue
		}

		current.WriteString(line)
		current.WriteString("\n")

		if strings.HasSuffix(trimmed, ";") {
			statements = append(statements, strings.TrimSpace(current.String()))
			current.Reset()
		}
	}

	if rest := strings.TrimSpace(current.String()); rest != "" {
		statements = append(statements, rest)
	}
	return statements
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + " ..."
}
