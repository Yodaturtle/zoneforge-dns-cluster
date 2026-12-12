// Package db opens the Zoneforge database and applies migrations.
//
// It hides the driver behind a thin layer instead of an ORM: the schema is
// meant to stay portable across SQLite, PostgreSQL and MySQL, and portability
// is much easier to verify when the SQL is visible.
package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure Go driver, keeps the build free of CGO
)

// Dialect names the SQL flavour in use. Migrations are stored per dialect.
type Dialect string

const (
	SQLite   Dialect = "sqlite"
	Postgres Dialect = "postgres"
	MySQL    Dialect = "mysql"
)

type DB struct {
	*sql.DB
	Dialect Dialect
}

// Open connects and verifies the connection. It does not migrate - that is a
// separate, explicitly invoked step, because an accidental schema change on
// startup is exactly the kind of surprise a DNS control plane cannot afford.
func Open(ctx context.Context, driver, dsn string) (*DB, error) {
	dialect, sqlDriver, err := resolveDriver(driver)
	if err != nil {
		return nil, err
	}

	handle, err := sql.Open(sqlDriver, dsn)
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}

	if dialect == SQLite {
		// One writer at a time. SQLite serialises writes anyway, and a single
		// connection turns "database is locked" from a runtime surprise into
		// a queue. Long network calls must never happen inside a transaction.
		handle.SetMaxOpenConns(1)
	} else {
		handle.SetMaxOpenConns(20)
	}
	handle.SetMaxIdleConns(2)
	handle.SetConnMaxLifetime(time.Hour)

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := handle.PingContext(pingCtx); err != nil {
		_ = handle.Close()
		return nil, fmt.Errorf("connecting to database: %w", err)
	}

	database := &DB{DB: handle, Dialect: dialect}

	if dialect == SQLite {
		// Set defensively even though the DSN asks for them: a hand-edited
		// DSN must not be able to silently disable foreign keys.
		if err := database.applySQLitePragmas(ctx); err != nil {
			_ = handle.Close()
			return nil, err
		}
	}

	return database, nil
}

func resolveDriver(driver string) (Dialect, string, error) {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "", "sqlite", "sqlite3":
		return SQLite, "sqlite", nil
	case "postgres", "postgresql", "pgx", "mysql", "mariadb":
		// The schema is written with portability in mind, but no migrations
		// exist for these dialects yet and no driver is compiled in. Saying so
		// is better than failing later with "unknown driver".
		return "", "", fmt.Errorf("database driver %q is planned but not implemented yet; use sqlite", driver)
	default:
		return "", "", fmt.Errorf("unsupported database driver %q", driver)
	}
}

func (d *DB) applySQLitePragmas(ctx context.Context) error {
	pragmas := []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA foreign_keys=ON",
		"PRAGMA busy_timeout=5000",
		"PRAGMA synchronous=NORMAL",
	}
	for _, p := range pragmas {
		if _, err := d.ExecContext(ctx, p); err != nil {
			return fmt.Errorf("applying %q: %w", p, err)
		}
	}

	var foreignKeys int
	if err := d.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		return fmt.Errorf("verifying foreign key enforcement: %w", err)
	}
	if foreignKeys != 1 {
		return fmt.Errorf("foreign key enforcement is off; refusing to run with it disabled")
	}
	return nil
}

// Healthy reports whether the database answers a trivial query. Used by the
// readiness probe.
func (d *DB) Healthy(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	var one int
	if err := d.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil {
		return err
	}
	return nil
}

// Now returns the timestamp format stored in every table. UTC, RFC3339 with
// milliseconds - readable in a text column and sortable as a string, in every
// dialect.
func Now() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z") }
