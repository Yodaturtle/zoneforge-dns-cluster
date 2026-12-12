package db

import (
	"context"
	"path/filepath"
	"testing"
	"testing/fstest"
)

func testDB(t *testing.T) *DB {
	t.Helper()

	dsn := "file:" + filepath.Join(t.TempDir(), "test.db") + "?_pragma=foreign_keys(ON)"
	database, err := Open(context.Background(), "sqlite", dsn)
	if err != nil {
		t.Fatalf("opening database: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return database
}

func TestMigrateAppliesInOrderAndIsIdempotent(t *testing.T) {
	d := testDB(t)
	fsys := fstest.MapFS{
		"0002_second.up.sql":  {Data: []byte("CREATE TABLE b (id TEXT PRIMARY KEY);")},
		"0001_first.up.sql":   {Data: []byte("CREATE TABLE a (id TEXT PRIMARY KEY);")},
		"0001_first.down.sql": {Data: []byte("DROP TABLE a;")},
	}

	applied, err := Migrate(context.Background(), d, fsys)
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	if len(applied) != 2 || applied[0] != "0001_first" {
		t.Fatalf("expected both migrations in order, got %v", applied)
	}

	again, err := Migrate(context.Background(), d, fsys)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if len(again) != 0 {
		t.Fatalf("a second run must apply nothing, got %v", again)
	}
}

// A migration that fails halfway must not be recorded as applied, otherwise
// the next start would skip it and leave the schema permanently broken.
func TestFailedMigrationIsNotRecorded(t *testing.T) {
	d := testDB(t)
	fsys := fstest.MapFS{
		"0001_broken.up.sql": {Data: []byte(
			"CREATE TABLE ok (id TEXT PRIMARY KEY);\nTHIS IS NOT SQL;")},
	}

	if _, err := Migrate(context.Background(), d, fsys); err == nil {
		t.Fatal("expected the broken migration to fail")
	}

	var count int
	if err := d.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&count); err != nil {
		t.Fatalf("reading journal: %v", err)
	}
	if count != 0 {
		t.Fatalf("broken migration was recorded as applied")
	}
}

func TestForeignKeysAreEnforced(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()

	if _, err := d.ExecContext(ctx, "CREATE TABLE parent (id TEXT PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx,
		"CREATE TABLE child (id TEXT PRIMARY KEY, parent_id TEXT REFERENCES parent(id))"); err != nil {
		t.Fatal(err)
	}

	_, err := d.ExecContext(ctx, "INSERT INTO child (id, parent_id) VALUES ('a', 'missing')")

	if err == nil {
		t.Fatal("an orphaned row was accepted; foreign keys are not being enforced")
	}
}

func TestUnsupportedDriverIsReportedClearly(t *testing.T) {
	if _, err := Open(context.Background(), "postgres", "whatever"); err == nil {
		t.Fatal("expected postgres to be reported as not implemented")
	}
	if _, err := Open(context.Background(), "oracle", "whatever"); err == nil {
		t.Fatal("expected an unknown driver to be rejected")
	}
}
