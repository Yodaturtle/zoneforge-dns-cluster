package zones

import (
	"context"
	"path/filepath"
	"testing"

	"zoneforge/internal/db"
	"zoneforge/migrations"
)

func testStore(t *testing.T) (*Store, *db.DB) {
	t.Helper()

	dsn := "file:" + filepath.Join(t.TempDir(), "zones.db") + "?_pragma=foreign_keys(ON)"
	database, err := db.Open(context.Background(), "sqlite", dsn)
	if err != nil {
		t.Fatalf("opening database: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })

	fsys, err := migrations.For("sqlite")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(context.Background(), database, fsys); err != nil {
		t.Fatalf("migrating: %v", err)
	}
	return NewStore(database), database
}

// insertNode creates the minimum a placement needs to point at.
func insertNode(t *testing.T, database *db.DB, id, name string) {
	t.Helper()
	_, err := database.Exec(`
		INSERT INTO nodes (id, name, api_url, api_key_ciphertext, created_at, updated_at)
		VALUES (?, ?, 'http://192.0.2.100:8081', 'x', ?, ?)`,
		id, name, db.Now(), db.Now())
	if err != nil {
		t.Fatalf("inserting node: %v", err)
	}
}

func TestZoneNamesAreStoredCanonically(t *testing.T) {
	store, _ := testStore(t)

	zone, err := store.Create(context.Background(), CreateInput{Name: "EXAMPLE.org"})
	if err != nil {
		t.Fatalf("creating zone: %v", err)
	}

	if zone.Name != "example.org." {
		t.Errorf("expected the canonical form, got %q", zone.Name)
	}
	if zone.Display() != "example.org" {
		t.Errorf("display form should drop the dot, got %q", zone.Display())
	}
}

// Different spellings of the same zone must collide, otherwise Zoneforge would
// happily manage the same zone twice with different intentions.
func TestSameZoneCannotBeAddedTwiceInAnotherSpelling(t *testing.T) {
	store, _ := testStore(t)
	ctx := context.Background()

	if _, err := store.Create(ctx, CreateInput{Name: "example.org"}); err != nil {
		t.Fatal(err)
	}

	if _, err := store.Create(ctx, CreateInput{Name: "Example.ORG."}); err != ErrNameTaken {
		t.Fatalf("expected ErrNameTaken, got %v", err)
	}
}

func TestOnlyOnePrimaryPlacementPerZone(t *testing.T) {
	store, database := testStore(t)
	ctx := context.Background()

	insertNode(t, database, "01ARYZ6S41AAAAAAAAAAAAAAAA", "ns1")
	insertNode(t, database, "01ARYZ6S41BBBBBBBBBBBBBBBB", "ns2")

	zone, err := store.Create(ctx, CreateInput{Name: "example.org"})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := store.AddPlacement(ctx, zone.ID, "01ARYZ6S41AAAAAAAAAAAAAAAA", RolePrimary); err != nil {
		t.Fatalf("first primary should be accepted: %v", err)
	}

	// A second writable copy is how two divergent versions of a zone appear.
	if _, err := store.AddPlacement(ctx, zone.ID, "01ARYZ6S41BBBBBBBBBBBBBBBB", RolePrimary); err == nil {
		t.Fatal("a second primary must be refused")
	}

	if _, err := store.AddPlacement(ctx, zone.ID, "01ARYZ6S41BBBBBBBBBBBBBBBB", RoleSecondary); err != nil {
		t.Fatalf("a secondary should be accepted: %v", err)
	}
}

func TestPlacementIsOnlyInSyncWhenRoleAndStateMatch(t *testing.T) {
	cases := []struct {
		placement Placement
		want      bool
	}{
		{Placement{Role: RolePrimary, ObservedState: ObservedPresent, ObservedRole: "primary"}, true},
		{Placement{Role: RolePrimary, ObservedState: ObservedPresent, ObservedRole: "secondary"}, false},
		{Placement{Role: RoleSecondary, ObservedState: ObservedMissing}, false},
		{Placement{Role: RoleSecondary, ObservedState: ObservedUnreachable}, false},
	}

	for _, c := range cases {
		if got := c.placement.InSync(); got != c.want {
			t.Errorf("%+v: InSync() = %v, want %v", c.placement, got, c.want)
		}
	}
}

func TestObservationIsStoredPerPlacement(t *testing.T) {
	store, database := testStore(t)
	ctx := context.Background()

	insertNode(t, database, "01ARYZ6S41AAAAAAAAAAAAAAAA", "ns1")
	zone, _ := store.Create(ctx, CreateInput{Name: "example.org"})
	if _, err := store.AddPlacement(ctx, zone.ID, "01ARYZ6S41AAAAAAAAAAAAAAAA", RolePrimary); err != nil {
		t.Fatal(err)
	}

	if err := store.RecordObservation(ctx, zone.ID, "01ARYZ6S41AAAAAAAAAAAAAAAA",
		ObservedPresent, "primary", 2026091201, 0); err != nil {
		t.Fatal(err)
	}

	placements, err := store.Placements(ctx, zone.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(placements) != 1 {
		t.Fatalf("expected one placement, got %d", len(placements))
	}
	if placements[0].ObservedSerial != 2026091201 || !placements[0].InSync() {
		t.Fatalf("observation was not stored correctly: %+v", placements[0])
	}
}

// Removing the bookkeeping row must never be confused with deleting DNS data.
func TestDeleteOnlyRemovesTheZoneRecord(t *testing.T) {
	store, _ := testStore(t)
	ctx := context.Background()

	zone, _ := store.Create(ctx, CreateInput{Name: "example.org"})
	if err := store.Delete(ctx, zone.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ByID(ctx, zone.ID); err != ErrNotFound {
		t.Fatalf("expected the zone to be gone, got %v", err)
	}
}
