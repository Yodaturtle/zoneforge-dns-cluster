package integrations

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"zoneforge/internal/db"
	"zoneforge/internal/permissions"
	"zoneforge/migrations"
)

func testAPIKeyStore(t *testing.T) *APIKeyStore {
	t.Helper()
	ctx := context.Background()
	database, err := db.Open(ctx, "sqlite", filepath.Join(t.TempDir(), "zoneforge.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	fsys, err := migrations.For("sqlite")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(ctx, database, fsys); err != nil {
		t.Fatal(err)
	}
	return NewAPIKeyStore(database)
}

func TestAPIKeyScopesAuthenticateAndRevoke(t *testing.T) {
	store := testAPIKeyStore(t)
	ctx := context.Background()
	item, secret, err := store.Create(ctx, "automation", "admin", []string{permissions.RecordWrite})
	if err != nil {
		t.Fatal(err)
	}
	if secret == "" || item.Visible == secret {
		t.Fatal("secret must be returned once while only a prefix is listed")
	}
	_, set, err := store.Authenticate(ctx, secret)
	if err != nil {
		t.Fatal(err)
	}
	if !set.Has(permissions.RecordWrite) || !set.Has(permissions.ZoneRead) {
		t.Fatalf("expected record.write and implied zone.read scopes, got %#v", set)
	}
	if set.Has(permissions.UserManage) {
		t.Fatal("generic API keys must not gain user management")
	}
	if err := store.Revoke(ctx, item.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Authenticate(ctx, secret); !errors.Is(err, ErrAPIKeyRevoked) {
		t.Fatalf("expected revoked key to fail, got %v", err)
	}
}

func TestAPIKeyRejectsUnknownScope(t *testing.T) {
	store := testAPIKeyStore(t)
	_, _, err := store.Create(context.Background(), "bad", "admin", []string{"user.manage"})
	if err == nil {
		t.Fatal("unknown or forbidden scope must be rejected")
	}
}
