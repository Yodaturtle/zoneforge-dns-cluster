package app

import (
	"context"
	"testing"

	"zoneforge/internal/db"
	"zoneforge/internal/permissions"
	"zoneforge/internal/users"
)

func TestGroupPermissionsExtendEffectiveUserScope(t *testing.T) {
	ctx := context.Background()
	database := newTestDB(t)
	store := users.NewStore(database)
	now := db.Now()

	_, err := database.ExecContext(ctx, `
		INSERT INTO users (
			id, username, display_name, email, password_hash, is_global_admin,
			created_at, updated_at, role, system_admin, global_zone_access
		) VALUES (?, ?, ?, '', '', 0, ?, ?, 'viewer', 0, 0)`,
		"user-scope-test", "scope-test", "Scope Test", now, now)
	if err != nil {
		t.Fatalf("creating test user: %v", err)
	}

	_, err = database.ExecContext(ctx, `
		INSERT INTO groups (
			id, name, description, role, created_at, updated_at,
			system_admin, global_zone_access
		) VALUES (?, ?, '', 'viewer', ?, ?, 1, 0)`,
		"group-scope-test", "Scope Test Group", now, now)
	if err != nil {
		t.Fatalf("creating test group: %v", err)
	}

	_, err = database.ExecContext(ctx,
		"INSERT INTO group_members (group_id, user_id, added_at) VALUES (?, ?, ?)",
		"group-scope-test", "user-scope-test", now)
	if err != nil {
		t.Fatalf("adding group membership: %v", err)
	}

	_, err = database.ExecContext(ctx, `
		INSERT INTO zones (id, name, description, management_mode, dnssec_state, created_at, updated_at)
		VALUES (?, ?, '', 'managed', 'unsigned', ?, ?)`,
		"zone-scope-test", "scope-test.example.", now, now)
	if err != nil {
		t.Fatalf("creating test zone: %v", err)
	}

	_, err = database.ExecContext(ctx, `
		INSERT INTO zone_acl (id, zone_id, subject_type, subject_id, access, created_at)
		VALUES (?, ?, 'group', ?, 'manage', ?)`,
		"acl-scope-test", "zone-scope-test", "group-scope-test", now)
	if err != nil {
		t.Fatalf("creating group zone grant: %v", err)
	}

	scope, err := store.EffectiveScope(ctx, "user-scope-test")
	if err != nil {
		t.Fatalf("resolving effective scope: %v", err)
	}
	if !scope.SystemAdmin {
		t.Fatal("expected system administration inherited from the group")
	}
	if scope.GlobalZoneAccess {
		t.Fatal("did not expect global zone access from the group")
	}

	access, err := store.ZoneAccess(ctx, "user-scope-test", "zone-scope-test")
	if err != nil {
		t.Fatalf("resolving group zone access: %v", err)
	}
	if access != permissions.AccessManage {
		t.Fatalf("expected group zone grant to resolve to manage, got %q", access)
	}

	_, err = database.ExecContext(ctx,
		"UPDATE groups SET global_zone_access = 1 WHERE id = ?", "group-scope-test")
	if err != nil {
		t.Fatalf("enabling group global zone access: %v", err)
	}

	scope, err = store.EffectiveScope(ctx, "user-scope-test")
	if err != nil {
		t.Fatalf("resolving updated effective scope: %v", err)
	}
	if !scope.GlobalZoneAccess {
		t.Fatal("expected global zone access inherited from the group")
	}

	access, err = store.ZoneAccess(ctx, "user-scope-test", "unassigned-zone")
	if err != nil {
		t.Fatalf("resolving global zone access: %v", err)
	}
	if access != permissions.AccessManage {
		t.Fatalf("expected inherited global scope to grant manage, got %q", access)
	}
}
