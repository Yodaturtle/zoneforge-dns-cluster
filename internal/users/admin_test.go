package users

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"zoneforge/internal/db"
	"zoneforge/migrations"
)

func adminTestStore(t *testing.T) (*Store, *db.DB, *User) {
	t.Helper()

	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "users.db") + "?_pragma=foreign_keys(ON)"
	database, err := db.Open(ctx, "sqlite", dsn)
	if err != nil {
		t.Fatalf("opening database: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })

	fsys, err := migrations.For("sqlite")
	if err != nil {
		t.Fatalf("loading migrations: %v", err)
	}
	if _, err := db.Migrate(ctx, database, fsys); err != nil {
		t.Fatalf("migrating database: %v", err)
	}

	store := NewStore(database)
	user, err := store.Create(ctx, database, CreateInput{
		Username:    "local-admin-test",
		DisplayName: "Local Admin Test",
		Email:       "local-admin@example.org",
		Password:    "initial-password-123",
	})
	if err != nil {
		t.Fatalf("creating user: %v", err)
	}
	return store, database, user
}

func TestPasswordResetTokenIsRateLimitedSingleUseAndEndsSessions(t *testing.T) {
	store, database, user := adminTestStore(t)
	ctx := context.Background()

	if _, err := database.ExecContext(ctx, `
		INSERT INTO sessions
			(id, user_id, token_hash, csrf_token, created_at, last_seen_at, expires_at)
		VALUES ('session-1', ?, 'token-hash-1', 'csrf-1', ?, ?, ?)`,
		user.ID, db.Now(), db.Now(), time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04:05.000Z")); err != nil {
		t.Fatalf("creating session: %v", err)
	}

	token, err := store.CreatePasswordResetToken(ctx, user.ID, 30*time.Minute)
	if err != nil {
		t.Fatalf("creating reset token: %v", err)
	}
	if token == "" {
		t.Fatal("expected a reset token")
	}
	if repeated, err := store.CreatePasswordResetToken(ctx, user.ID, 30*time.Minute); err != nil {
		t.Fatalf("rate-limited token request failed: %v", err)
	} else if repeated != "" {
		t.Fatal("a second reset token should be rate-limited")
	}

	resetUserID, err := store.ResetPasswordWithToken(ctx, token, "replacement-password-456")
	if err != nil {
		t.Fatalf("resetting password: %v", err)
	}
	if resetUserID != user.ID {
		t.Fatalf("unexpected reset user id %q", resetUserID)
	}

	updated, err := store.ByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("reading updated user: %v", err)
	}
	if !VerifyPassword(updated.PasswordHash, "replacement-password-456") {
		t.Fatal("new password does not verify")
	}
	if VerifyPassword(updated.PasswordHash, "initial-password-123") {
		t.Fatal("old password still verifies")
	}

	var sessions int
	if err := database.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions WHERE user_id = ?", user.ID).Scan(&sessions); err != nil {
		t.Fatalf("counting sessions: %v", err)
	}
	if sessions != 0 {
		t.Fatalf("expected sessions to be removed, got %d", sessions)
	}

	if _, err := store.ResetPasswordWithToken(ctx, token, "another-password-789"); !errors.Is(err, ErrPasswordResetInvalid) {
		t.Fatalf("used token should be rejected, got %v", err)
	}
}

func TestAdminResetMFAPreservesPasskeysAndEndsSessions(t *testing.T) {
	store, database, user := adminTestStore(t)
	ctx := context.Background()
	now := db.Now()

	if _, err := database.ExecContext(ctx, `
		UPDATE users
		   SET totp_secret_ciphertext = 'encrypted-secret', totp_confirmed_at = ?
		 WHERE id = ?`, now, user.ID); err != nil {
		t.Fatalf("enabling totp fixture: %v", err)
	}
	if _, err := database.ExecContext(ctx, `
		INSERT INTO recovery_codes (id, user_id, code_hash, created_at)
		VALUES ('recovery-1', ?, 'hash', ?)`, user.ID, now); err != nil {
		t.Fatalf("creating recovery code: %v", err)
	}
	if _, err := database.ExecContext(ctx, `
		INSERT INTO webauthn_credentials
			(id, user_id, credential_id, credential, name, created_at)
		VALUES ('passkey-1', ?, 'credential-id-1', '{}', 'Test passkey', ?)`, user.ID, now); err != nil {
		t.Fatalf("creating passkey: %v", err)
	}
	if _, err := database.ExecContext(ctx, `
		INSERT INTO sessions
			(id, user_id, token_hash, csrf_token, created_at, last_seen_at, expires_at)
		VALUES ('session-2', ?, 'token-hash-2', 'csrf-2', ?, ?, ?)`,
		user.ID, now, now, time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04:05.000Z")); err != nil {
		t.Fatalf("creating session: %v", err)
	}

	if err := store.AdminResetMFA(ctx, user.ID); err != nil {
		t.Fatalf("resetting MFA: %v", err)
	}

	updated, err := store.ByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("reading updated user: %v", err)
	}
	if updated.TOTPEnabled {
		t.Fatal("TOTP should be disabled")
	}

	var recoveryCodes, sessions int
	if err := database.QueryRowContext(ctx, "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?", user.ID).Scan(&recoveryCodes); err != nil {
		t.Fatalf("counting recovery codes: %v", err)
	}
	if err := database.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions WHERE user_id = ?", user.ID).Scan(&sessions); err != nil {
		t.Fatalf("counting sessions: %v", err)
	}
	if recoveryCodes != 0 || sessions != 0 {
		t.Fatalf("expected recovery codes and sessions to be removed, got recovery=%d sessions=%d", recoveryCodes, sessions)
	}

	passkeys, err := store.PasskeyCount(ctx, user.ID)
	if err != nil {
		t.Fatalf("counting passkeys: %v", err)
	}
	if passkeys != 1 {
		t.Fatalf("passkeys should be preserved, got %d", passkeys)
	}
}

func TestSetPasswordRejectsUnknownUser(t *testing.T) {
	store, _, _ := adminTestStore(t)
	if err := store.SetPassword(context.Background(), "missing-user", "replacement-password-456"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestDeleteUserRemovesAuthenticationArtifactsAndPreservesLastAdmin(t *testing.T) {
	store, database, admin := adminTestStore(t)
	ctx := context.Background()

	if err := store.SetUserScope(ctx, admin.ID, true, true); err != nil {
		t.Fatalf("promoting fixture admin: %v", err)
	}

	target, err := store.Create(ctx, database, CreateInput{
		Username:    "delete-me",
		DisplayName: "Delete Me",
		Email:       "delete-me@example.org",
		Password:    "delete-target-password-123",
	})
	if err != nil {
		t.Fatalf("creating target user: %v", err)
	}

	now := db.Now()
	if _, err := database.ExecContext(ctx, `
		INSERT INTO sessions
			(id, user_id, token_hash, csrf_token, created_at, last_seen_at, expires_at)
		VALUES ('delete-session', ?, 'delete-token-hash', 'delete-csrf', ?, ?, ?)`,
		target.ID, now, now, time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04:05.000Z")); err != nil {
		t.Fatalf("creating target session: %v", err)
	}
	if _, err := database.ExecContext(ctx, `
		INSERT INTO recovery_codes (id, user_id, code_hash, created_at)
		VALUES ('delete-recovery', ?, 'delete-hash', ?)`, target.ID, now); err != nil {
		t.Fatalf("creating target recovery code: %v", err)
	}
	if _, err := database.ExecContext(ctx, `
		INSERT INTO webauthn_credentials
			(id, user_id, credential_id, credential, name, created_at)
		VALUES ('delete-passkey', ?, 'delete-credential-id', '{}', 'Delete passkey', ?)`, target.ID, now); err != nil {
		t.Fatalf("creating target passkey: %v", err)
	}
	if _, err := database.ExecContext(ctx, `
		INSERT INTO webauthn_sessions (id, user_id, purpose, data, expires_at, created_at)
		VALUES ('delete-webauthn-session', ?, 'registration', '{}', ?, ?)`,
		target.ID, time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04:05.000Z"), now); err != nil {
		t.Fatalf("creating target webauthn session: %v", err)
	}
	if _, err := store.CreatePasswordResetToken(ctx, target.ID, 30*time.Minute); err != nil {
		t.Fatalf("creating target password reset token: %v", err)
	}

	if err := store.Delete(ctx, target.ID); err != nil {
		t.Fatalf("deleting target user: %v", err)
	}
	if _, err := store.ByID(ctx, target.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted user should be gone, got %v", err)
	}

	for table := range map[string]struct{}{
		"sessions":              {},
		"recovery_codes":        {},
		"webauthn_credentials":  {},
		"webauthn_sessions":     {},
		"password_reset_tokens": {},
	} {
		var count int
		if err := database.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE user_id = ?", target.ID).Scan(&count); err != nil {
			t.Fatalf("counting %s: %v", table, err)
		}
		if count != 0 {
			t.Fatalf("expected %s rows to be removed, got %d", table, count)
		}
	}

	if err := store.Delete(ctx, admin.ID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("last system administrator deletion should be rejected, got %v", err)
	}
}
