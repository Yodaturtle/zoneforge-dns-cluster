package users

import (
	"context"
	"testing"
	"time"

	"zoneforge/internal/db"
)

// Handing an account over to the provider ends what was opened with its
// password: a local session must not outlive the password it came from.
func TestClearLocalCredentialsEndsSessions(t *testing.T) {
	store, database, user := adminTestStore(t)
	ctx := context.Background()

	if _, err := database.ExecContext(ctx, `
		INSERT INTO sessions
			(id, user_id, token_hash, csrf_token, created_at, last_seen_at, expires_at)
		VALUES ('session-local', ?, 'token-hash-local', 'csrf-local', ?, ?, ?)`,
		user.ID, db.Now(), db.Now(), time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04:05.000Z")); err != nil {
		t.Fatalf("creating session: %v", err)
	}

	if err := store.ClearLocalCredentials(ctx, user.ID); err != nil {
		t.Fatalf("clearing credentials: %v", err)
	}

	var hash string
	if err := database.QueryRowContext(ctx, "SELECT password_hash FROM users WHERE id = ?", user.ID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if hash != "" {
		t.Fatal("the local password is still set")
	}
	var sessions int
	if err := database.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions WHERE user_id = ?", user.ID).Scan(&sessions); err != nil {
		t.Fatal(err)
	}
	if sessions != 0 {
		t.Fatalf("%d sessions survived", sessions)
	}
}
