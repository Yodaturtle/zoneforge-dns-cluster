package auth

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zoneforge/internal/db"
	"zoneforge/internal/users"
	"zoneforge/migrations"
)

func hardeningDB(t *testing.T) *db.DB {
	t.Helper()
	ctx := context.Background()
	database, err := db.Open(ctx, "sqlite",
		"file:"+filepath.Join(t.TempDir(), "auth.db")+"?_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatalf("opening database: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	fsys, err := migrations.For("sqlite")
	if err != nil {
		t.Fatalf("loading migrations: %v", err)
	}
	if _, err := db.Migrate(ctx, database, fsys); err != nil {
		t.Fatalf("migrating: %v", err)
	}
	return database
}

func TestFailureTrackerStaysBounded(t *testing.T) {
	tracker := failureTracker{entries: map[string]*failureEntry{}, max: maxFailures}

	// Far more distinct names than the cap, as a flood of invented user names
	// against the public login would produce.
	for i := 0; i < maxTrackedFailures+5000; i++ {
		tracker.record(fmt.Sprintf("invented-user-%d", i))
	}
	if len(tracker.entries) > maxTrackedFailures {
		t.Fatalf("the tracker kept %d entries, cap is %d", len(tracker.entries), maxTrackedFailures)
	}
}

func TestFailureTrackerDoesNotStoreArbitrarilyLongNames(t *testing.T) {
	tracker := failureTracker{entries: map[string]*failureEntry{}, max: maxFailures}
	long := strings.Repeat("a", 7000)

	tracker.record(long)
	for key := range tracker.entries {
		if len(key) > maxFailureKeyLen {
			t.Fatalf("a %d byte name was stored as a %d byte key", len(long), len(key))
		}
	}
	// Two different long names must still be told apart.
	for i := 0; i < maxFailures; i++ {
		tracker.record(long)
	}
	if !tracker.lockedOut(long) {
		t.Error("repeated failures for the same long name must lock it")
	}
	if tracker.lockedOut(long + "b") {
		t.Error("a different long name must not share the lock")
	}
}

func TestFailureTrackerKeepsActiveLocksWhenSweeping(t *testing.T) {
	tracker := failureTracker{entries: map[string]*failureEntry{}, max: maxFailures}
	for i := 0; i < maxFailures; i++ {
		tracker.record("victim")
	}
	for i := 0; i < maxTrackedFailures+100; i++ {
		tracker.record(fmt.Sprintf("noise-%d", i))
	}
	if !tracker.lockedOut("victim") {
		t.Fatal("a flood of other names lifted an active lock")
	}
}

func TestLoginIsThrottledPerSourceAddress(t *testing.T) {
	database := hardeningDB(t)
	service := NewService(database, users.NewStore(database), false)
	ctx := context.Background()

	// One password tried against many names: no single name reaches its own
	// limit, the address does.
	var err error
	for i := 0; i < maxFailuresPerIP+1; i++ {
		_, _, err = service.Login(ctx, LoginInput{
			Username: fmt.Sprintf("name-%d", i), Password: "guess", ClientIP: "203.0.113.7",
		})
	}
	if err != ErrLockedOut {
		t.Fatalf("spraying one address over many names was not stopped: %v", err)
	}

	// Somebody else is not affected.
	if _, _, err := service.Login(ctx, LoginInput{
		Username: "someone", Password: "guess", ClientIP: "203.0.113.8",
	}); err != ErrInvalidCredentials {
		t.Fatalf("another address was locked as well: %v", err)
	}
}

func TestPasskeyLoginChallengesDoNotReplaceEachOther(t *testing.T) {
	database := hardeningDB(t)
	passkeys, err := NewPasskeys(database, users.NewStore(database), "https://zoneforge.example.org", "Zoneforge")
	if err != nil {
		t.Fatalf("building passkeys: %v", err)
	}
	ctx := context.Background()

	_, first, err := passkeys.BeginLogin(ctx)
	if err != nil {
		t.Fatalf("first begin: %v", err)
	}
	// A second browser - or anybody calling the public endpoint - starts too.
	_, second, err := passkeys.BeginLogin(ctx)
	if err != nil {
		t.Fatalf("second begin: %v", err)
	}
	if first == second {
		t.Fatal("two attempts received the same binding")
	}

	if _, err := passkeys.takeLoginSession(ctx, first); err != nil {
		t.Fatalf("the first challenge was displaced by the second: %v", err)
	}
	if _, err := passkeys.takeLoginSession(ctx, first); err != ErrChallengeGone {
		t.Fatal("a challenge must be usable once")
	}
	if _, err := passkeys.takeLoginSession(ctx, "somebody-elses-guess"); err != ErrChallengeGone {
		t.Fatal("an unknown binding must not obtain a challenge")
	}
	if _, err := passkeys.takeLoginSession(ctx, ""); err != ErrChallengeGone {
		t.Fatal("a request without binding must not obtain a challenge")
	}
	if _, err := passkeys.takeLoginSession(ctx, second); err != nil {
		t.Fatalf("the second challenge must still be there: %v", err)
	}
}

func TestPendingPasskeyChallengesAreCapped(t *testing.T) {
	database := hardeningDB(t)
	passkeys, err := NewPasskeys(database, users.NewStore(database), "https://zoneforge.example.org", "Zoneforge")
	if err != nil {
		t.Fatalf("building passkeys: %v", err)
	}
	ctx := context.Background()

	// Rows are written directly; going through the WebAuthn library two
	// thousand times would only make the test slow.
	expires := time.Now().UTC().Add(5 * time.Minute).Format("2006-01-02T15:04:05.000Z")
	for i := 0; i < maxPendingLogins+50; i++ {
		if _, err := database.ExecContext(ctx, `
			INSERT INTO webauthn_sessions (id, user_id, purpose, data, expires_at, created_at, binding_hash)
			VALUES (?, '', 'login', '{}', ?, ?, ?)`,
			fmt.Sprintf("row-%05d", i), expires,
			time.Now().UTC().Add(time.Duration(i)*time.Millisecond).Format("2006-01-02T15:04:05.000Z"),
			fmt.Sprintf("hash-%d", i)); err != nil {
			t.Fatalf("seeding: %v", err)
		}
	}
	if _, _, err := passkeys.BeginLogin(ctx); err != nil {
		t.Fatalf("begin: %v", err)
	}

	var count int
	if err := database.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM webauthn_sessions WHERE purpose = 'login'").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count > maxPendingLogins {
		t.Fatalf("%d pending challenges kept, cap is %d", count, maxPendingLogins)
	}
}
