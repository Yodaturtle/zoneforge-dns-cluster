package acme

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/migrations"
)

func testStore(t *testing.T) *Store {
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
	keyring, err := crypto.NewKeyring([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	return NewStore(database, keyring)
}

func TestCreateAuthenticateUpdateRevoke(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	item, secret, err := store.Create(ctx, "proxy one", "admin", []string{"Z2", "Z1", "Z1", " "})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(item.Username, UsernamePrefix) || !strings.HasPrefix(secret, SecretPrefix) {
		t.Fatalf("unexpected credential shape %q / %q", item.Username, secret)
	}
	if strings.Join(item.ZoneIDs, ",") != "Z1,Z2" {
		t.Fatalf("zone list not normalised: %v", item.ZoneIDs)
	}

	got, err := store.Authenticate(ctx, item.Username, secret)
	if err != nil || got.ID != item.ID || !got.Allows("Z2") || got.Allows("Z3") {
		t.Fatalf("authenticate failed: %v %+v", err, got)
	}
	if _, err := store.Authenticate(ctx, item.Username, secret+"x"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong password must fail with ErrInvalid, got %v", err)
	}
	if _, err := store.Authenticate(ctx, "acme-unknown", secret); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown user must fail with ErrInvalid, got %v", err)
	}

	updated, err := store.Update(ctx, item.ID, "proxy renamed", []string{"Z3"})
	if err != nil || updated.Name != "proxy renamed" || !updated.Allows("Z3") || updated.Allows("Z1") {
		t.Fatalf("update failed: %v %+v", err, updated)
	}
	if _, err := store.Authenticate(ctx, item.Username, secret); err != nil {
		t.Fatalf("credentials must survive an update: %v", err)
	}

	if err := store.Revoke(ctx, item.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Authenticate(ctx, item.Username, secret); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked access must fail with ErrRevoked, got %v", err)
	}
	if _, err := store.Update(ctx, item.ID, "again", []string{"Z1"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked access must not be editable, got %v", err)
	}
	active, revoked, err := store.Counts(ctx)
	if err != nil || active != 0 || revoked != 1 {
		t.Fatalf("counts: %d %d %v", active, revoked, err)
	}
}

func TestCreateRequiresNameAndZones(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	if _, _, err := store.Create(ctx, " ", "admin", []string{"Z1"}); err == nil {
		t.Fatal("empty name must be rejected")
	}
	if _, _, err := store.Create(ctx, "proxy", "admin", nil); err == nil {
		t.Fatal("an access without zones must be rejected")
	}
}

func TestParseRequestDefaultMode(t *testing.T) {
	value := strings.Repeat("a", 43)
	c, err := ParseRequest([]byte(`{"fqdn":"_ACME-Challenge.Example.org.","value":"` + value + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.FQDN != "_acme-challenge.example.org." || c.Value != value {
		t.Fatalf("unexpected challenge %+v", c)
	}
	c, err = ParseRequest([]byte(`{"fqdn":"_acme-challenge.www.example.org","value":"` + value + `"}`))
	if err != nil || c.FQDN != "_acme-challenge.www.example.org." {
		t.Fatalf("missing trailing dot not added: %+v %v", c, err)
	}
}

func TestParseRequestRawMode(t *testing.T) {
	keyAuth := "token.thumbprint"
	sum := sha256.Sum256([]byte(keyAuth))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	c, err := ParseRequest([]byte(`{"domain":"*.example.org","token":"token","keyAuth":"` + keyAuth + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.FQDN != "_acme-challenge.example.org." || c.Value != want {
		t.Fatalf("unexpected raw challenge %+v", c)
	}
}

func TestParseRequestRejectsOtherNamesAndValues(t *testing.T) {
	value := strings.Repeat("b", 43)
	cases := map[string]error{
		`{"fqdn":"www.example.org.","value":"` + value + `"}`:                     ErrNotAllowed,
		`{"fqdn":"x._acme-challenge.example.org.","value":"` + value + `"}`:       ErrNotAllowed,
		`{"fqdn":"_acme-challenge.org.","value":"` + value + `"}`:                 ErrNotAllowed,
		`{"fqdn":"_acme-challenge.exa mple.org.","value":"` + value + `"}`:        ErrBadRequest,
		`{"fqdn":"_acme-challenge.example.org.","value":"short"}`:                 ErrBadRequest,
		`{"fqdn":"_acme-challenge.example.org.","value":"v=spf1 include:x -all"}`: ErrBadRequest,
		`{"fqdn":"_acme-challenge.example.org."}`:                                 ErrBadRequest,
		`not json`: ErrBadRequest,
	}
	for body, want := range cases {
		if _, err := ParseRequest([]byte(body)); !errors.Is(err, want) {
			t.Errorf("%s: expected %v, got %v", body, want, err)
		}
	}
}

func TestMatchZonePrefersMostSpecific(t *testing.T) {
	zones := []string{"example.org.", "lab.example.org", "other.test."}
	if got, ok := MatchZone("_acme-challenge.host.lab.example.org.", zones); !ok || got != "lab.example.org." {
		t.Fatalf("expected child zone, got %q", got)
	}
	if got, ok := MatchZone("_acme-challenge.example.org.", zones); !ok || got != "example.org." {
		t.Fatalf("expected parent zone, got %q", got)
	}
	if _, ok := MatchZone("_acme-challenge.notexample.org.", zones); ok {
		t.Fatal("suffix without label boundary must not match")
	}
}

func TestPasswordIsStoredEncryptedAndCanBeRenewed(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	item, secret, err := store.Create(ctx, "proxy", "admin", []string{"Z1"})
	if err != nil {
		t.Fatal(err)
	}
	if !item.PasswordStored {
		t.Fatal("a new access must keep its password")
	}
	var sealed, hash string
	if err := store.db.QueryRowContext(ctx, "SELECT secret_enc, secret_hash FROM acme_access WHERE id = ?", item.ID).Scan(&sealed, &hash); err != nil {
		t.Fatal(err)
	}
	if sealed == "" || strings.Contains(sealed, secret) || strings.Contains(hash, secret) {
		t.Fatal("the password must only be stored encrypted and hashed")
	}
	shown, err := store.Password(ctx, item.ID)
	if err != nil || shown != secret {
		t.Fatalf("stored password not returned: %v", err)
	}

	renewed, err := store.RenewPassword(ctx, item.ID)
	if err != nil || renewed == secret || !strings.HasPrefix(renewed, SecretPrefix) {
		t.Fatalf("renew failed: %v", err)
	}
	if _, err := store.Authenticate(ctx, item.Username, secret); !errors.Is(err, ErrInvalid) {
		t.Fatalf("the old password must stop working, got %v", err)
	}
	if _, err := store.Authenticate(ctx, item.Username, renewed); err != nil {
		t.Fatalf("the new password must work: %v", err)
	}
	if shown, _ := store.Password(ctx, item.ID); shown != renewed {
		t.Fatal("the shown password must follow the renewal")
	}

	// Ciphertext bound to another row must not decrypt here.
	other, _, err := store.Create(ctx, "other", "admin", []string{"Z1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, "UPDATE acme_access SET secret_enc = ? WHERE id = ?", sealed, other.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Password(ctx, other.ID); err == nil {
		t.Fatal("a ciphertext copied from another access must not decrypt")
	}

	if err := store.Revoke(ctx, item.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Password(ctx, item.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a revoked access must not show a password, got %v", err)
	}
	if err := store.db.QueryRowContext(ctx, "SELECT secret_enc FROM acme_access WHERE id = ?", item.ID).Scan(&sealed); err != nil || sealed != "" {
		t.Fatal("revoking must drop the stored password")
	}
}

func TestAccessWithoutStoredPassword(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	item, _, err := store.Create(ctx, "proxy", "admin", []string{"Z1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, "UPDATE acme_access SET secret_enc = '' WHERE id = ?", item.ID); err != nil {
		t.Fatal(err)
	}
	got, _ := store.ByID(ctx, item.ID)
	if got.PasswordStored {
		t.Fatal("password_stored must be false without ciphertext")
	}
	if _, err := store.Password(ctx, item.ID); !errors.Is(err, ErrNotStored) {
		t.Fatalf("expected ErrNotStored, got %v", err)
	}
	if _, err := store.RenewPassword(ctx, item.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.ByID(ctx, item.ID); !got.PasswordStored {
		t.Fatal("renewing must store the password")
	}
}
