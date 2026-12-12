package auth

import (
	"context"
	"encoding/json"
	"testing"

	"zoneforge/internal/users"
)

// Sign-in never names an account, so the authenticator has to find the key on
// its own. A key registered without that property would look fine in the list
// and still never sign anyone in.
func TestPasskeyRegistrationAsksForADiscoverableKey(t *testing.T) {
	database := hardeningDB(t)
	store := users.NewStore(database)
	passkeys, err := NewPasskeys(database, store, "https://zoneforge.example.org", "Zoneforge")
	if err != nil {
		t.Fatalf("passkeys: %v", err)
	}

	ctx := context.Background()
	user, err := store.Create(ctx, database, users.CreateInput{
		Username: "anna", DisplayName: "Anna", Password: "A-long-test-password-123",
	})
	if err != nil {
		t.Fatalf("creating user: %v", err)
	}

	options, err := passkeys.BeginRegistration(ctx, user.ID)
	if err != nil {
		t.Fatalf("begin registration: %v", err)
	}

	encoded, err := json.Marshal(options)
	if err != nil {
		t.Fatal(err)
	}
	var sent struct {
		PublicKey struct {
			AuthenticatorSelection struct {
				ResidentKey        string `json:"residentKey"`
				RequireResidentKey *bool  `json:"requireResidentKey"`
			} `json:"authenticatorSelection"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(encoded, &sent); err != nil {
		t.Fatalf("options: %v (%s)", err, encoded)
	}

	selection := sent.PublicKey.AuthenticatorSelection
	if selection.ResidentKey != "required" {
		t.Errorf("residentKey = %q, want required (%s)", selection.ResidentKey, encoded)
	}
	if selection.RequireResidentKey == nil || !*selection.RequireResidentKey {
		t.Errorf("requireResidentKey must be true for older browsers (%s)", encoded)
	}
}

// The sign-in challenge must not name any key: only then do browsers and
// password managers offer their own list, in the dialog and in the field.
func TestPasskeyLoginChallengeNamesNoKey(t *testing.T) {
	database := hardeningDB(t)
	passkeys, err := NewPasskeys(database, users.NewStore(database), "https://zoneforge.example.org", "Zoneforge")
	if err != nil {
		t.Fatalf("passkeys: %v", err)
	}

	options, _, err := passkeys.BeginLogin(context.Background())
	if err != nil {
		t.Fatalf("begin login: %v", err)
	}
	encoded, err := json.Marshal(options)
	if err != nil {
		t.Fatal(err)
	}
	var sent struct {
		PublicKey struct {
			Challenge        string            `json:"challenge"`
			AllowCredentials []json.RawMessage `json:"allowCredentials"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(encoded, &sent); err != nil {
		t.Fatalf("options: %v (%s)", err, encoded)
	}
	if sent.PublicKey.Challenge == "" {
		t.Fatalf("no challenge in %s", encoded)
	}
	if len(sent.PublicKey.AllowCredentials) != 0 {
		t.Fatalf("a usernameless sign-in must not list keys: %s", encoded)
	}
}
