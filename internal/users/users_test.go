package users

import (
	"strings"
	"testing"
)

func TestHashAndVerifyRoundTrip(t *testing.T) {
	hash, err := HashPassword("a-long-test-password")
	if err != nil {
		t.Fatalf("hashing: %v", err)
	}

	if !VerifyPassword(hash, "a-long-test-password") {
		t.Fatal("the correct password was rejected")
	}
	if VerifyPassword(hash, "a-long-test-passwor") {
		t.Fatal("a wrong password was accepted")
	}
}

func TestHashIsSaltedAndSelfDescribing(t *testing.T) {
	first, _ := HashPassword("same-password-here")
	second, _ := HashPassword("same-password-here")

	if first == second {
		t.Fatal("two hashes of the same password are identical; the salt is not working")
	}
	if !strings.HasPrefix(first, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Errorf("hash does not carry its parameters: %s", first)
	}
	if strings.Contains(first, "same-password-here") {
		t.Fatal("the password appears in its own hash")
	}
}

// An account without a password must not be loginable by sending an empty
// one - this is the passkey-only case.
func TestEmptyHashNeverVerifies(t *testing.T) {
	for _, attempt := range []string{"", " ", "anything"} {
		if VerifyPassword("", attempt) {
			t.Errorf("empty hash accepted %q", attempt)
		}
	}
}

func TestVerifyRejectsMalformedHashes(t *testing.T) {
	cases := []string{
		"not-a-hash",
		"$argon2i$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA",
		"$argon2id$v=99$m=65536,t=3,p=2$c2FsdA$aGFzaA",
		"$argon2id$v=19$broken$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=3,p=2$!!!$aGFzaA",
	}

	for _, hash := range cases {
		if VerifyPassword(hash, "whatever") {
			t.Errorf("malformed hash was accepted: %s", hash)
		}
	}
}

func TestValidatePassword(t *testing.T) {
	if err := ValidatePassword("short"); err == nil {
		t.Error("a short password should be rejected")
	}
	if err := ValidatePassword(strings.Repeat(" ", 20)); err == nil {
		t.Error("whitespace-only passwords should be rejected")
	}
	if err := ValidatePassword("just-long-enough"); err != nil {
		t.Errorf("a reasonable password was rejected: %v", err)
	}
}

func TestValidateUsername(t *testing.T) {
	valid := []string{"example-user", "a.b", "user-1", "user_1", "mail@example.org"}
	for _, name := range valid {
		if err := ValidateUsername(name); err != nil {
			t.Errorf("%q should be valid: %v", name, err)
		}
	}

	invalid := []string{"a", "", "with space", "semi;colon", "quote'", strings.Repeat("x", 65)}
	for _, name := range invalid {
		if err := ValidateUsername(name); err == nil {
			t.Errorf("%q should be rejected", name)
		}
	}
}
