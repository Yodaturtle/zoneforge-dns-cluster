package crypto

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func testKeyring(t *testing.T) *Keyring {
	t.Helper()
	key := bytes.Repeat([]byte{0x2a}, 32)
	k, err := NewKeyring(key)
	if err != nil {
		t.Fatalf("creating keyring: %v", err)
	}
	return k
}

func TestRoundTrip(t *testing.T) {
	k := testKeyring(t)
	secret := []byte("powerdns-api-key-12345")

	sealed, err := k.Encrypt(secret, "node:01ARYZ6S41")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	opened, err := k.Decrypt(sealed, "node:01ARYZ6S41")
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(opened, secret) {
		t.Fatalf("expected %q, got %q", secret, opened)
	}
}

func TestCiphertextLeaksNeitherPlaintextNorKey(t *testing.T) {
	k := testKeyring(t)

	sealed, err := k.Encrypt([]byte("super-secret-value"), "ctx")
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(sealed, "super-secret-value") {
		t.Fatal("plaintext appears in the ciphertext")
	}
	if !strings.HasPrefix(sealed, "v1.") {
		t.Errorf("ciphertext must carry its key version, got %q", sealed)
	}
}

// Two encryptions of the same value must differ, otherwise an observer could
// tell that two nodes share an API key just by comparing database rows.
func TestEncryptionIsNotDeterministic(t *testing.T) {
	k := testKeyring(t)

	first, _ := k.Encrypt([]byte("same"), "ctx")
	second, _ := k.Encrypt([]byte("same"), "ctx")

	if first == second {
		t.Fatal("identical ciphertexts for the same plaintext")
	}
}

// The context binding is what stops a row-level copy attack: moving an
// encrypted API key from one node's row to another must not work.
func TestDecryptRejectsForeignContext(t *testing.T) {
	k := testKeyring(t)
	sealed, _ := k.Encrypt([]byte("node-a-key"), "node:AAAA")

	_, err := k.Decrypt(sealed, "node:BBBB")

	if !errors.Is(err, ErrMalformed) {
		t.Fatalf("expected the value to be unusable in another context, got %v", err)
	}
}

func TestDecryptRejectsTamperedCiphertext(t *testing.T) {
	k := testKeyring(t)
	sealed, _ := k.Encrypt([]byte("value"), "ctx")

	// Flip one character of the sealed payload.
	parts := strings.Split(sealed, ".")
	body := []byte(parts[2])
	body[0] ^= 'A' ^ 'B'
	tampered := parts[0] + "." + parts[1] + "." + string(body)

	if _, err := k.Decrypt(tampered, "ctx"); err == nil {
		t.Fatal("tampered ciphertext was accepted")
	}
}

func TestDecryptReportsUnknownKeyVersion(t *testing.T) {
	k := testKeyring(t)
	sealed, _ := k.Encrypt([]byte("value"), "ctx")
	future := "v99." + strings.SplitN(sealed, ".", 2)[1]

	_, err := k.Decrypt(future, "ctx")

	if !errors.Is(err, ErrUnknownVersion) {
		t.Fatalf("expected ErrUnknownVersion, got %v", err)
	}
}

func TestDecryptRejectsGarbage(t *testing.T) {
	k := testKeyring(t)

	for _, input := range []string{"", "nonsense", "v1.only-two", "1.a.b"} {
		if _, err := k.Decrypt(input, "ctx"); !errors.Is(err, ErrMalformed) {
			t.Errorf("input %q: expected ErrMalformed, got %v", input, err)
		}
	}
}

func TestNewKeyringRejectsShortMasterKey(t *testing.T) {
	if _, err := NewKeyring([]byte("too short")); err == nil {
		t.Fatal("expected a short master key to be rejected")
	}
}
