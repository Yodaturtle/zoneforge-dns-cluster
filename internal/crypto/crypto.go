// Package crypto encrypts the secrets Zoneforge has to store: PowerDNS API
// keys, TSIG secrets and TOTP seeds.
//
// Every ciphertext carries the key version it was produced with. Without it,
// rotating the master key later would mean either keeping the old key forever
// or losing access to everything encrypted with it.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/hkdf"
)

// CurrentVersion is the key version new ciphertexts are written with.
const CurrentVersion = 1

var (
	ErrNoKey          = errors.New("crypto: no key configured for this version")
	ErrMalformed      = errors.New("crypto: ciphertext is malformed")
	ErrUnknownVersion = errors.New("crypto: ciphertext was written with an unknown key version")
)

// Keyring holds one AEAD per key version. During rotation it holds two: the
// new one for writing and the old one so existing rows stay readable until
// they have been re-encrypted.
type Keyring struct {
	current int
	aeads   map[int]cipher.AEAD
}

// NewKeyring derives an encryption key from the master key material.
//
// The master key is not used directly: HKDF with a purpose label means a
// future second use of the same master key (say, signing) cannot accidentally
// share key material with this one.
func NewKeyring(masterKey []byte) (*Keyring, error) {
	if len(masterKey) < 32 {
		return nil, fmt.Errorf("crypto: master key is %d bytes, need at least 32", len(masterKey))
	}

	aead, err := aeadFor(masterKey, CurrentVersion)
	if err != nil {
		return nil, err
	}

	return &Keyring{
		current: CurrentVersion,
		aeads:   map[int]cipher.AEAD{CurrentVersion: aead},
	}, nil
}

func aeadFor(masterKey []byte, version int) (cipher.AEAD, error) {
	info := []byte(fmt.Sprintf("zoneforge/secret-encryption/v%d", version))

	derived := make([]byte, 32)
	// io.ReadFull rather than a bare Read: a short read would silently leave
	// part of the key as zero bytes.
	if _, err := io.ReadFull(hkdf.New(sha256.New, masterKey, nil, info), derived); err != nil {
		return nil, fmt.Errorf("crypto: deriving key: %w", err)
	}

	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, fmt.Errorf("crypto: creating cipher: %w", err)
	}
	return cipher.NewGCM(block)
}

// Encrypt returns a self-describing string safe to store in a text column.
//
// The context argument is bound into the ciphertext as additional data: a
// value encrypted for node A cannot be copied into node B's row and still
// decrypt, which turns a database write primitive into a much weaker one.
func (k *Keyring) Encrypt(plaintext []byte, context string) (string, error) {
	aead, ok := k.aeads[k.current]
	if !ok {
		return "", ErrNoKey
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("crypto: no entropy available: %w", err)
	}

	sealed := aead.Seal(nil, nonce, plaintext, []byte(context))

	return fmt.Sprintf("v%d.%s.%s",
		k.current,
		base64.RawURLEncoding.EncodeToString(nonce),
		base64.RawURLEncoding.EncodeToString(sealed)), nil
}

// Decrypt reverses Encrypt. The same context must be supplied.
func (k *Keyring) Decrypt(ciphertext, context string) ([]byte, error) {
	parts := strings.Split(ciphertext, ".")
	if len(parts) != 3 || !strings.HasPrefix(parts[0], "v") {
		return nil, ErrMalformed
	}

	version, err := strconv.Atoi(parts[0][1:])
	if err != nil {
		return nil, ErrMalformed
	}

	aead, ok := k.aeads[version]
	if !ok {
		return nil, ErrUnknownVersion
	}

	nonce, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(nonce) != aead.NonceSize() {
		return nil, ErrMalformed
	}

	sealed, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, ErrMalformed
	}

	plaintext, err := aead.Open(nil, nonce, sealed, []byte(context))
	if err != nil {
		// Deliberately vague: distinguishing "wrong key" from "tampered" or
		// "wrong context" would hand an attacker an oracle.
		return nil, ErrMalformed
	}
	return plaintext, nil
}

// Version reports which key version new ciphertexts are written with.
func (k *Keyring) Version() int { return k.current }
