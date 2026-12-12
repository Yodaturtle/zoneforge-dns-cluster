// Package totp implements RFC 6238 time-based one-time passwords.
//
// Implemented here rather than pulled in as a dependency: the algorithm is
// HMAC plus a truncation rule, it is fully specified, and RFC 4226 and 6238
// ship test vectors that prove an implementation correct. The cryptography
// itself comes from the standard library.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Period is the step size every authenticator app assumes.
const Period = 30

// Digits in the generated code.
const Digits = 6

// SkewSteps allows for clock drift in both directions. One step either way is
// the usual compromise: it tolerates a phone that is half a minute off without
// widening the window enough to matter.
const SkewSteps = 1

// GenerateSecret returns a new base32 secret suitable for authenticator apps.
func GenerateSecret() (string, error) {
	// 20 bytes is the RFC 4226 recommendation for HMAC-SHA1.
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("totp: no entropy available: %w", err)
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), nil
}

// Code computes the code for a given moment.
func Code(secret string, at time.Time) (string, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	return codeForCounter(key, uint64(at.Unix()/Period)), nil
}

// Verify checks a code against the secret, allowing for a little clock drift.
//
// The comparison is constant time so a wrong code cannot be narrowed down by
// measuring how long the check took.
func Verify(secret, code string, at time.Time) bool {
	_, ok := VerifyStep(secret, code, at)
	return ok
}

// VerifyStep is Verify that also reports which time step matched.
//
// The caller needs the step to refuse a second use of the same code: RFC 6238
// section 5.2 requires that a code is accepted at most once. Without that, a
// code read over somebody's shoulder stays usable until its window closes.
func VerifyStep(secret, code string, at time.Time) (step int64, ok bool) {
	code = strings.TrimSpace(strings.ReplaceAll(code, " ", ""))
	if len(code) != Digits {
		return 0, false
	}

	key, err := decodeSecret(secret)
	if err != nil {
		return 0, false
	}

	counter := at.Unix() / Period
	// Every candidate is compared, also after a match: the loop must take the
	// same time whichever step the code belongs to.
	for offset := int64(-SkewSteps); offset <= SkewSteps; offset++ {
		candidateStep := counter + offset
		if candidateStep < 0 {
			continue
		}
		candidate := codeForCounter(key, uint64(candidateStep))
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(code)) == 1 {
			step, ok = candidateStep, true
		}
	}
	return step, ok
}

func codeForCounter(key []byte, counter uint64) string {
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)

	mac := hmac.New(sha1.New, key)
	mac.Write(message[:])
	sum := mac.Sum(nil)

	// Dynamic truncation: the low nibble of the last byte picks where to read
	// the four bytes from.
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff

	return fmt.Sprintf("%0*d", Digits, value%pow10(Digits))
}

func pow10(n int) uint32 {
	result := uint32(1)
	for i := 0; i < n; i++ {
		result *= 10
	}
	return result
}

func decodeSecret(secret string) ([]byte, error) {
	normalised := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(normalised)
	if err != nil {
		return nil, fmt.Errorf("totp: secret is not valid base32: %w", err)
	}
	if len(key) == 0 {
		return nil, fmt.Errorf("totp: secret is empty")
	}
	return key, nil
}

// ProvisioningURI builds the otpauth:// URI an authenticator app scans.
func ProvisioningURI(secret, accountName, issuer string) string {
	label := url.PathEscape(issuer + ":" + accountName)

	query := url.Values{}
	query.Set("secret", secret)
	query.Set("issuer", issuer)
	query.Set("algorithm", "SHA1")
	query.Set("digits", fmt.Sprintf("%d", Digits))
	query.Set("period", fmt.Sprintf("%d", Period))

	return "otpauth://totp/" + label + "?" + query.Encode()
}
