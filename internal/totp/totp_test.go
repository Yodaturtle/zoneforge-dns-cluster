package totp

import (
	"testing"
	"time"
)

// RFC 6238 appendix B test vectors for HMAC-SHA1. The seed there is the ASCII
// string "12345678901234567890"; base32 of that is the secret below.
const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

func TestRFC6238TestVectors(t *testing.T) {
	// The published vectors use 8 digits; ours are the last 6 of those.
	cases := map[int64]string{
		59:         "287082",
		1111111109: "081804",
		1111111111: "050471",
		1234567890: "005924",
		2000000000: "279037",
	}

	for unix, want := range cases {
		got, err := Code(rfcSecret, time.Unix(unix, 0))
		if err != nil {
			t.Fatalf("computing code: %v", err)
		}
		if got != want {
			t.Errorf("at %d: got %s, want %s", unix, got, want)
		}
	}
}

func TestVerifyAcceptsTheCurrentCode(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	code, err := Code(secret, now)
	if err != nil {
		t.Fatal(err)
	}

	if !Verify(secret, code, now) {
		t.Fatal("the current code was rejected")
	}
}

// A phone whose clock is half a minute off must still work.
func TestVerifyToleratesOneStepOfDrift(t *testing.T) {
	secret, _ := GenerateSecret()
	now := time.Now()

	earlier, _ := Code(secret, now.Add(-Period*time.Second))
	later, _ := Code(secret, now.Add(Period*time.Second))

	if !Verify(secret, earlier, now) {
		t.Error("a code from the previous step should still be accepted")
	}
	if !Verify(secret, later, now) {
		t.Error("a code from the next step should still be accepted")
	}
}

func TestVerifyRejectsCodesOutsideTheWindow(t *testing.T) {
	secret, _ := GenerateSecret()
	now := time.Now()

	stale, _ := Code(secret, now.Add(-5*Period*time.Second))

	if Verify(secret, stale, now) {
		t.Fatal("a code five steps old must not be accepted")
	}
}

func TestVerifyRejectsMalformedInput(t *testing.T) {
	secret, _ := GenerateSecret()
	now := time.Now()

	for _, code := range []string{"", "12345", "1234567", "abcdef", "  "} {
		if Verify(secret, code, now) {
			t.Errorf("code %q should be rejected", code)
		}
	}
	if Verify("not base32!", "123456", now) {
		t.Error("an invalid secret must not verify anything")
	}
}

func TestGenerateSecretIsDecodableAndUnique(t *testing.T) {
	first, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	second, _ := GenerateSecret()

	if first == second {
		t.Fatal("two generated secrets are identical")
	}
	if _, err := decodeSecret(first); err != nil {
		t.Fatalf("generated secret does not decode: %v", err)
	}
}

func TestProvisioningURIContainsWhatAppsNeed(t *testing.T) {
	uri := ProvisioningURI("GEZDGNBVGY3TQOJQ", "example-user", "Zoneforge")

	for _, part := range []string{"otpauth://totp/", "secret=GEZDGNBVGY3TQOJQ", "issuer=Zoneforge", "period=30"} {
		if !contains(uri, part) {
			t.Errorf("provisioning URI is missing %q: %s", part, uri)
		}
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}
