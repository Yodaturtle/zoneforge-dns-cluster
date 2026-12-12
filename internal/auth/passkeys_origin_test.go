package auth

import "testing"

func TestPasskeyOriginDropsPathQueryAndFragment(t *testing.T) {
	origin, rpID, err := PasskeyOrigin("https://zoneforge.example.org:8443/app/?view=security#passkeys")
	if err != nil {
		t.Fatalf("PasskeyOrigin returned an error: %v", err)
	}
	if origin != "https://zoneforge.example.org:8443" {
		t.Fatalf("unexpected origin %q", origin)
	}
	if rpID != "zoneforge.example.org" {
		t.Fatalf("unexpected relying party id %q", rpID)
	}
}

func TestPasskeyOriginRejectsNonHTTPURL(t *testing.T) {
	if _, _, err := PasskeyOrigin("ftp://zoneforge.example.org"); err == nil {
		t.Fatal("expected a non-HTTP(S) public URL to be rejected")
	}
}
