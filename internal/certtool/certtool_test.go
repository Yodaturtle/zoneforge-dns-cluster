package certtool

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

func TestGenerateProducesUsablePair(t *testing.T) {
	result, err := Generate(context.Background(), Input{
		CommonName:  "pdns-api1.internal.example",
		IPAddresses: []string{"203.0.113.10"},
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	block, _ := pem.Decode([]byte(result.Certificate))
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("the certificate is not valid PEM")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("certificate not readable: %v", err)
	}

	// The name must also be in the alternative names: modern clients no
	// longer evaluate the common name alone.
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "pdns-api1.internal.example" {
		t.Errorf("DNSNames = %v, want the CommonName", cert.DNSNames)
	}

	if len(cert.IPAddresses) != 1 || cert.IPAddresses[0].String() != "203.0.113.10" {
		t.Errorf("IPAddresses = %v", cert.IPAddresses)
	}

	keyBlock, _ := pem.Decode([]byte(result.PrivateKey))
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" {
		t.Fatal("the key is not valid PKCS#8 PEM")
	}
	if _, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); err != nil {
		t.Fatalf("key not readable: %v", err)
	}
}

func TestGenerateBacksDateForClockSkew(t *testing.T) {
	result, err := Generate(context.Background(), Input{CommonName: "pdns.internal.example"})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	block, _ := pem.Decode([]byte(result.Certificate))
	cert, _ := x509.ParseCertificate(block.Bytes)

	if !cert.NotBefore.Before(time.Now()) {
		t.Error("NotBefore is not in the past; clock skew would make the certificate unusable")
	}
}

func TestGenerateRejectsEmptyName(t *testing.T) {
	if _, err := Generate(context.Background(), Input{CommonName: "   "}); err == nil {
		t.Error("a certificate without a name should be rejected")
	}
}

func TestGenerateRejectsInvalidIP(t *testing.T) {
	_, err := Generate(context.Background(), Input{CommonName: "a.internal.example", IPAddresses: []string{"not-an-ip"}})
	if err == nil || !strings.Contains(err.Error(), "not a valid IP address") {
		t.Errorf("want an error message about the IP address, got: %v", err)
	}
}

func TestGenerateLimitsLifetime(t *testing.T) {
	if _, err := Generate(context.Background(), Input{CommonName: "a.internal.example", ValidDays: 99999}); err == nil {
		t.Error("a validity of 270 years should be rejected")
	}
}

func TestGenerateWorksWithoutAnyDNSName(t *testing.T) {
	// The usual case in operation: a certificate for an IP address. It
	// removes the question of who resolves the name - and with it the loop of
	// a name server having to resolve itself to be manageable.
	result, err := Generate(context.Background(), Input{
		CommonName:  "203.0.113.10",
		IPAddresses: []string{"203.0.113.10"},
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	block, _ := pem.Decode([]byte(result.Certificate))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("certificate not readable: %v", err)
	}

	if len(cert.IPAddresses) != 1 {
		t.Fatalf("IPAddresses = %v, want exactly one", cert.IPAddresses)
	}

	// The check a TLS client actually performs.
	if err := cert.VerifyHostname("203.0.113.10"); err != nil {
		t.Errorf("VerifyHostname for the IP address failed: %v", err)
	}
}

func TestParseReadsBackWhatGenerateWrote(t *testing.T) {
	result, err := Generate(context.Background(), Input{
		CommonName:  "ns2.example",
		IPAddresses: []string{"203.0.113.7"},
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	parsed, err := Parse(context.Background(), result.Certificate)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if parsed.Fingerprint != result.Fingerprint {
		t.Errorf("fingerprint differs: %s vs %s", parsed.Fingerprint, result.Fingerprint)
	}
	if len(parsed.Names) != 2 {
		t.Errorf("Names = %v, want name and address", parsed.Names)
	}
}

func TestGenerateDoesNotPutAnIPUnderDNSNames(t *testing.T) {
	// An address belongs in IPAddresses, not among the host names. Otherwise
	// it appeared twice, once as a name that is not one.
	result, err := Generate(context.Background(), Input{
		CommonName:  "203.0.113.10",
		IPAddresses: []string{"203.0.113.10"},
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if len(result.Names) != 1 {
		t.Errorf("Names = %v, want exactly one entry", result.Names)
	}

	block, _ := pem.Decode([]byte(result.Certificate))
	cert, _ := x509.ParseCertificate(block.Bytes)

	if len(cert.DNSNames) != 0 {
		t.Errorf("DNSNames = %v, an IP address does not belong there", cert.DNSNames)
	}
	if len(cert.IPAddresses) != 1 {
		t.Errorf("IPAddresses = %v, want exactly one", cert.IPAddresses)
	}
}
