// Package certtool creates self-signed certificates for the proxies in front
// of the PowerDNS API of a node, and keeps them.
//
// The API of the PowerDNS Authoritative Server has no TLS. Using it across
// hosts requires a reverse proxy in front of it - and a certificate for that.
// A publicly issued one is unnecessary: there is exactly one client, and that
// is Zoneforge itself. What is missing is encryption, not third-party trust.
//
// Generated certificates are stored with their private key encrypted (see
// Store), so the files can be downloaded again when a proxy is rebuilt.
package certtool

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"

	"zoneforge/internal/i18n"
)

// Input describes what the certificate is valid for.
type Input struct {
	// CommonName is the name under which the proxy is addressed. It is also
	// added to the alternative names, because modern clients no longer
	// evaluate the common name alone.
	CommonName string

	// ExtraNames are further names under which the same proxy is reachable.
	ExtraNames []string

	// IPAddresses allow access through an address instead of a name. Useful
	// when the name lives in a zone this name server holds itself.
	IPAddresses []string

	// ValidDays sets the validity. The default is ten years: renewing a
	// self-signed certificate for an internal connection every year is work
	// without benefit.
	ValidDays int
}

// Result holds both in PEM format.
type Result struct {
	Certificate string   `json:"certificate"`
	PrivateKey  string   `json:"private_key"`
	Fingerprint string   `json:"fingerprint"`
	NotBefore   string   `json:"not_before"`
	NotAfter    string   `json:"not_after"`
	Subject     string   `json:"subject"`
	Names       []string `json:"names"`
}

// Generate creates a self-signed certificate.
func Generate(ctx context.Context, in Input) (*Result, error) {
	commonName := strings.TrimSpace(in.CommonName)
	if commonName == "" {
		return nil, errors.New(i18n.TC(ctx, "certificates.error.common_name_required"))
	}

	days := in.ValidDays
	if days <= 0 {
		days = 3650
	}
	if days > 7300 {
		return nil, errors.New(i18n.TC(ctx, "certificates.error.validity_limit"))
	}

	// Merge all names and remove duplicates. The common name belongs in the
	// alternative names too: browsers and Go have not evaluated the field
	// itself for years.
	seen := map[string]bool{}
	var names []string
	for _, candidate := range append([]string{commonName}, in.ExtraNames...) {
		name := strings.TrimSpace(candidate)
		if name == "" || seen[name] {
			continue
		}

		// An IP address does not belong among the DNS names. It is listed in
		// IPAddresses anyway, and a DNS name made of digits and dots is not a
		// DNS name.
		if net.ParseIP(name) != nil {
			continue
		}

		seen[name] = true
		names = append(names, name)
	}

	var addresses []net.IP
	// A common name that is an address belongs to the addresses - otherwise
	// the certificate would be valid for nothing.
	candidates := append([]string{}, in.IPAddresses...)
	if net.ParseIP(commonName) != nil {
		candidates = append([]string{commonName}, candidates...)
	}

	seenAddress := map[string]bool{}
	for _, raw := range candidates {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		ip := net.ParseIP(trimmed)
		if ip == nil {
			return nil, errors.New(i18n.TC(ctx, "certificates.error.invalid_ip", i18n.P{"value": trimmed}))
		}
		if seenAddress[ip.String()] {
			continue
		}
		seenAddress[ip.String()] = true
		addresses = append(addresses, ip)
	}

	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, fmt.Errorf("generating key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generating serial: %w", err)
	}

	now := time.Now()
	template := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"Zoneforge"},
		},
		// Backdating by one hour covers clock skew between the hosts involved.
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(0, 0, days),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              names,
		IPAddresses:           addresses,
	}

	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("creating certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: mustMarshalKey(key),
	})

	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parsing generated certificate: %w", err)
	}

	all := append([]string{}, names...)
	for _, ip := range addresses {
		all = append(all, ip.String())
	}

	return &Result{
		Certificate: string(certPEM),
		PrivateKey:  string(keyPEM),
		Fingerprint: fingerprint(parsed.Raw),
		NotBefore:   parsed.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:    parsed.NotAfter.UTC().Format(time.RFC3339),
		Subject:     commonName,
		Names:       all,
	}, nil
}

func mustMarshalKey(key *rsa.PrivateKey) []byte {
	// PKCS#8 instead of PKCS#1: nginx and thus Nginx Proxy Manager accept
	// both, PKCS#8 is the more general format.
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		// Cannot happen for an RSA key.
		panic(err)
	}
	return der
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, 0, len(sum))
	for _, b := range sum {
		parts = append(parts, fmt.Sprintf("%02X", b))
	}
	return strings.Join(parts, ":")
}
