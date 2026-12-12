package certtool

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
)

var (
	ErrNotFound  = i18n.NewError("certificates.error.not_found")
	ErrNameTaken = i18n.NewError("certificates.error.name_taken")
)

// Certificate is a stored certificate.
//
// The private key is not part of this structure: it is decrypted only on
// explicit request, so it cannot end up in a list response by accident.
type Certificate struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Subject     string   `json:"subject"`
	Names       []string `json:"names"`
	Fingerprint string   `json:"fingerprint"`
	NotBefore   string   `json:"not_before"`
	NotAfter    string   `json:"not_after"`
	Certificate string   `json:"certificate"`
	CreatedAt   string   `json:"created_at"`
	CreatedBy   string   `json:"created_by"`
}

// ExpiresInDays reports how long it remains valid. Negative means expired.
func (c *Certificate) ExpiresInDays() int {
	until, err := time.Parse(time.RFC3339, c.NotAfter)
	if err != nil {
		return 0
	}
	return int(time.Until(until).Hours() / 24)
}

// Store keeps certificates.
type Store struct {
	db      *db.DB
	keyring *crypto.Keyring

	// bundle holds all certificates as one PEM document.
	//
	// Zoneforge trusts every stored certificate without it being assigned to
	// a node. Assignment would be a step that decides nothing: these are
	// exactly the certificates the operator created for their own
	// infrastructure.
	//
	// Kept in memory because building a client has no context and a database
	// query per connection would be wasteful.
	bundle atomic.Pointer[string]
}

func NewStore(database *db.DB, keyring *crypto.Keyring) *Store {
	return &Store{db: database, keyring: keyring}
}

// TrustBundle returns all stored certificates as PEM.
func (s *Store) TrustBundle() string {
	if held := s.bundle.Load(); held != nil {
		return *held
	}
	return ""
}

// Refresh reloads the trust bundle. After every change and once at startup.
func (s *Store) Refresh(ctx context.Context) error {
	list, err := s.List(ctx)
	if err != nil {
		return err
	}

	var builder strings.Builder
	for _, record := range list {
		builder.WriteString(strings.TrimSpace(record.Certificate))
		builder.WriteString("\n")
	}

	combined := builder.String()
	s.bundle.Store(&combined)
	return nil
}

func encryptionContext(id string) string {
	// The same construction as for the API keys of the nodes: the ciphertext
	// is bound to its record and cannot be moved to another one.
	return "certificate:" + id
}

// SaveInput describes what is to be stored.
type SaveInput struct {
	Name      string
	Result    *Result
	CreatedBy string
}

// Save stores a generated certificate.
func (s *Store) Save(ctx context.Context, in SaveInput) (*Certificate, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = in.Result.Subject
	}

	id := ids.New()

	ciphertext, err := s.keyring.Encrypt([]byte(in.Result.PrivateKey), encryptionContext(id))
	if err != nil {
		return nil, fmt.Errorf("encrypting private key: %w", err)
	}

	record := &Certificate{
		ID:          id,
		Name:        name,
		Subject:     in.Result.Subject,
		Names:       in.Result.Names,
		Fingerprint: in.Result.Fingerprint,
		NotBefore:   in.Result.NotBefore,
		NotAfter:    in.Result.NotAfter,
		Certificate: in.Result.Certificate,
		CreatedAt:   db.Now(),
		CreatedBy:   in.CreatedBy,
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO certificates (id, name, subject, names, fingerprint,
		                          not_before, not_after, certificate_pem,
		                          key_ciphertext, created_at, created_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		record.ID, record.Name, record.Subject, strings.Join(record.Names, "\n"),
		record.Fingerprint, record.NotBefore, record.NotAfter, record.Certificate,
		ciphertext, record.CreatedAt, record.CreatedBy)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrNameTaken
		}
		return nil, fmt.Errorf("saving certificate: %w", err)
	}

	if err := s.Refresh(ctx); err != nil {
		return nil, err
	}

	return record, nil
}

const columns = `id, name, subject, names, fingerprint, not_before, not_after,
	certificate_pem, created_at, created_by`

func scan(row interface{ Scan(...any) error }) (*Certificate, error) {
	var c Certificate
	var names string

	err := row.Scan(&c.ID, &c.Name, &c.Subject, &names, &c.Fingerprint,
		&c.NotBefore, &c.NotAfter, &c.Certificate, &c.CreatedAt, &c.CreatedBy)
	if err != nil {
		return nil, err
	}

	for _, name := range strings.Split(names, "\n") {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			c.Names = append(c.Names, trimmed)
		}
	}
	return &c, nil
}

// List returns all certificates, those expiring first at the top.
func (s *Store) List(ctx context.Context) ([]*Certificate, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+columns+" FROM certificates ORDER BY not_after")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*Certificate
	for rows.Next() {
		record, err := scan(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, record)
	}
	return result, rows.Err()
}

func (s *Store) ByID(ctx context.Context, id string) (*Certificate, error) {
	record, err := scan(s.db.QueryRowContext(ctx,
		"SELECT "+columns+" FROM certificates WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return record, err
}

// PrivateKey decrypts the key. For download only.
func (s *Store) PrivateKey(ctx context.Context, id string) (string, error) {
	var ciphertext string

	err := s.db.QueryRowContext(ctx,
		"SELECT key_ciphertext FROM certificates WHERE id = ?", id).Scan(&ciphertext)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}

	plaintext, err := s.keyring.Decrypt(ciphertext, encryptionContext(id))
	if err != nil {
		return "", fmt.Errorf("decrypting private key: %w", err)
	}
	return string(plaintext), nil
}

func (s *Store) Delete(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx, "DELETE FROM certificates WHERE id = ?", id)
	if err != nil {
		return err
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}

	return s.Refresh(ctx)
}

// Parse reads a certificate from PEM to check and describe it. Meant for
// operators who store a certificate of their own.
func Parse(ctx context.Context, certificatePEM string) (*Certificate, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(certificatePEM)))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New(i18n.TC(ctx, "certificates.error.not_pem"))
	}

	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.TC(ctx, "certificates.error.unreadable"), err)
	}

	names := append([]string{}, parsed.DNSNames...)
	for _, ip := range parsed.IPAddresses {
		names = append(names, ip.String())
	}

	return &Certificate{
		Subject:     parsed.Subject.CommonName,
		Names:       names,
		Fingerprint: fingerprint(parsed.Raw),
		NotBefore:   parsed.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:    parsed.NotAfter.UTC().Format(time.RFC3339),
		Certificate: certificatePEM,
	}, nil
}
