// Package integrations issues API tokens for machine access.
//
// Tokens are deliberately not a second login path: they carry a role, they can
// expire, they can be revoked, and every use is visible. A script that renews
// certificates should be able to write a TXT record without being able to
// delete a node.
package integrations

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
	"zoneforge/internal/permissions"
)

var (
	ErrNotFound = errors.New("token not found")
	ErrInvalid  = errors.New("token is not valid")
	ErrExpired  = errors.New("token has expired")
	ErrRevoked  = errors.New("token has been revoked")
)

// Prefix makes tokens recognisable in logs and configuration files, which is
// what lets a leaked one be spotted for what it is.
const Prefix = "zft_"

type Token struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Visible    string `json:"visible"`
	Role       string `json:"role"`
	CreatedBy  string `json:"created_by"`
	ExpiresAt  string `json:"expires_at"`
	LastUsedAt string `json:"last_used_at"`
	Revoked    bool   `json:"revoked"`
	CreatedAt  string `json:"created_at"`
}

type Store struct{ db *db.DB }

func NewStore(database *db.DB) *Store { return &Store{db: database} }

type CreateInput struct {
	Name      string
	Role      string
	CreatedBy string
	// ValidDays of zero means no expiry. Discouraged but sometimes the only
	// workable option for an appliance nobody maintains.
	ValidDays int
}

// Create returns the token exactly once. Only its hash is stored.
func (s *Store) Create(ctx context.Context, in CreateInput) (*Token, string, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, "", errors.New(i18n.TC(ctx, "api_keys.error.name_empty"))
	}
	if !permissions.KnownRole(in.Role) {
		return nil, "", errors.New(i18n.TC(ctx, "integrations.error.unknown_role", i18n.P{"role": in.Role}))
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", fmt.Errorf("no entropy available: %w", err)
	}
	secret := Prefix + base64.RawURLEncoding.EncodeToString(raw)

	token := &Token{
		ID: ids.New(), Name: name, Role: in.Role, CreatedBy: in.CreatedBy,
		Visible:   secret[:len(Prefix)+6] + "…",
		CreatedAt: db.Now(),
	}
	if in.ValidDays > 0 {
		token.ExpiresAt = time.Now().UTC().
			AddDate(0, 0, in.ValidDays).Format("2006-01-02T15:04:05.000Z")
	}

	var expires any
	if token.ExpiresAt != "" {
		expires = token.ExpiresAt
	}

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO integration_tokens (id, name, token_hash, prefix, role,
			created_by, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		token.ID, token.Name, hashToken(secret), token.Visible, token.Role,
		token.CreatedBy, expires, token.CreatedAt); err != nil {
		return nil, "", err
	}

	return token, secret, nil
}

// Authenticate resolves a presented token. Expiry and revocation are checked
// here rather than at issue time, so revoking takes effect immediately.
func (s *Store) Authenticate(ctx context.Context, presented string) (*Token, permissions.Set, error) {
	presented = strings.TrimSpace(presented)
	if !strings.HasPrefix(presented, Prefix) {
		return nil, nil, ErrInvalid
	}

	var token Token
	var expires, lastUsed, revoked sql.NullString

	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, prefix, role, created_by, expires_at, last_used_at,
		       revoked_at, created_at
		  FROM integration_tokens WHERE token_hash = ?`, hashToken(presented)).
		Scan(&token.ID, &token.Name, &token.Visible, &token.Role, &token.CreatedBy,
			&expires, &lastUsed, &revoked, &token.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrInvalid
	}
	if err != nil {
		return nil, nil, err
	}

	if revoked.Valid {
		return nil, nil, ErrRevoked
	}
	if expires.Valid && expires.String < db.Now() {
		return nil, nil, ErrExpired
	}

	// Recording use is best effort: a failing write must not block a valid
	// request, it only costs the "last used" column some accuracy.
	_, _ = s.db.ExecContext(ctx,
		"UPDATE integration_tokens SET last_used_at = ? WHERE id = ?", db.Now(), token.ID)

	if expires.Valid {
		token.ExpiresAt = expires.String
	}
	return &token, permissions.ForRoles(token.Role), nil
}

func (s *Store) List(ctx context.Context) ([]Token, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, prefix, role, created_by,
		       COALESCE(expires_at, ''), COALESCE(last_used_at, ''),
		       CASE WHEN revoked_at IS NULL THEN 0 ELSE 1 END, created_at
		  FROM integration_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := []Token{}
	for rows.Next() {
		var token Token
		var revoked int
		if err := rows.Scan(&token.ID, &token.Name, &token.Visible, &token.Role,
			&token.CreatedBy, &token.ExpiresAt, &token.LastUsedAt, &revoked,
			&token.CreatedAt); err != nil {
			return nil, err
		}
		token.Revoked = revoked != 0
		result = append(result, token)
	}
	return result, rows.Err()
}

// Revoke disables a token without deleting the record, so the audit trail
// keeps pointing at something.
func (s *Store) Revoke(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx,
		"UPDATE integration_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
		db.Now(), id)
	if err != nil {
		return err
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
