// Package acme keeps the credentials certificate clients use to answer DNS-01
// challenges through the httpreq interface.
//
// An access is not an API key. It has no scopes to choose: it may add and
// remove TXT values at _acme-challenge names inside the zones it lists, and
// nothing else. Sign-ins are checked against a hash of the password; the
// password itself is kept encrypted with the master key so an administrator
// can show it again.
package acme

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
)

// Prefixes make the credentials recognisable in configuration files.
const (
	UsernamePrefix = "acme-"
	SecretPrefix   = "zfac_"
)

var (
	ErrNotFound = errors.New("acme access not found")
	ErrInvalid  = errors.New("acme credentials are not valid")
	ErrRevoked  = errors.New("acme access has been revoked")
	// ErrNotStored marks an access whose password was never kept in
	// encrypted form. A new password fixes that.
	ErrNotStored = errors.New("acme password is not stored")
)

// Access is one credential as listed. The secret never appears here.
type Access struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Username   string   `json:"username"`
	ZoneIDs    []string `json:"zone_ids"`
	CreatedBy  string   `json:"created_by"`
	LastUsedAt string   `json:"last_used_at"`
	Revoked    bool     `json:"revoked"`
	// PasswordStored tells whether the password can be shown again.
	PasswordStored bool   `json:"password_stored"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
}

// Allows reports whether the access lists the zone.
func (a *Access) Allows(zoneID string) bool {
	for _, id := range a.ZoneIDs {
		if id == zoneID {
			return true
		}
	}
	return false
}

type Store struct {
	db      *db.DB
	keyring *crypto.Keyring
}

func NewStore(database *db.DB, keyring *crypto.Keyring) *Store {
	return &Store{db: database, keyring: keyring}
}

func secretContext(id string) string { return "acme:" + id + ":password" }

func newSecret() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return SecretPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

func normaliseZoneIDs(ctx context.Context, zoneIDs []string) ([]string, error) {
	seen := map[string]bool{}
	result := make([]string, 0, len(zoneIDs))
	for _, raw := range zoneIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		result = append(result, id)
	}
	if len(result) == 0 {
		return nil, errors.New(i18n.TC(ctx, "acme.error.zones_empty"))
	}
	sort.Strings(result)
	return result, nil
}

func normaliseName(ctx context.Context, name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New(i18n.TC(ctx, "api_keys.error.name_empty"))
	}
	if len([]rune(name)) > 120 {
		return "", errors.New(i18n.TC(ctx, "acme.error.name_too_long"))
	}
	return name, nil
}

var usernameEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// Create stores a new access and returns its password exactly once.
func (s *Store) Create(ctx context.Context, name, createdBy string, zoneIDs []string) (*Access, string, error) {
	name, err := normaliseName(ctx, name)
	if err != nil {
		return nil, "", err
	}
	zones, err := normaliseZoneIDs(ctx, zoneIDs)
	if err != nil {
		return nil, "", err
	}
	userRaw := make([]byte, 10)
	if _, err := rand.Read(userRaw); err != nil {
		return nil, "", err
	}
	secret, err := newSecret()
	if err != nil {
		return nil, "", err
	}
	now := db.Now()
	item := &Access{
		ID: ids.New(), Name: name, Username: UsernamePrefix + usernameEncoding.EncodeToString(userRaw),
		ZoneIDs: zones, CreatedBy: createdBy, CreatedAt: now, UpdatedAt: now, PasswordStored: true,
	}
	sealed, err := s.keyring.Encrypt([]byte(secret), secretContext(item.ID))
	if err != nil {
		return nil, "", err
	}
	zonesRaw, _ := json.Marshal(zones)
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO acme_access
			(id, name, username, secret_hash, secret_enc, zones_json, created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.ID, item.Name, item.Username, secretHash(secret), sealed, string(zonesRaw), createdBy, now, now)
	if err != nil {
		return nil, "", err
	}
	return item, secret, nil
}

// Update changes the label and the zone list of an active access. The
// credentials stay the same, so the certificate client keeps working.
func (s *Store) Update(ctx context.Context, id, name string, zoneIDs []string) (*Access, error) {
	name, err := normaliseName(ctx, name)
	if err != nil {
		return nil, err
	}
	zones, err := normaliseZoneIDs(ctx, zoneIDs)
	if err != nil {
		return nil, err
	}
	zonesRaw, _ := json.Marshal(zones)
	result, err := s.db.ExecContext(ctx, `
		UPDATE acme_access SET name = ?, zones_json = ?, updated_at = ?
		 WHERE id = ? AND revoked_at IS NULL`,
		name, string(zonesRaw), db.Now(), id)
	if err != nil {
		return nil, err
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return nil, ErrNotFound
	}
	return s.ByID(ctx, id)
}

const accessColumns = `id, name, username, zones_json, created_by,
	COALESCE(last_used_at, ''), CASE WHEN revoked_at IS NULL THEN 0 ELSE 1 END,
	created_at, updated_at, CASE WHEN secret_enc = '' THEN 0 ELSE 1 END`

type scanner interface{ Scan(dest ...any) error }

func scanAccess(row scanner) (*Access, error) {
	var item Access
	var zonesRaw string
	var revoked, stored int
	if err := row.Scan(&item.ID, &item.Name, &item.Username, &zonesRaw, &item.CreatedBy,
		&item.LastUsedAt, &revoked, &item.CreatedAt, &item.UpdatedAt, &stored); err != nil {
		return nil, err
	}
	item.Revoked = revoked != 0
	item.PasswordStored = stored != 0
	if err := json.Unmarshal([]byte(zonesRaw), &item.ZoneIDs); err != nil {
		item.ZoneIDs = nil
	}
	if item.ZoneIDs == nil {
		item.ZoneIDs = []string{}
	}
	return &item, nil
}

func (s *Store) ByID(ctx context.Context, id string) (*Access, error) {
	item, err := scanAccess(s.db.QueryRowContext(ctx,
		"SELECT "+accessColumns+" FROM acme_access WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return item, err
}

// List returns all accesses, newest first, revoked ones included.
func (s *Store) List(ctx context.Context) ([]Access, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+accessColumns+" FROM acme_access ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Access{}
	for rows.Next() {
		item, err := scanAccess(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, *item)
	}
	return result, rows.Err()
}

// Authenticate checks a username and password pair. Unknown names and wrong
// passwords give the same error.
func (s *Store) Authenticate(ctx context.Context, username, password string) (*Access, error) {
	username = strings.TrimSpace(username)
	if !strings.HasPrefix(username, UsernamePrefix) || !strings.HasPrefix(password, SecretPrefix) {
		return nil, ErrInvalid
	}
	var stored string
	var revoked sql.NullString
	err := s.db.QueryRowContext(ctx,
		"SELECT secret_hash, revoked_at FROM acme_access WHERE username = ?", username).
		Scan(&stored, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInvalid
	}
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(stored), []byte(secretHash(password))) != 1 {
		return nil, ErrInvalid
	}
	if revoked.Valid {
		return nil, ErrRevoked
	}
	item, err := scanAccess(s.db.QueryRowContext(ctx,
		"SELECT "+accessColumns+" FROM acme_access WHERE username = ?", username))
	if err != nil {
		return nil, err
	}
	// Recording use is best effort and must not block the challenge.
	_, _ = s.db.ExecContext(ctx, "UPDATE acme_access SET last_used_at = ? WHERE id = ?", db.Now(), item.ID)
	return item, nil
}

// Password decrypts the stored password of an active access.
func (s *Store) Password(ctx context.Context, id string) (string, error) {
	var sealed string
	var revoked sql.NullString
	err := s.db.QueryRowContext(ctx,
		"SELECT secret_enc, revoked_at FROM acme_access WHERE id = ?", id).Scan(&sealed, &revoked)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && revoked.Valid) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if sealed == "" {
		return "", ErrNotStored
	}
	plain, err := s.keyring.Decrypt(sealed, secretContext(id))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// RenewPassword replaces the password of an active access. The old one stops
// working at once.
func (s *Store) RenewPassword(ctx context.Context, id string) (string, error) {
	secret, err := newSecret()
	if err != nil {
		return "", err
	}
	sealed, err := s.keyring.Encrypt([]byte(secret), secretContext(id))
	if err != nil {
		return "", err
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE acme_access SET secret_hash = ?, secret_enc = ?, updated_at = ?
		 WHERE id = ? AND revoked_at IS NULL`,
		secretHash(secret), sealed, db.Now(), id)
	if err != nil {
		return "", err
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return "", ErrNotFound
	}
	return secret, nil
}

// Revoke disables an access and drops its stored password. The row stays so
// the audit trail keeps pointing at it.
func (s *Store) Revoke(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx,
		"UPDATE acme_access SET revoked_at = ?, updated_at = ?, secret_enc = '' WHERE id = ? AND revoked_at IS NULL",
		db.Now(), db.Now(), id)
	if err != nil {
		return err
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return ErrNotFound
	}
	return nil
}

// Counts returns the number of active and revoked accesses.
func (s *Store) Counts(ctx context.Context) (active, revoked int, err error) {
	err = s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(CASE WHEN revoked_at IS NULL THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN revoked_at IS NULL THEN 0 ELSE 1 END), 0)
		  FROM acme_access`).Scan(&active, &revoked)
	return active, revoked, err
}

func secretHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
