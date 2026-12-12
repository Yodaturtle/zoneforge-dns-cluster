package integrations

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
	"zoneforge/internal/permissions"
)

// APIKeyPrefix deliberately differs from both the retired zft_ integration
// tokens and the zff_ instance credentials used by federation.
const APIKeyPrefix = "zfa_"

var (
	ErrAPIKeyNotFound = errors.New("api key not found")
	ErrAPIKeyInvalid  = errors.New("api key is not valid")
	ErrAPIKeyRevoked  = errors.New("api key has been revoked")
)

// APIKeyScopes is the complete public scope vocabulary. User-management and
// settings permissions are intentionally absent: generic automation keys are
// for DNS and operational APIs, not for creating administrators.
var APIKeyScopes = []string{
	permissions.ZoneRead,
	permissions.ZoneWrite,
	permissions.ZoneCreate,
	permissions.ZoneDelete,
	permissions.RecordWrite,
	permissions.DNSSECManage,
	permissions.NodeRead,
	permissions.NodeManage,
	permissions.ClusterRead,
	permissions.ClusterManage,
	permissions.AuditRead,
	permissions.OperationRead,
}

var apiKeyScopeSet = func() map[string]bool {
	result := make(map[string]bool, len(APIKeyScopes))
	for _, scope := range APIKeyScopes {
		result[scope] = true
	}
	return result
}()

type APIKey struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Visible    string   `json:"visible"`
	Scopes     []string `json:"scopes"`
	CreatedBy  string   `json:"created_by"`
	LastUsedAt string   `json:"last_used_at"`
	Revoked    bool     `json:"revoked"`
	CreatedAt  string   `json:"created_at"`
}

type APIKeyStore struct{ db *db.DB }

func NewAPIKeyStore(database *db.DB) *APIKeyStore { return &APIKeyStore{db: database} }

func normaliseAPIKeyScopes(scopes []string) ([]string, error) {
	seen := map[string]bool{}
	result := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		scope := strings.TrimSpace(raw)
		if scope == "" || seen[scope] {
			continue
		}
		if !apiKeyScopeSet[scope] {
			return nil, fmt.Errorf("unknown API scope %q", scope)
		}
		seen[scope] = true
		result = append(result, scope)
	}
	if len(result) == 0 {
		return nil, errors.New("at least one API scope is required")
	}

	// Write and manage scopes imply their corresponding read scope. Keeping
	// the expanded set in the database makes authorization deterministic and
	// the UI transparent about the effective capabilities.
	imply := func(scope string) {
		if !seen[scope] {
			seen[scope] = true
			result = append(result, scope)
		}
	}
	if seen[permissions.ZoneWrite] || seen[permissions.ZoneCreate] || seen[permissions.ZoneDelete] || seen[permissions.RecordWrite] || seen[permissions.DNSSECManage] {
		imply(permissions.ZoneRead)
	}
	if seen[permissions.NodeManage] {
		imply(permissions.NodeRead)
	}
	if seen[permissions.ClusterManage] {
		imply(permissions.ClusterRead)
	}
	sort.Strings(result)
	return result, nil
}

func (s *APIKeyStore) Create(ctx context.Context, name, createdBy string, scopes []string) (*APIKey, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, "", errors.New(i18n.TC(ctx, "api_keys.error.name_empty"))
	}
	effective, err := normaliseAPIKeyScopes(scopes)
	if err != nil {
		return nil, "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", err
	}
	secret := APIKeyPrefix + base64.RawURLEncoding.EncodeToString(raw)
	visible := secret[:len(APIKeyPrefix)+8] + "…"
	scopesRaw, _ := json.Marshal(effective)
	now := db.Now()
	item := &APIKey{
		ID: ids.New(), Name: name, Visible: visible, Scopes: effective,
		CreatedBy: createdBy, CreatedAt: now,
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO api_keys
			(id, name, token_hash, prefix, scopes_json, created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		item.ID, item.Name, apiKeyHash(secret), item.Visible, string(scopesRaw), createdBy, now, now)
	if err != nil {
		return nil, "", err
	}
	return item, secret, nil
}

func (s *APIKeyStore) List(ctx context.Context) ([]APIKey, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, prefix, scopes_json, created_by,
		       COALESCE(last_used_at, ''), CASE WHEN revoked_at IS NULL THEN 0 ELSE 1 END, created_at
		  FROM api_keys ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []APIKey{}
	for rows.Next() {
		var item APIKey
		var scopesRaw string
		var revoked int
		if err := rows.Scan(&item.ID, &item.Name, &item.Visible, &scopesRaw, &item.CreatedBy,
			&item.LastUsedAt, &revoked, &item.CreatedAt); err != nil {
			return nil, err
		}
		item.Revoked = revoked != 0
		_ = json.Unmarshal([]byte(scopesRaw), &item.Scopes)
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *APIKeyStore) Authenticate(ctx context.Context, presented string) (*APIKey, permissions.Set, error) {
	presented = strings.TrimSpace(presented)
	if !strings.HasPrefix(presented, APIKeyPrefix) {
		return nil, nil, ErrAPIKeyInvalid
	}
	var item APIKey
	var scopesRaw string
	var lastUsed, revoked sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, prefix, scopes_json, created_by, last_used_at, revoked_at, created_at
		  FROM api_keys WHERE token_hash = ?`, apiKeyHash(presented)).
		Scan(&item.ID, &item.Name, &item.Visible, &scopesRaw, &item.CreatedBy,
			&lastUsed, &revoked, &item.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrAPIKeyInvalid
	}
	if err != nil {
		return nil, nil, err
	}
	if revoked.Valid {
		return nil, nil, ErrAPIKeyRevoked
	}
	if err := json.Unmarshal([]byte(scopesRaw), &item.Scopes); err != nil {
		return nil, nil, ErrAPIKeyInvalid
	}
	if lastUsed.Valid {
		item.LastUsedAt = lastUsed.String
	}
	set := permissions.Set{}
	for _, scope := range item.Scopes {
		if apiKeyScopeSet[scope] {
			set[scope] = true
		}
	}
	_, _ = s.db.ExecContext(ctx, "UPDATE api_keys SET last_used_at = ?, updated_at = ? WHERE id = ?", db.Now(), db.Now(), item.ID)
	return &item, set, nil
}

func (s *APIKeyStore) Revoke(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx,
		"UPDATE api_keys SET revoked_at = ?, updated_at = ? WHERE id = ? AND revoked_at IS NULL",
		db.Now(), db.Now(), id)
	if err != nil {
		return err
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return ErrAPIKeyNotFound
	}
	return nil
}

func apiKeyHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
