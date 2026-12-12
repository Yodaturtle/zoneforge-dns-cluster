// Package federation connects autonomous Zoneforge instances without turning
// any of them into a secondary database for another one.
//
// The target instance remains authoritative for its users, permissions and
// PowerDNS resources. A controller only carries an authenticated actor context
// and may cache remote projections for availability.
package federation

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/internal/ids"
	"zoneforge/internal/netguard"
	"zoneforge/internal/users"
)

// maxRemoteResponseBytes limits the response of a connected instance. The
// largest regular case is the record list of a large zone.
const maxRemoteResponseBytes = 32 << 20

const (
	ProtocolVersion = 1
	TokenPrefix     = "zff_"
	MaxHops         = 5

	AccessNone  = ""
	AccessRead  = "read"
	AccessWrite = "write"
	AccessAdmin = "admin"
)

var (
	ErrNotFound     = errors.New("federation object not found")
	ErrInvalidToken = errors.New("invalid federation credential")
	ErrRevoked      = errors.New("federation credential revoked")
	ErrReplay       = errors.New("federation request replay detected")
	ErrSignature    = errors.New("invalid federation request signature")
	ErrLoop         = errors.New("federation loop detected")
	ErrHopLimit     = errors.New("federation hop limit exceeded")
	ErrAccessDenied = errors.New("external identity has no permission")
	ErrPeerMismatch = errors.New("credential is already bound to another instance")
)

var Capabilities = []string{
	"zones.read",
	"zones.write",
	"zone.push",
	"nodes.manage",
	"clusters.manage",
	"offline.queue",
	"identity.propagation",
	"directory.groups",
	"federation.cascade",
	"templates.read",
	"records.rename",
	"records.txt_append",
	"records.txt_value_edit",
	"soa.update",
}

type RemoteError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *RemoteError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("remote %s: %s", e.Code, e.Message)
	}
	return fmt.Sprintf("remote returned HTTP %d: %s", e.StatusCode, e.Message)
}

func IsTemporaryRemoteError(err error) bool {
	var remote *RemoteError
	if errors.As(err, &remote) {
		return remote.StatusCode >= 500 || remote.StatusCode == http.StatusTooManyRequests
	}
	return err != nil
}

func IsConflictRemoteError(err error) bool {
	var remote *RemoteError
	return errors.As(err, &remote) && remote.StatusCode == http.StatusConflict
}

type Service struct {
	db      *db.DB
	keyring *crypto.Keyring
	version string
	client  *http.Client
}

func NewService(database *db.DB, keyring *crypto.Keyring, version string) *Service {
	// A connected instance is contacted only where the guard allows it.
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		DialContext:         netguard.Default.DialContext(dialer),
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	return &Service{
		db: database, keyring: keyring, version: version,
		client: &http.Client{
			Transport: transport,
			Timeout:   15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

type InstanceMeta struct {
	InstanceUUID    string   `json:"instance_uuid"`
	InstanceName    string   `json:"instance_name"`
	Version         string   `json:"version"`
	ProtocolVersion int      `json:"protocol_version"`
	Capabilities    []string `json:"capabilities"`
}

// EnsureInstanceUUID gives every installation a stable identity independent
// from hostnames or display names.
func (s *Service) EnsureInstanceUUID(ctx context.Context) (string, error) {
	var value string
	if err := s.db.QueryRowContext(ctx, "SELECT instance_uuid FROM instance WHERE id = 'default'").Scan(&value); err != nil {
		return "", err
	}
	if strings.TrimSpace(value) != "" {
		return value, nil
	}

	value, err := randomUUID()
	if err != nil {
		return "", err
	}
	result, err := s.db.ExecContext(ctx,
		"UPDATE instance SET instance_uuid = ?, updated_at = ? WHERE id = 'default' AND instance_uuid = ''",
		value, db.Now())
	if err != nil {
		return "", err
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		if err := s.db.QueryRowContext(ctx, "SELECT instance_uuid FROM instance WHERE id = 'default'").Scan(&value); err != nil {
			return "", err
		}
	}
	return value, nil
}

func (s *Service) Meta(ctx context.Context) (InstanceMeta, error) {
	uuid, err := s.EnsureInstanceUUID(ctx)
	if err != nil {
		return InstanceMeta{}, err
	}
	var name string
	if err := s.db.QueryRowContext(ctx, "SELECT name FROM instance WHERE id = 'default'").Scan(&name); err != nil {
		return InstanceMeta{}, err
	}
	return InstanceMeta{
		InstanceUUID: uuid, InstanceName: name, Version: s.version,
		ProtocolVersion: ProtocolVersion, Capabilities: append([]string(nil), Capabilities...),
	}, nil
}

type Credential struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Visible          string `json:"visible"`
	PeerInstanceUUID string `json:"peer_instance_uuid"`
	PeerName         string `json:"peer_name"`
	PeerVersion      string `json:"peer_version"`
	ProtocolVersion  int    `json:"protocol_version"`
	CreatedBy        string `json:"created_by"`
	LastUsedAt       string `json:"last_used_at"`
	Revoked          bool   `json:"revoked"`
	CreatedAt        string `json:"created_at"`
}

func (s *Service) CreateCredential(ctx context.Context, name, createdBy string) (*Credential, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, "", errors.New("credential name must not be empty")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", err
	}
	secret := TokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	now := db.Now()
	item := &Credential{
		ID: ids.New(), Name: name, Visible: secret[:len(TokenPrefix)+8] + "…",
		ProtocolVersion: ProtocolVersion, CreatedBy: createdBy, CreatedAt: now,
	}
	_, err := s.db.ExecContext(ctx, `
        INSERT INTO federation_credentials
            (id, name, token_hash, prefix, protocol_version, created_by, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		item.ID, item.Name, hashToken(secret), item.Visible, ProtocolVersion,
		item.CreatedBy, now, now)
	if err != nil {
		return nil, "", err
	}
	return item, secret, nil
}

func (s *Service) ListCredentials(ctx context.Context) ([]Credential, error) {
	rows, err := s.db.QueryContext(ctx, `
        SELECT id, name, prefix, peer_instance_uuid, peer_name, peer_version,
               protocol_version, created_by, COALESCE(last_used_at, ''),
               CASE WHEN revoked_at IS NULL THEN 0 ELSE 1 END, created_at
          FROM federation_credentials ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := []Credential{}
	for rows.Next() {
		var item Credential
		var revoked int
		if err := rows.Scan(&item.ID, &item.Name, &item.Visible, &item.PeerInstanceUUID,
			&item.PeerName, &item.PeerVersion, &item.ProtocolVersion, &item.CreatedBy,
			&item.LastUsedAt, &revoked, &item.CreatedAt); err != nil {
			return nil, err
		}
		item.Revoked = revoked != 0
		result = append(result, item)
	}
	return result, rows.Err()
}

// RevokeCredential ends an incoming trust relationship. Route provenance is
// deleted first; identities with no remaining route disappear with their
// active permissions, while audit rows are intentionally untouched.
func (s *Service) RevokeCredential(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	result, err := tx.ExecContext(ctx,
		"UPDATE federation_credentials SET revoked_at = ?, updated_at = ? WHERE id = ? AND revoked_at IS NULL",
		db.Now(), db.Now(), id)
	if err != nil {
		return err
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM external_identity_group_members WHERE ingress_credential_id = ?", id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM external_identity_routes WHERE ingress_credential_id = ?", id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM external_group_routes WHERE ingress_credential_id = ?", id); err != nil {
		return err
	}
	if err := cleanupOrphanIdentities(ctx, tx); err != nil {
		return err
	}
	if err := cleanupOrphanGroups(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

type Connection struct {
	ID                   string   `json:"id"`
	DisplayName          string   `json:"display_name"`
	BaseURL              string   `json:"base_url"`
	RemoteInstanceUUID   string   `json:"remote_instance_uuid"`
	RemoteName           string   `json:"remote_name"`
	RemoteVersion        string   `json:"remote_version"`
	ProtocolVersion      int      `json:"protocol_version"`
	Capabilities         []string `json:"capabilities"`
	Status               string   `json:"status"`
	LastSuccessAt        string   `json:"last_success_at"`
	LastError            string   `json:"last_error"`
	AllowCascade         bool     `json:"allow_cascade"`
	CreatedBy            string   `json:"created_by"`
	CreatedAt            string   `json:"created_at"`
	UpdatedAt            string   `json:"updated_at"`
	credentialCiphertext string
}

// SupportsCapability reports whether a peer advertised a protocol capability.
func SupportsCapability(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func connectionContext(id string) string { return "federation:connection:" + id + ":credential" }

func validateBaseURL(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid remote URL: %w", err)
	}
	if parsed.Scheme != "https" {
		return "", errors.New("federation requires an https URL")
	}
	if parsed.Host == "" || parsed.User != nil {
		return "", errors.New("federation URL must contain a host and no embedded credentials")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("federation URL must not contain query parameters or fragments")
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	return strings.TrimRight(parsed.String(), "/"), nil
}

func (s *Service) CreateConnection(ctx context.Context, displayName, baseURL, secret, createdBy string) (*Connection, error) {
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		return nil, errors.New("display name must not be empty")
	}
	if !strings.HasPrefix(strings.TrimSpace(secret), TokenPrefix) {
		return nil, ErrInvalidToken
	}
	validated, err := validateBaseURL(baseURL)
	if err != nil {
		return nil, err
	}

	id := ids.New()
	ciphertext, err := s.keyring.Encrypt([]byte(strings.TrimSpace(secret)), connectionContext(id))
	if err != nil {
		return nil, err
	}
	now := db.Now()
	conn := &Connection{
		ID: id, DisplayName: displayName, BaseURL: validated, Status: "connecting",
		AllowCascade: true, CreatedBy: createdBy, CreatedAt: now, UpdatedAt: now,
		credentialCiphertext: ciphertext,
	}

	remote, err := s.handshake(ctx, conn)
	if err != nil {
		return nil, err
	}
	local, err := s.Meta(ctx)
	if err != nil {
		return nil, err
	}
	if remote.InstanceUUID == local.InstanceUUID {
		return nil, ErrLoop
	}

	conn.RemoteInstanceUUID = remote.InstanceUUID
	conn.RemoteName = remote.InstanceName
	conn.RemoteVersion = remote.Version
	conn.ProtocolVersion = remote.ProtocolVersion
	conn.Capabilities = remote.Capabilities
	conn.Status = "connected"
	conn.LastSuccessAt = now

	capabilities, _ := json.Marshal(conn.Capabilities)
	_, err = s.db.ExecContext(ctx, `
        INSERT INTO federation_connections
            (id, display_name, base_url, credential_ciphertext, remote_instance_uuid,
             remote_name, remote_version, protocol_version, capabilities_json,
             status, last_success_at, last_error, allow_cascade, created_by,
             created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 1, ?, ?, ?)`,
		conn.ID, conn.DisplayName, conn.BaseURL, ciphertext, conn.RemoteInstanceUUID,
		conn.RemoteName, conn.RemoteVersion, conn.ProtocolVersion, string(capabilities),
		conn.Status, conn.LastSuccessAt, conn.CreatedBy, conn.CreatedAt, conn.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (s *Service) ListConnections(ctx context.Context) ([]Connection, error) {
	rows, err := s.db.QueryContext(ctx, `
        SELECT id, display_name, base_url, credential_ciphertext, remote_instance_uuid,
               remote_name, remote_version, protocol_version, capabilities_json,
               status, COALESCE(last_success_at, ''), last_error, allow_cascade,
               created_by, created_at, updated_at
          FROM federation_connections ORDER BY LOWER(display_name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := []Connection{}
	for rows.Next() {
		item, err := scanConnection(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, *item)
	}
	return result, rows.Err()
}

func (s *Service) ConnectionByID(ctx context.Context, id string) (*Connection, error) {
	row := s.db.QueryRowContext(ctx, `
        SELECT id, display_name, base_url, credential_ciphertext, remote_instance_uuid,
               remote_name, remote_version, protocol_version, capabilities_json,
               status, COALESCE(last_success_at, ''), last_error, allow_cascade,
               created_by, created_at, updated_at
          FROM federation_connections WHERE id = ?`, id)
	item, err := scanConnection(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return item, err
}

func (s *Service) ConnectionByRemoteUUID(ctx context.Context, remoteUUID string) (*Connection, error) {
	row := s.db.QueryRowContext(ctx, `
        SELECT id, display_name, base_url, credential_ciphertext, remote_instance_uuid,
               remote_name, remote_version, protocol_version, capabilities_json,
               status, COALESCE(last_success_at, ''), last_error, allow_cascade,
               created_by, created_at, updated_at
          FROM federation_connections WHERE remote_instance_uuid = ?`, remoteUUID)
	item, err := scanConnection(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return item, err
}

type scanner interface{ Scan(...any) error }

func scanConnection(row scanner) (*Connection, error) {
	var item Connection
	var capabilities string
	var cascade int
	err := row.Scan(&item.ID, &item.DisplayName, &item.BaseURL, &item.credentialCiphertext,
		&item.RemoteInstanceUUID, &item.RemoteName, &item.RemoteVersion,
		&item.ProtocolVersion, &capabilities, &item.Status, &item.LastSuccessAt,
		&item.LastError, &cascade, &item.CreatedBy, &item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		return nil, err
	}
	item.AllowCascade = cascade != 0
	_ = json.Unmarshal([]byte(capabilities), &item.Capabilities)
	return &item, nil
}

func (s *Service) SetConnectionCascade(ctx context.Context, id string, allowed bool) error {
	value := 0
	if allowed {
		value = 1
	}
	result, err := s.db.ExecContext(ctx,
		"UPDATE federation_connections SET allow_cascade = ?, updated_at = ? WHERE id = ?",
		value, db.Now(), id)
	if err != nil {
		return err
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteConnection only succeeds after the target confirms the disconnect.
// A timeout is an offline state, not proof that the trust relation ended.
func (s *Service) DeleteConnection(ctx context.Context, id string) error {
	conn, err := s.ConnectionByID(ctx, id)
	if err != nil {
		return err
	}
	var response map[string]any
	if err := s.do(ctx, conn, http.MethodDelete, "/api/federation/v1/link", nil, &response); err != nil {
		// An authentication rejection is an authoritative signal that this
		// credential cannot represent an active trust relationship anymore. In
		// that case the local half can be removed safely even though the target
		// can no longer authenticate the explicit disconnect request.
		var remote *RemoteError
		if !errors.As(err, &remote) || remote.StatusCode != http.StatusUnauthorized {
			s.markConnectionError(ctx, conn.ID, err)
			return fmt.Errorf("remote disconnect was not confirmed: %w", err)
		}
	}
	_, err = s.db.ExecContext(ctx, "DELETE FROM federation_connections WHERE id = ?", id)
	return err
}

func (s *Service) RefreshConnection(ctx context.Context, id string) (*Connection, error) {
	conn, err := s.ConnectionByID(ctx, id)
	if err != nil {
		return nil, err
	}
	meta, err := s.handshake(ctx, conn)
	if err != nil {
		s.markConnectionError(ctx, id, err)
		return nil, err
	}
	if conn.RemoteInstanceUUID != "" && conn.RemoteInstanceUUID != meta.InstanceUUID {
		err := fmt.Errorf("remote instance UUID changed from %s to %s", conn.RemoteInstanceUUID, meta.InstanceUUID)
		s.markConnectionError(ctx, id, err)
		return nil, err
	}
	caps, _ := json.Marshal(meta.Capabilities)
	now := db.Now()
	_, err = s.db.ExecContext(ctx, `
        UPDATE federation_connections
           SET remote_instance_uuid = ?, remote_name = ?, remote_version = ?,
               protocol_version = ?, capabilities_json = ?, status = 'connected',
               last_success_at = ?, last_error = '', updated_at = ?
         WHERE id = ?`, meta.InstanceUUID, meta.InstanceName, meta.Version,
		meta.ProtocolVersion, string(caps), now, now, id)
	if err != nil {
		return nil, err
	}
	return s.ConnectionByID(ctx, id)
}

func (s *Service) markConnectionError(ctx context.Context, id string, err error) {
	status := "offline"
	var remote *RemoteError
	if errors.As(err, &remote) && remote.StatusCode == http.StatusUnauthorized {
		status = "invalid"
	}
	_, _ = s.db.ExecContext(ctx,
		"UPDATE federation_connections SET status = ?, last_error = ?, updated_at = ? WHERE id = ?",
		status, truncate(err.Error(), 500), db.Now(), id)
	_, _ = s.db.ExecContext(ctx, "UPDATE remote_resource_cache SET stale = 1 WHERE connection_id = ?", id)
}

func (s *Service) markConnectionSuccess(ctx context.Context, id string) {
	now := db.Now()
	_, _ = s.db.ExecContext(ctx,
		"UPDATE federation_connections SET status = 'connected', last_success_at = ?, last_error = '', updated_at = ? WHERE id = ?",
		now, now, id)
}

func (s *Service) handshake(ctx context.Context, conn *Connection) (InstanceMeta, error) {
	local, err := s.Meta(ctx)
	if err != nil {
		return InstanceMeta{}, err
	}
	var remote InstanceMeta
	if err := s.do(ctx, conn, http.MethodPost, "/api/federation/v1/handshake", local, &remote); err != nil {
		return InstanceMeta{}, err
	}
	if remote.ProtocolVersion != ProtocolVersion {
		return InstanceMeta{}, fmt.Errorf("unsupported federation protocol %d", remote.ProtocolVersion)
	}
	if strings.TrimSpace(remote.InstanceUUID) == "" {
		return InstanceMeta{}, errors.New("remote instance did not provide an instance UUID")
	}
	return remote, nil
}

type Actor struct {
	OriginInstanceUUID string   `json:"origin_instance_uuid"`
	OriginUserID       string   `json:"origin_user_id"`
	Username           string   `json:"username"`
	DisplayName        string   `json:"display_name"`
	Path               []string `json:"path"`
	RequestID          string   `json:"request_id"`
	StepUp             bool     `json:"step_up"`
	StepUpAt           string   `json:"step_up_at,omitempty"`
	StepUpNonce        string   `json:"step_up_nonce,omitempty"`
}

func (a Actor) NextHop(localUUID string) (Actor, error) {
	for _, hop := range a.Path {
		if hop == localUUID {
			return Actor{}, ErrLoop
		}
	}
	if len(a.Path) >= MaxHops {
		return Actor{}, ErrHopLimit
	}
	a.Path = append(append([]string(nil), a.Path...), localUUID)
	return a, nil
}

func (s *Service) ActorForLocalUser(ctx context.Context, user *users.User, requestID string, steppedUp bool) (Actor, error) {
	meta, err := s.Meta(ctx)
	if err != nil {
		return Actor{}, err
	}
	if user == nil {
		return Actor{}, errors.New("missing local user")
	}
	actor := Actor{
		OriginInstanceUUID: meta.InstanceUUID,
		OriginUserID:       user.ID,
		Username:           user.Username,
		DisplayName:        user.DisplayName,
		Path:               []string{meta.InstanceUUID},
		RequestID:          requestID,
		StepUp:             steppedUp,
	}
	if steppedUp {
		actor.StepUpAt = db.Now()
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err == nil {
			actor.StepUpNonce = base64.RawURLEncoding.EncodeToString(nonce)
		}
	}
	return actor, nil
}

type GroupRef struct {
	OriginInstanceUUID string `json:"origin_instance_uuid"`
	OriginGroupID      string `json:"origin_group_id"`
}

type IdentityClaim struct {
	OriginInstanceUUID string     `json:"origin_instance_uuid"`
	OriginUserID       string     `json:"origin_user_id"`
	Username           string     `json:"username"`
	DisplayName        string     `json:"display_name"`
	Email              string     `json:"email,omitempty"`
	Active             bool       `json:"active"`
	Path               []string   `json:"path"`
	Groups             []GroupRef `json:"groups,omitempty"`
}

type GroupClaim struct {
	OriginInstanceUUID string   `json:"origin_instance_uuid"`
	OriginGroupID      string   `json:"origin_group_id"`
	Name               string   `json:"name"`
	Description        string   `json:"description,omitempty"`
	Active             bool     `json:"active"`
	Path               []string `json:"path"`
}

type IdentitySyncRequest struct {
	Identities []IdentityClaim `json:"identities"`
	Groups     []GroupClaim    `json:"groups,omitempty"`
}

func (s *Service) localGroupRefs(ctx context.Context, userID, instanceUUID string) ([]GroupRef, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT g.id FROM group_members m
		JOIN groups g ON g.id = m.group_id
		WHERE m.user_id = ? ORDER BY LOWER(g.name)`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	refs := []GroupRef{}
	for rows.Next() {
		var groupID string
		if err := rows.Scan(&groupID); err != nil {
			return nil, err
		}
		refs = append(refs, GroupRef{OriginInstanceUUID: instanceUUID, OriginGroupID: groupID})
	}
	return refs, rows.Err()
}

func (s *Service) externalGroupRefs(ctx context.Context, identityID string) ([]GroupRef, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT g.origin_instance_uuid, g.origin_group_id
		FROM external_identity_group_members m
		JOIN external_groups g ON g.id = m.group_id
		WHERE m.identity_id = ? AND g.active = 1
		ORDER BY g.origin_instance_uuid, g.origin_group_id`, identityID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	refs := []GroupRef{}
	for rows.Next() {
		var ref GroupRef
		if err := rows.Scan(&ref.OriginInstanceUUID, &ref.OriginGroupID); err != nil {
			return nil, err
		}
		refs = append(refs, ref)
	}
	return refs, rows.Err()
}

func (s *Service) BuildIdentityClaims(ctx context.Context, locals []*users.User, conn *Connection) ([]IdentityClaim, error) {
	meta, err := s.Meta(ctx)
	if err != nil {
		return nil, err
	}
	claims := make([]IdentityClaim, 0, len(locals))
	for _, user := range locals {
		groups, err := s.localGroupRefs(ctx, user.ID, meta.InstanceUUID)
		if err != nil {
			return nil, err
		}
		claims = append(claims, IdentityClaim{
			OriginInstanceUUID: meta.InstanceUUID, OriginUserID: user.ID,
			Username: user.Username, DisplayName: user.DisplayName, Email: user.Email,
			Active: user.Active(), Path: []string{meta.InstanceUUID}, Groups: groups,
		})
	}
	if !conn.AllowCascade {
		return claims, nil
	}

	rows, err := s.db.QueryContext(ctx, `
        SELECT e.id, e.origin_instance_uuid, e.origin_user_id, e.username, e.display_name,
               e.email, e.active, r.path_json
          FROM external_identities e
          JOIN external_identity_routes r ON r.identity_id = e.id
         ORDER BY e.origin_instance_uuid, e.origin_user_id, LENGTH(r.path_json)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	seen := map[string]bool{}
	for rows.Next() {
		var identityID string
		var claim IdentityClaim
		var active int
		var pathRaw string
		if err := rows.Scan(&identityID, &claim.OriginInstanceUUID, &claim.OriginUserID, &claim.Username,
			&claim.DisplayName, &claim.Email, &active, &pathRaw); err != nil {
			return nil, err
		}
		key := claim.OriginInstanceUUID + "\x00" + claim.OriginUserID
		if seen[key] {
			continue
		}
		claim.Active = active != 0
		if err := json.Unmarshal([]byte(pathRaw), &claim.Path); err != nil {
			continue
		}
		if contains(claim.Path, conn.RemoteInstanceUUID) || claim.OriginInstanceUUID == conn.RemoteInstanceUUID || contains(claim.Path, meta.InstanceUUID) || len(claim.Path) >= MaxHops {
			continue
		}
		claim.Path = append(claim.Path, meta.InstanceUUID)
		claim.Groups, err = s.externalGroupRefs(ctx, identityID)
		if err != nil {
			return nil, err
		}
		seen[key] = true
		claims = append(claims, claim)
	}
	return claims, rows.Err()
}

func (s *Service) BuildGroupClaims(ctx context.Context, conn *Connection) ([]GroupClaim, error) {
	meta, err := s.Meta(ctx)
	if err != nil {
		return nil, err
	}
	claims := []GroupClaim{}
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, description FROM groups ORDER BY LOWER(name)`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var claim GroupClaim
		if err := rows.Scan(&claim.OriginGroupID, &claim.Name, &claim.Description); err != nil {
			rows.Close()
			return nil, err
		}
		claim.OriginInstanceUUID = meta.InstanceUUID
		claim.Active = true
		claim.Path = []string{meta.InstanceUUID}
		claims = append(claims, claim)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if !conn.AllowCascade {
		return claims, nil
	}

	rows, err = s.db.QueryContext(ctx, `
		SELECT g.origin_instance_uuid, g.origin_group_id, g.name, g.description, g.active, r.path_json
		FROM external_groups g
		JOIN external_group_routes r ON r.group_id = g.id
		ORDER BY g.origin_instance_uuid, g.origin_group_id, LENGTH(r.path_json)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var claim GroupClaim
		var active int
		var pathRaw string
		if err := rows.Scan(&claim.OriginInstanceUUID, &claim.OriginGroupID, &claim.Name, &claim.Description, &active, &pathRaw); err != nil {
			return nil, err
		}
		key := claim.OriginInstanceUUID + "\x00" + claim.OriginGroupID
		if seen[key] {
			continue
		}
		claim.Active = active != 0
		if err := json.Unmarshal([]byte(pathRaw), &claim.Path); err != nil {
			continue
		}
		if contains(claim.Path, conn.RemoteInstanceUUID) || claim.OriginInstanceUUID == conn.RemoteInstanceUUID || contains(claim.Path, meta.InstanceUUID) || len(claim.Path) >= MaxHops {
			continue
		}
		claim.Path = append(claim.Path, meta.InstanceUUID)
		seen[key] = true
		claims = append(claims, claim)
	}
	return claims, rows.Err()
}

func (s *Service) PushIdentities(ctx context.Context, connID string, locals []*users.User) error {
	conn, err := s.ConnectionByID(ctx, connID)
	if err != nil {
		return err
	}
	identities, err := s.BuildIdentityClaims(ctx, locals, conn)
	if err != nil {
		return err
	}
	groups, err := s.BuildGroupClaims(ctx, conn)
	if err != nil {
		return err
	}
	var response map[string]any
	err = s.do(ctx, conn, http.MethodPut, "/api/federation/v1/identities", IdentitySyncRequest{Identities: identities, Groups: groups}, &response)
	if err != nil {
		s.markConnectionError(ctx, conn.ID, err)
		return err
	}
	s.markConnectionSuccess(ctx, conn.ID)
	return nil
}

func (s *Service) PushIdentitiesAll(ctx context.Context, locals []*users.User) map[string]error {
	connections, err := s.ListConnections(ctx)
	if err != nil {
		return map[string]error{"*": err}
	}
	failures := map[string]error{}
	for i := range connections {
		if err := s.PushIdentities(ctx, connections[i].ID, locals); err != nil {
			failures[connections[i].ID] = err
		}
	}
	return failures
}

func validateSyncPath(local InstanceMeta, peerUUID, originUUID string, path []string) error {
	if strings.TrimSpace(originUUID) == "" {
		return errors.New("origin instance is required")
	}
	if len(path) == 0 || len(path) > MaxHops {
		return ErrHopLimit
	}
	if path[len(path)-1] != peerUUID {
		return errors.New("identity path does not end at the authenticated peer")
	}
	if contains(path, local.InstanceUUID) || originUUID == local.InstanceUUID || duplicate(path) {
		return ErrLoop
	}
	return nil
}

func (s *Service) ApplyIdentitySync(ctx context.Context, credentialID string, req IdentitySyncRequest) error {
	local, err := s.Meta(ctx)
	if err != nil {
		return err
	}
	credential, err := s.credentialByID(ctx, credentialID)
	if err != nil {
		return err
	}
	marker := ids.New()
	now := db.Now()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for _, claim := range req.Groups {
		if strings.TrimSpace(claim.OriginGroupID) == "" {
			return errors.New("group origin and group ID are required")
		}
		if err := validateSyncPath(local, credential.PeerInstanceUUID, claim.OriginInstanceUUID, claim.Path); err != nil {
			return err
		}
		var groupID string
		err := tx.QueryRowContext(ctx, `SELECT id FROM external_groups WHERE origin_instance_uuid = ? AND origin_group_id = ?`, claim.OriginInstanceUUID, claim.OriginGroupID).Scan(&groupID)
		if errors.Is(err, sql.ErrNoRows) {
			groupID = ids.New()
			_, err = tx.ExecContext(ctx, `
				INSERT INTO external_groups
				(id, origin_instance_uuid, origin_group_id, name, description, active, global_access, last_sync_at, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, ?)`, groupID, claim.OriginInstanceUUID, claim.OriginGroupID,
				strings.TrimSpace(claim.Name), strings.TrimSpace(claim.Description), boolInt(claim.Active), now, now, now)
		} else if err == nil {
			_, err = tx.ExecContext(ctx, `UPDATE external_groups SET name = ?, description = ?, active = ?, last_sync_at = ?, updated_at = ? WHERE id = ?`,
				strings.TrimSpace(claim.Name), strings.TrimSpace(claim.Description), boolInt(claim.Active), now, now, groupID)
		}
		if err != nil {
			return err
		}
		pathRaw, _ := json.Marshal(claim.Path)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO external_group_routes (group_id, ingress_credential_id, path_json, sync_marker, last_sync_at)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(group_id, ingress_credential_id) DO UPDATE SET path_json = excluded.path_json, sync_marker = excluded.sync_marker, last_sync_at = excluded.last_sync_at`,
			groupID, credentialID, string(pathRaw), marker, now); err != nil {
			return err
		}
	}

	for _, claim := range req.Identities {
		if strings.TrimSpace(claim.OriginInstanceUUID) == "" || strings.TrimSpace(claim.OriginUserID) == "" {
			return errors.New("identity origin and user ID are required")
		}
		if err := validateSyncPath(local, credential.PeerInstanceUUID, claim.OriginInstanceUUID, claim.Path); err != nil {
			return err
		}
		var identityID string
		err := tx.QueryRowContext(ctx, `SELECT id FROM external_identities WHERE origin_instance_uuid = ? AND origin_user_id = ?`, claim.OriginInstanceUUID, claim.OriginUserID).Scan(&identityID)
		if errors.Is(err, sql.ErrNoRows) {
			identityID = ids.New()
			_, err = tx.ExecContext(ctx, `
				INSERT INTO external_identities
				(id, origin_instance_uuid, origin_user_id, username, display_name, email, active, global_access, last_sync_at, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?)`, identityID, claim.OriginInstanceUUID, claim.OriginUserID,
				strings.TrimSpace(claim.Username), strings.TrimSpace(claim.DisplayName), strings.TrimSpace(claim.Email), boolInt(claim.Active), now, now, now)
		} else if err == nil {
			_, err = tx.ExecContext(ctx, `UPDATE external_identities SET username = ?, display_name = ?, email = ?, active = ?, last_sync_at = ?, updated_at = ? WHERE id = ?`,
				strings.TrimSpace(claim.Username), strings.TrimSpace(claim.DisplayName), strings.TrimSpace(claim.Email), boolInt(claim.Active), now, now, identityID)
		}
		if err != nil {
			return err
		}
		pathRaw, _ := json.Marshal(claim.Path)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO external_identity_routes (identity_id, ingress_credential_id, path_json, sync_marker, last_sync_at)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(identity_id, ingress_credential_id) DO UPDATE SET path_json = excluded.path_json, sync_marker = excluded.sync_marker, last_sync_at = excluded.last_sync_at`,
			identityID, credentialID, string(pathRaw), marker, now); err != nil {
			return err
		}

		for _, groupRef := range claim.Groups {
			var groupID string
			if err := tx.QueryRowContext(ctx, `SELECT id FROM external_groups WHERE origin_instance_uuid = ? AND origin_group_id = ?`, groupRef.OriginInstanceUUID, groupRef.OriginGroupID).Scan(&groupID); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					continue
				}
				return err
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO external_identity_group_members (identity_id, group_id, ingress_credential_id, sync_marker, last_sync_at)
				VALUES (?, ?, ?, ?, ?)
				ON CONFLICT(identity_id, group_id, ingress_credential_id) DO UPDATE SET sync_marker = excluded.sync_marker, last_sync_at = excluded.last_sync_at`,
				identityID, groupID, credentialID, marker, now); err != nil {
				return err
			}
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM external_identity_group_members WHERE ingress_credential_id = ? AND sync_marker <> ?`, credentialID, marker); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM external_identity_routes WHERE ingress_credential_id = ? AND sync_marker <> ?`, credentialID, marker); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM external_group_routes WHERE ingress_credential_id = ? AND sync_marker <> ?`, credentialID, marker); err != nil {
		return err
	}
	if err := cleanupOrphanIdentities(ctx, tx); err != nil {
		return err
	}
	if err := cleanupOrphanGroups(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

type ExternalIdentity struct {
	ID                   string              `json:"id"`
	OriginInstanceUUID   string              `json:"origin_instance_uuid"`
	OriginUserID         string              `json:"origin_user_id"`
	Username             string              `json:"username"`
	DisplayName          string              `json:"display_name"`
	Email                string              `json:"email"`
	Active               bool                `json:"active"`
	GlobalAccess         string              `json:"global_access"`
	LastSyncAt           string              `json:"last_sync_at"`
	Routes               []IdentityRoute     `json:"routes"`
	ZoneAccess           map[string]string   `json:"zone_access"`
	GroupIDs             []string            `json:"group_ids"`
	GroupIDsByCredential map[string][]string `json:"group_ids_by_credential"`
}

type IdentityRoute struct {
	CredentialID   string   `json:"credential_id"`
	CredentialName string   `json:"credential_name"`
	PeerName       string   `json:"peer_name"`
	Path           []string `json:"path"`
	LastSyncAt     string   `json:"last_sync_at"`
}

func (s *Service) ListExternalIdentities(ctx context.Context) ([]ExternalIdentity, error) {
	rows, err := s.db.QueryContext(ctx, `
        SELECT id, origin_instance_uuid, origin_user_id, username, display_name,
               email, active, global_access, last_sync_at
          FROM external_identities ORDER BY LOWER(display_name), LOWER(username)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []ExternalIdentity{}
	for rows.Next() {
		var item ExternalIdentity
		var active int
		if err := rows.Scan(&item.ID, &item.OriginInstanceUUID, &item.OriginUserID,
			&item.Username, &item.DisplayName, &item.Email, &active,
			&item.GlobalAccess, &item.LastSyncAt); err != nil {
			return nil, err
		}
		item.Active = active != 0
		item.ZoneAccess = map[string]string{}
		item.GroupIDsByCredential = map[string][]string{}
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range result {
		routeRows, err := s.db.QueryContext(ctx, `
            SELECT r.ingress_credential_id, c.name, c.peer_name, r.path_json, r.last_sync_at
              FROM external_identity_routes r
              JOIN federation_credentials c ON c.id = r.ingress_credential_id
             WHERE r.identity_id = ? ORDER BY r.last_sync_at DESC`, result[i].ID)
		if err != nil {
			return nil, err
		}
		for routeRows.Next() {
			var route IdentityRoute
			var raw string
			if err := routeRows.Scan(&route.CredentialID, &route.CredentialName,
				&route.PeerName, &raw, &route.LastSyncAt); err != nil {
				routeRows.Close()
				return nil, err
			}
			_ = json.Unmarshal([]byte(raw), &route.Path)
			result[i].Routes = append(result[i].Routes, route)
		}
		routeRows.Close()

		accessRows, err := s.db.QueryContext(ctx,
			"SELECT zone_id, access FROM external_zone_access WHERE identity_id = ?", result[i].ID)
		if err != nil {
			return nil, err
		}
		for accessRows.Next() {
			var zoneID, access string
			if err := accessRows.Scan(&zoneID, &access); err != nil {
				accessRows.Close()
				return nil, err
			}
			result[i].ZoneAccess[zoneID] = access
		}
		accessRows.Close()

		groupRows, err := s.db.QueryContext(ctx, `
			SELECT DISTINCT g.id, m.ingress_credential_id
			FROM external_identity_group_members m
			JOIN external_groups g ON g.id = m.group_id
			WHERE m.identity_id = ? AND g.active = 1
			ORDER BY g.id, m.ingress_credential_id`, result[i].ID)
		if err != nil {
			return nil, err
		}
		seenGroups := map[string]bool{}
		for groupRows.Next() {
			var groupID, credentialID string
			if err := groupRows.Scan(&groupID, &credentialID); err != nil {
				groupRows.Close()
				return nil, err
			}
			if !seenGroups[groupID] {
				result[i].GroupIDs = append(result[i].GroupIDs, groupID)
				seenGroups[groupID] = true
			}
			result[i].GroupIDsByCredential[credentialID] = append(result[i].GroupIDsByCredential[credentialID], groupID)
		}
		groupRows.Close()
	}
	return result, nil
}

type ExternalGroup struct {
	ID                            string              `json:"id"`
	OriginInstanceUUID            string              `json:"origin_instance_uuid"`
	OriginGroupID                 string              `json:"origin_group_id"`
	Name                          string              `json:"name"`
	Description                   string              `json:"description"`
	Active                        bool                `json:"active"`
	GlobalAccess                  string              `json:"global_access"`
	LastSyncAt                    string              `json:"last_sync_at"`
	Routes                        []IdentityRoute     `json:"routes"`
	ZoneAccess                    map[string]string   `json:"zone_access"`
	MemberIdentityIDs             []string            `json:"member_identity_ids"`
	MemberIdentityIDsByCredential map[string][]string `json:"member_identity_ids_by_credential"`
}

func (s *Service) ListExternalGroups(ctx context.Context) ([]ExternalGroup, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, origin_instance_uuid, origin_group_id, name, description, active, global_access, last_sync_at
		FROM external_groups ORDER BY LOWER(name), origin_instance_uuid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []ExternalGroup{}
	for rows.Next() {
		var item ExternalGroup
		var active int
		if err := rows.Scan(&item.ID, &item.OriginInstanceUUID, &item.OriginGroupID, &item.Name, &item.Description, &active, &item.GlobalAccess, &item.LastSyncAt); err != nil {
			return nil, err
		}
		item.Active = active != 0
		item.ZoneAccess = map[string]string{}
		item.MemberIdentityIDsByCredential = map[string][]string{}
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range result {
		routeRows, err := s.db.QueryContext(ctx, `
			SELECT r.ingress_credential_id, c.name, c.peer_name, r.path_json, r.last_sync_at
			FROM external_group_routes r JOIN federation_credentials c ON c.id = r.ingress_credential_id
			WHERE r.group_id = ? ORDER BY r.last_sync_at DESC`, result[i].ID)
		if err != nil {
			return nil, err
		}
		for routeRows.Next() {
			var route IdentityRoute
			var raw string
			if err := routeRows.Scan(&route.CredentialID, &route.CredentialName, &route.PeerName, &raw, &route.LastSyncAt); err != nil {
				routeRows.Close()
				return nil, err
			}
			_ = json.Unmarshal([]byte(raw), &route.Path)
			result[i].Routes = append(result[i].Routes, route)
		}
		routeRows.Close()
		accessRows, err := s.db.QueryContext(ctx, `SELECT zone_id, access FROM external_group_zone_access WHERE group_id = ?`, result[i].ID)
		if err != nil {
			return nil, err
		}
		for accessRows.Next() {
			var zoneID, access string
			if err := accessRows.Scan(&zoneID, &access); err != nil {
				accessRows.Close()
				return nil, err
			}
			result[i].ZoneAccess[zoneID] = access
		}
		accessRows.Close()
		memberRows, err := s.db.QueryContext(ctx, `SELECT DISTINCT identity_id, ingress_credential_id FROM external_identity_group_members WHERE group_id = ? ORDER BY identity_id, ingress_credential_id`, result[i].ID)
		if err != nil {
			return nil, err
		}
		seenMembers := map[string]bool{}
		for memberRows.Next() {
			var identityID, credentialID string
			if err := memberRows.Scan(&identityID, &credentialID); err != nil {
				memberRows.Close()
				return nil, err
			}
			if !seenMembers[identityID] {
				result[i].MemberIdentityIDs = append(result[i].MemberIdentityIDs, identityID)
				seenMembers[identityID] = true
			}
			result[i].MemberIdentityIDsByCredential[credentialID] = append(result[i].MemberIdentityIDsByCredential[credentialID], identityID)
		}
		memberRows.Close()
	}
	return result, nil
}

func validAccess(access string, allowAdmin bool) bool {
	switch access {
	case AccessNone, AccessRead, AccessWrite:
		return true
	case AccessAdmin:
		return allowAdmin
	}
	return false
}

func (s *Service) SetExternalGlobalAccess(ctx context.Context, identityID, access string) error {
	access = strings.ToLower(strings.TrimSpace(access))
	if !validAccess(access, true) {
		return errors.New("invalid federation access level")
	}
	result, err := s.db.ExecContext(ctx,
		"UPDATE external_identities SET global_access = ?, updated_at = ? WHERE id = ?",
		access, db.Now(), identityID)
	if err != nil {
		return err
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Service) SetExternalZoneAccess(ctx context.Context, identityID, zoneID, access string) error {
	access = strings.ToLower(strings.TrimSpace(access))
	if !validAccess(access, false) {
		return errors.New("invalid zone access level")
	}
	if access == AccessNone {
		_, err := s.db.ExecContext(ctx,
			"DELETE FROM external_zone_access WHERE identity_id = ? AND zone_id = ?", identityID, zoneID)
		return err
	}
	now := db.Now()
	_, err := s.db.ExecContext(ctx, `
        INSERT INTO external_zone_access (identity_id, zone_id, access, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(identity_id, zone_id) DO UPDATE SET access = excluded.access, updated_at = excluded.updated_at`,
		identityID, zoneID, access, now, now)
	return err
}

func (s *Service) SetExternalGroupGlobalAccess(ctx context.Context, groupID, access string) error {
	access = strings.ToLower(strings.TrimSpace(access))
	if !validAccess(access, true) {
		return errors.New("invalid federation access level")
	}
	result, err := s.db.ExecContext(ctx, "UPDATE external_groups SET global_access = ?, updated_at = ? WHERE id = ?", access, db.Now(), groupID)
	if err != nil {
		return err
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Service) SetExternalGroupZoneAccess(ctx context.Context, groupID, zoneID, access string) error {
	access = strings.ToLower(strings.TrimSpace(access))
	if !validAccess(access, false) {
		return errors.New("invalid zone access level")
	}
	if access == AccessNone {
		_, err := s.db.ExecContext(ctx, "DELETE FROM external_group_zone_access WHERE group_id = ? AND zone_id = ?", groupID, zoneID)
		return err
	}
	now := db.Now()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO external_group_zone_access (group_id, zone_id, access, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(group_id, zone_id) DO UPDATE SET access = excluded.access, updated_at = excluded.updated_at`,
		groupID, zoneID, access, now, now)
	return err
}

func (s *Service) Authorize(ctx context.Context, credentialID string, actor Actor, zoneID string, needed string) (*ExternalIdentity, error) {
	var identity ExternalIdentity
	var active int
	err := s.db.QueryRowContext(ctx, `
        SELECT e.id, e.origin_instance_uuid, e.origin_user_id, e.username,
               e.display_name, e.email, e.active, e.global_access, e.last_sync_at
          FROM external_identities e
          JOIN external_identity_routes r ON r.identity_id = e.id
         WHERE e.origin_instance_uuid = ? AND e.origin_user_id = ?
           AND r.ingress_credential_id = ? AND r.path_json = ?`,
		actor.OriginInstanceUUID, actor.OriginUserID, credentialID, mustJSON(actor.Path)).
		Scan(&identity.ID, &identity.OriginInstanceUUID, &identity.OriginUserID,
			&identity.Username, &identity.DisplayName, &identity.Email, &active,
			&identity.GlobalAccess, &identity.LastSyncAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAccessDenied
	}
	if err != nil {
		return nil, err
	}
	identity.Active = active != 0
	if !identity.Active {
		return nil, ErrAccessDenied
	}

	global := identity.GlobalAccess
	var groupGlobal string
	groupRows, groupErr := s.db.QueryContext(ctx, `
		SELECT DISTINCT g.global_access
		FROM external_identity_group_members m
		JOIN external_groups g ON g.id = m.group_id
		WHERE m.identity_id = ? AND m.ingress_credential_id = ? AND g.active = 1`, identity.ID, credentialID)
	if groupErr != nil {
		return nil, groupErr
	}
	for groupRows.Next() {
		var candidate string
		if err := groupRows.Scan(&candidate); err != nil {
			groupRows.Close()
			return nil, err
		}
		if accessRank(candidate) > accessRank(groupGlobal) {
			groupGlobal = candidate
		}
	}
	groupRows.Close()
	if accessRank(groupGlobal) > accessRank(global) {
		global = groupGlobal
	}
	switch needed {
	case AccessRead:
		if global == AccessRead || global == AccessWrite || global == AccessAdmin {
			return &identity, nil
		}
	case AccessWrite:
		if global == AccessWrite || global == AccessAdmin {
			return &identity, nil
		}
	case AccessAdmin:
		if global == AccessAdmin {
			return &identity, nil
		}
	}
	if zoneID == "" {
		return nil, ErrAccessDenied
	}

	access := AccessNone
	var direct string
	err = s.db.QueryRowContext(ctx, "SELECT access FROM external_zone_access WHERE identity_id = ? AND zone_id = ?", identity.ID, zoneID).Scan(&direct)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		access = direct
	}
	groupRows, err = s.db.QueryContext(ctx, `
		SELECT DISTINCT a.access
		FROM external_identity_group_members m
		JOIN external_groups g ON g.id = m.group_id AND g.active = 1
		JOIN external_group_zone_access a ON a.group_id = g.id
		WHERE m.identity_id = ? AND m.ingress_credential_id = ? AND a.zone_id = ?`, identity.ID, credentialID, zoneID)
	if err != nil {
		return nil, err
	}
	for groupRows.Next() {
		var candidate string
		if err := groupRows.Scan(&candidate); err != nil {
			groupRows.Close()
			return nil, err
		}
		if accessRank(candidate) > accessRank(access) {
			access = candidate
		}
	}
	groupRows.Close()
	if needed == AccessRead && (access == AccessRead || access == AccessWrite) {
		return &identity, nil
	}
	if needed == AccessWrite && access == AccessWrite {
		return &identity, nil
	}
	return nil, ErrAccessDenied
}

func cleanupOrphanIdentities(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
        DELETE FROM external_identities
         WHERE NOT EXISTS (
             SELECT 1 FROM external_identity_routes r WHERE r.identity_id = external_identities.id
         )`)
	return err
}

func cleanupOrphanGroups(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
		DELETE FROM external_groups
		 WHERE NOT EXISTS (
		     SELECT 1 FROM external_group_routes r WHERE r.group_id = external_groups.id
		 )`)
	return err
}

func (s *Service) credentialByID(ctx context.Context, id string) (*Credential, error) {
	var item Credential
	var revoked int
	err := s.db.QueryRowContext(ctx, `
        SELECT id, name, prefix, peer_instance_uuid, peer_name, peer_version,
               protocol_version, created_by, COALESCE(last_used_at, ''),
               CASE WHEN revoked_at IS NULL THEN 0 ELSE 1 END, created_at
          FROM federation_credentials WHERE id = ?`, id).
		Scan(&item.ID, &item.Name, &item.Visible, &item.PeerInstanceUUID,
			&item.PeerName, &item.PeerVersion, &item.ProtocolVersion,
			&item.CreatedBy, &item.LastUsedAt, &revoked, &item.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	item.Revoked = revoked != 0
	return &item, nil
}

func (s *Service) BindPeer(ctx context.Context, credentialID string, peer InstanceMeta) error {
	credential, err := s.credentialByID(ctx, credentialID)
	if err != nil {
		return err
	}
	if credential.Revoked {
		return ErrRevoked
	}
	if credential.PeerInstanceUUID != "" && credential.PeerInstanceUUID != peer.InstanceUUID {
		return ErrPeerMismatch
	}
	_, err = s.db.ExecContext(ctx, `
        UPDATE federation_credentials
           SET peer_instance_uuid = ?, peer_name = ?, peer_version = ?,
               protocol_version = ?, updated_at = ?
         WHERE id = ?`, peer.InstanceUUID, peer.InstanceName, peer.Version,
		peer.ProtocolVersion, db.Now(), credentialID)
	return err
}

// AuthenticateRequest validates the dedicated federation credential and a
// request HMAC. The nonce is inserted atomically, so replaying a valid request
// is rejected even within the timestamp window.
func (s *Service) AuthenticateRequest(ctx context.Context, r *http.Request, body []byte) (*Credential, error) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	secret, ok := strings.CutPrefix(header, "Zoneforge ")
	if !ok || !strings.HasPrefix(secret, TokenPrefix) {
		return nil, ErrInvalidToken
	}

	var credential Credential
	var revoked sql.NullString
	err := s.db.QueryRowContext(ctx, `
        SELECT id, name, prefix, peer_instance_uuid, peer_name, peer_version,
               protocol_version, created_by, COALESCE(last_used_at, ''), revoked_at, created_at
          FROM federation_credentials WHERE token_hash = ?`, hashToken(secret)).
		Scan(&credential.ID, &credential.Name, &credential.Visible,
			&credential.PeerInstanceUUID, &credential.PeerName, &credential.PeerVersion,
			&credential.ProtocolVersion, &credential.CreatedBy, &credential.LastUsedAt,
			&revoked, &credential.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInvalidToken
	}
	if err != nil {
		return nil, err
	}
	if revoked.Valid {
		return nil, ErrRevoked
	}

	timestamp := r.Header.Get("X-Zoneforge-Timestamp")
	nonce := r.Header.Get("X-Zoneforge-Nonce")
	signature := r.Header.Get("X-Zoneforge-Signature")
	unix, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || nonce == "" || signature == "" {
		return nil, ErrSignature
	}
	when := time.Unix(unix, 0)
	if delta := time.Since(when); delta > 2*time.Minute || delta < -2*time.Minute {
		return nil, ErrSignature
	}

	expected := sign(secret, r.Method, r.URL.Path, timestamp, nonce, body)
	if !hmac.Equal([]byte(expected), []byte(signature)) {
		return nil, ErrSignature
	}

	if _, err := s.db.ExecContext(ctx,
		"INSERT INTO federation_nonces (credential_id, nonce, used_at) VALUES (?, ?, ?)",
		credential.ID, nonce, db.Now()); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrReplay
		}
		return nil, err
	}
	_, _ = s.db.ExecContext(ctx,
		"UPDATE federation_credentials SET last_used_at = ?, updated_at = ? WHERE id = ?",
		db.Now(), db.Now(), credential.ID)
	// Nonces only need to outlive the acceptance window.
	_, _ = s.db.ExecContext(ctx, "DELETE FROM federation_nonces WHERE used_at < ?",
		time.Now().UTC().Add(-10*time.Minute).Format("2006-01-02T15:04:05.000Z"))
	return &credential, nil
}

func (s *Service) do(ctx context.Context, conn *Connection, method, path string, input any, output any) error {
	secretRaw, err := s.keyring.Decrypt(conn.credentialCiphertext, connectionContext(conn.ID))
	if err != nil {
		return err
	}
	secret := string(secretRaw)
	var body []byte
	if input != nil {
		body, err = json.Marshal(input)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, conn.BaseURL+path, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	nonceRaw := make([]byte, 18)
	if _, err := rand.Read(nonceRaw); err != nil {
		return err
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceRaw)
	req.Header.Set("Authorization", "Zoneforge "+secret)
	req.Header.Set("X-Zoneforge-Timestamp", timestamp)
	req.Header.Set("X-Zoneforge-Nonce", nonce)
	req.Header.Set("X-Zoneforge-Signature", sign(secret, method, path, timestamp, nonce, body))

	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// A connected instance does not decide how much memory is used here
	// either.
	var raw json.RawMessage
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxRemoteResponseBytes)).Decode(&raw); err != nil && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("remote returned unreadable response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var envelope struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		_ = json.Unmarshal(raw, &envelope)
		message := envelope.Error.Message
		if message == "" {
			message = http.StatusText(resp.StatusCode)
		}
		return &RemoteError{StatusCode: resp.StatusCode, Code: envelope.Error.Code, Message: message}
	}
	if output != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, output); err != nil {
			return err
		}
	}
	return nil
}

// DoRemote exposes the signed transport to the app package for typed
// federation protocol endpoints while keeping credential handling private.
func (s *Service) DoRemote(ctx context.Context, connID, method, path string, input any, output any) error {
	conn, err := s.ConnectionByID(ctx, connID)
	if err != nil {
		return err
	}
	if err := s.do(ctx, conn, method, path, input, output); err != nil {
		s.markConnectionError(ctx, connID, err)
		return err
	}
	s.markConnectionSuccess(ctx, connID)
	return nil
}

func sign(secret, method, path, timestamp, nonce string, body []byte) string {
	bodySum := sha256.Sum256(body)
	canonical := strings.Join([]string{method, path, timestamp, nonce, hex.EncodeToString(bodySum[:])}, "\n")
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(sum[:])
}

func randomUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]), hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]), hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16])), nil
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
func contains(values []string, needle string) bool {
	for _, value := range values {
		if value == needle {
			return true
		}
	}
	return false
}
func duplicate(values []string) bool {
	seen := map[string]bool{}
	for _, value := range values {
		if seen[value] {
			return true
		}
		seen[value] = true
	}
	return false
}
func mustJSON(value any) string { raw, _ := json.Marshal(value); return string(raw) }
func truncate(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max]
}

// SortCapabilities makes protocol responses deterministic for tests and audit.
func SortCapabilities(values []string) []string {
	result := append([]string(nil), values...)
	sort.Strings(result)
	return result
}
