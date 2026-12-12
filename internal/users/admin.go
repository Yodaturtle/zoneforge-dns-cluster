package users

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
	"zoneforge/internal/permissions"
	"zoneforge/internal/totp"
)

var (
	ErrLastAdmin            = errors.New("the last administrator cannot be removed or demoted")
	ErrTOTPNotSetup         = errors.New("no second factor is configured for this account")
	ErrTOTPInvalid          = errors.New("the code is not valid")
	ErrTOTPAlreadyEnabled   = errors.New("a second factor is already active for this account")
	ErrPasswordResetInvalid = errors.New("password reset token is invalid or expired")
)

// Group is a named set of users. Permissions are independent flags plus
// optional zone assignments; there is deliberately no role hierarchy.
type Group struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Description      string   `json:"description"`
	SystemAdmin      bool     `json:"system_admin"`
	GlobalZoneAccess bool     `json:"global_zone_access"`
	MemberIDs        []string `json:"member_ids"`
	ZoneIDs          []string `json:"zone_ids"`

	// ExternalLinks tie the group to groups or roles of the identity provider.
	// Members who sign in through the provider are then added and removed by
	// it.
	ExternalLinks []ExternalLink `json:"external_links"`
}

// AccessProfile is the direct scope assigned to one user or group. Effective
// user access additionally includes every group membership.
type AccessProfile struct {
	SystemAdmin      bool     `json:"system_admin"`
	GlobalZoneAccess bool     `json:"global_zone_access"`
	ZoneIDs          []string `json:"zone_ids"`
}

// WithCrypto attaches the keyring needed for TOTP secrets. Separate from the
// constructor so the store stays usable in contexts that never touch secrets.
func (s *Store) WithCrypto(keyring *crypto.Keyring) *Store {
	s.keyring = keyring
	return s
}

// EffectiveScope evaluates the two account-wide flags including group
// memberships. A group can only add capabilities; it never subtracts them.
func (s *Store) EffectiveScope(ctx context.Context, userID string) (AccessProfile, error) {
	var systemAdmin, globalZones int
	err := s.db.QueryRowContext(ctx, `
		SELECT
		  CASE WHEN u.system_admin = 1 OR EXISTS (
		    SELECT 1 FROM group_members m JOIN groups g ON g.id = m.group_id
		     WHERE m.user_id = u.id AND g.system_admin = 1
		  ) THEN 1 ELSE 0 END,
		  CASE WHEN u.global_zone_access = 1 OR EXISTS (
		    SELECT 1 FROM group_members m JOIN groups g ON g.id = m.group_id
		     WHERE m.user_id = u.id AND g.global_zone_access = 1
		  ) THEN 1 ELSE 0 END
		FROM users u WHERE u.id = ?`, userID).Scan(&systemAdmin, &globalZones)
	if err != nil {
		return AccessProfile{}, err
	}
	return AccessProfile{SystemAdmin: systemAdmin != 0, GlobalZoneAccess: globalZones != 0}, nil
}

// DirectUserScope returns only flags and local-zone assignments stored on the
// account itself. Group-derived permissions are intentionally excluded.
func (s *Store) DirectUserScope(ctx context.Context, userID string) (AccessProfile, error) {
	var systemAdmin, globalZones int
	if err := s.db.QueryRowContext(ctx,
		"SELECT system_admin, global_zone_access FROM users WHERE id = ?", userID).
		Scan(&systemAdmin, &globalZones); err != nil {
		return AccessProfile{}, err
	}
	zones, err := s.DirectLocalZoneIDs(ctx, "user", userID)
	if err != nil {
		return AccessProfile{}, err
	}
	return AccessProfile{SystemAdmin: systemAdmin != 0, GlobalZoneAccess: globalZones != 0, ZoneIDs: zones}, nil
}

// DirectGroupScope returns the group's own flags and local-zone assignments.
func (s *Store) DirectGroupScope(ctx context.Context, groupID string) (AccessProfile, error) {
	var systemAdmin, globalZones int
	if err := s.db.QueryRowContext(ctx,
		"SELECT system_admin, global_zone_access FROM groups WHERE id = ?", groupID).
		Scan(&systemAdmin, &globalZones); err != nil {
		return AccessProfile{}, err
	}
	zones, err := s.DirectLocalZoneIDs(ctx, "group", groupID)
	if err != nil {
		return AccessProfile{}, err
	}
	return AccessProfile{SystemAdmin: systemAdmin != 0, GlobalZoneAccess: globalZones != 0, ZoneIDs: zones}, nil
}

// Permissions exposes instance-wide capabilities to middleware. Zone-specific
// grants are intentionally not folded into this set because they depend on the
// requested zone.
func (s *Store) Permissions(ctx context.Context, userID string) (permissions.Set, error) {
	scope, err := s.EffectiveScope(ctx, userID)
	if err != nil {
		return nil, err
	}
	return permissions.ForHumanScope(scope.SystemAdmin, scope.GlobalZoneAccess), nil
}

// ZoneAccess resolves one local zone. There is one human grant level:
// membership means full operational management of that zone.
func (s *Store) ZoneAccess(ctx context.Context, userID, zoneID string) (string, error) {
	scope, err := s.EffectiveScope(ctx, userID)
	if err != nil {
		return permissions.AccessNone, err
	}
	if scope.GlobalZoneAccess {
		return permissions.AccessManage, nil
	}

	var count int
	err = s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM zone_acl
		 WHERE zone_id = ? AND access IN ('manage', 'write', 'read')
		   AND ((subject_type = 'user' AND subject_id = ?)
		     OR (subject_type = 'group' AND subject_id IN (
		           SELECT group_id FROM group_members WHERE user_id = ?)))`,
		zoneID, userID, userID).Scan(&count)
	if err != nil {
		return permissions.AccessNone, err
	}
	if count > 0 {
		return permissions.AccessManage, nil
	}
	return permissions.AccessNone, nil
}

// List returns every account.
func (s *Store) List(ctx context.Context) ([]*User, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+userColumns+" FROM users ORDER BY LOWER(username)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, u)
	}
	return result, rows.Err()
}

// UpdateProfile changes the editable identity fields of a local account.
func (s *Store) UpdateProfile(ctx context.Context, userID, username, displayName, email string) error {
	username = strings.TrimSpace(username)
	if err := ValidateUsername(username); err != nil {
		return err
	}
	normalizedEmail, err := ValidateEmail(email)
	if err != nil {
		return err
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		displayName = username
	}

	result, err := s.db.ExecContext(ctx, `
		UPDATE users
		   SET username = ?, display_name = ?, email = ?, updated_at = ?
		 WHERE id = ?`,
		username, displayName, normalizedEmail, db.Now(), userID)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrUsernameTaken
		}
		return err
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return ErrNotFound
	}
	return nil
}

// PasskeyCount reports credentials stored for one local account. It reads the
// database directly so the admin view stays truthful even if WebAuthn is
// temporarily unavailable because of an instance configuration problem.
func (s *Store) PasskeyCount(ctx context.Context, userID string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?", userID).Scan(&count)
	return count, err
}

// SetRole is kept for backwards-compatible API clients. Human permissions no
// longer use roles; the old presets are translated to the closest new scope.
func (s *Store) SetRole(ctx context.Context, userID, role string) error {
	switch role {
	case permissions.RoleViewer:
		return s.SetUserScope(ctx, userID, false, false)
	case permissions.RoleOperator:
		return s.SetUserScope(ctx, userID, false, true)
	case permissions.RoleAdmin:
		return s.SetUserScope(ctx, userID, true, true)
	default:
		return fmt.Errorf("unknown legacy role %q", role)
	}
}

// SetUserScope changes direct account-wide flags. The transaction enforces
// that at least one active effective system administrator always remains.
func (s *Store) SetUserScope(ctx context.Context, userID string, systemAdmin, globalZoneAccess bool) error {
	return s.withSystemAdminInvariant(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `
			UPDATE users
			   SET system_admin = ?, global_zone_access = ?, is_global_admin = ?,
			       role = ?, updated_at = ?
			 WHERE id = ?`,
			boolToInt(systemAdmin), boolToInt(globalZoneAccess), boolToInt(systemAdmin),
			legacyRole(systemAdmin, globalZoneAccess), db.Now(), userID)
		if err != nil {
			return err
		}
		if affected, _ := result.RowsAffected(); affected == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// SetDisabled disables or re-enables an account.
func (s *Store) SetDisabled(ctx context.Context, userID string, disabled bool) error {
	return s.withSystemAdminInvariant(ctx, func(tx *sql.Tx) error {
		var value any
		if disabled {
			value = db.Now()
		}
		result, err := tx.ExecContext(ctx,
			"UPDATE users SET disabled_at = ?, updated_at = ? WHERE id = ?",
			value, db.Now(), userID)
		if err != nil {
			return err
		}
		if affected, _ := result.RowsAffected(); affected == 0 {
			return ErrNotFound
		}
		if disabled {
			_, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", userID)
		}
		return err
	})
}

func (s *Store) Delete(ctx context.Context, userID string) error {
	return s.withSystemAdminInvariant(ctx, func(tx *sql.Tx) error {
		// Generic ACL tables cannot use a foreign key because the subject can
		// also be a group, so local-user rows must be removed explicitly.
		if _, err := tx.ExecContext(ctx,
			"DELETE FROM zone_acl WHERE subject_type = 'user' AND subject_id = ?", userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			"DELETE FROM remote_zone_acl WHERE subject_type = 'user' AND subject_id = ?", userID); err != nil {
			return err
		}

		// WebAuthn challenge rows deliberately have no foreign key because a
		// discoverable login can start without a user id. Remove any challenges
		// that are already associated with the deleted account.
		if _, err := tx.ExecContext(ctx,
			"DELETE FROM webauthn_sessions WHERE user_id = ?", userID); err != nil {
			return err
		}

		// Cached and queued federation work is scoped to an actor but is kept
		// outside the users table so remote actors can use the same structures.
		// A deleted local account must not leave an operation that can execute
		// later with permissions it no longer has.
		var instanceUUID string
		if err := tx.QueryRowContext(ctx,
			"SELECT instance_uuid FROM instance WHERE id = 'default'").Scan(&instanceUUID); err != nil && err != sql.ErrNoRows {
			return err
		}
		if instanceUUID != "" {
			if _, err := tx.ExecContext(ctx,
				"DELETE FROM remote_resource_cache WHERE actor_origin_uuid = ? AND actor_user_id = ?", instanceUUID, userID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx,
				"DELETE FROM federation_offline_queue WHERE actor_origin_uuid = ? AND actor_user_id = ?", instanceUUID, userID); err != nil {
				return err
			}
		}

		// Sessions, group memberships, recovery codes, passkeys, password reset
		// tokens and remote-local access rows are foreign-key cascades.
		result, err := tx.ExecContext(ctx, "DELETE FROM users WHERE id = ?", userID)
		if err != nil {
			return err
		}
		if affected, _ := result.RowsAffected(); affected == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (s *Store) withSystemAdminInvariant(ctx context.Context, mutate func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := mutate(tx); err != nil {
		return err
	}
	var admins int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM users u
		 WHERE u.disabled_at IS NULL
		   AND (u.system_admin = 1 OR EXISTS (
		     SELECT 1 FROM group_members m JOIN groups g ON g.id = m.group_id
		      WHERE m.user_id = u.id AND g.system_admin = 1
		   ))`).Scan(&admins); err != nil {
		return err
	}
	if admins == 0 {
		return ErrLastAdmin
	}
	return tx.Commit()
}

func legacyRole(systemAdmin, globalZoneAccess bool) string {
	if systemAdmin {
		return permissions.RoleAdmin
	}
	if globalZoneAccess {
		return permissions.RoleOperator
	}
	return permissions.RoleViewer
}

// ChangePassword replaces a password after verifying the old one.
func (s *Store) ChangePassword(ctx context.Context, userID, current, next string) error {
	var hash string
	if err := s.db.QueryRowContext(ctx,
		"SELECT password_hash FROM users WHERE id = ?", userID).Scan(&hash); err != nil {
		return err
	}

	if !VerifyPassword(hash, current) {
		return errors.New(i18n.TC(ctx, "account.error.current_password_wrong"))
	}
	if err := ValidatePassword(next); err != nil {
		return err
	}

	newHash, err := HashPassword(next)
	if err != nil {
		return err
	}

	_, err = s.db.ExecContext(ctx,
		"UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
		newHash, db.Now(), userID)
	return err
}

// SetPassword overwrites a password without the old one. Reserved for
// administrators resetting somebody else's account.
func (s *Store) SetPassword(ctx context.Context, userID, next string) error {
	if err := ValidatePassword(next); err != nil {
		return err
	}
	hash, err := HashPassword(next)
	if err != nil {
		return err
	}

	result, err := s.db.ExecContext(ctx,
		"UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
		hash, db.Now(), userID)
	if err != nil {
		return err
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return ErrNotFound
	}

	// A reset password ends every existing session of that account.
	_, err = s.db.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", userID)
	return err
}

// CreatePasswordResetToken replaces outstanding reset links for one account
// and returns the raw token exactly once. Only its SHA-256 hash is persisted.
func (s *Store) CreatePasswordResetToken(ctx context.Context, userID string, lifetime time.Duration) (string, error) {
	if lifetime <= 0 {
		lifetime = 30 * time.Minute
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	// Opportunistically remove dead reset material so the tiny recovery table
	// cannot grow forever on a long-running instance.
	now := db.Now()
	if _, err := tx.ExecContext(ctx,
		"DELETE FROM password_reset_tokens WHERE expires_at <= ? OR used_at IS NOT NULL", now); err != nil {
		return "", err
	}

	// Avoid turning the public recovery endpoint into a mail flooder. Holding
	// one transaction for the check and insert also prevents two simultaneous
	// requests from issuing two different links for the same account.
	var recent int
	cutoff := time.Now().UTC().Add(-2 * time.Minute).Format("2006-01-02T15:04:05.000Z")
	if err := tx.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM password_reset_tokens WHERE user_id = ? AND created_at > ?",
		userID, cutoff).Scan(&recent); err != nil {
		return "", err
	}
	if recent > 0 {
		return "", nil
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("no entropy available: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	hash := sha256.Sum256([]byte(token))
	hashHex := hex.EncodeToString(hash[:])
	expires := time.Now().UTC().Add(lifetime).Format("2006-01-02T15:04:05.000Z")

	if _, err := tx.ExecContext(ctx, "DELETE FROM password_reset_tokens WHERE user_id = ?", userID); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?)`, ids.New(), userID, hashHex, expires, now); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return token, nil
}

// ResetPasswordWithToken atomically consumes one valid link, changes the
// password and ends all sessions. Existing TOTP and passkeys intentionally
// remain configured.
func (s *Store) ResetPasswordWithToken(ctx context.Context, token, next string) (string, error) {
	if err := ValidatePassword(next); err != nil {
		return "", err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", ErrPasswordResetInvalid
	}
	hash := sha256.Sum256([]byte(token))
	hashHex := hex.EncodeToString(hash[:])
	passwordHash, err := HashPassword(next)
	if err != nil {
		return "", err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	var tokenID, userID string
	err = tx.QueryRowContext(ctx, `
		SELECT t.id, t.user_id
		  FROM password_reset_tokens t
		  JOIN users u ON u.id = t.user_id
		 WHERE t.token_hash = ? AND t.used_at IS NULL AND t.expires_at > ?
		   AND u.disabled_at IS NULL`, hashHex, db.Now()).Scan(&tokenID, &userID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrPasswordResetInvalid
	}
	if err != nil {
		return "", err
	}

	if _, err := tx.ExecContext(ctx,
		"UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
		passwordHash, db.Now(), userID); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx,
		"UPDATE password_reset_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL",
		db.Now(), tokenID); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", userID); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx,
		"DELETE FROM password_reset_tokens WHERE user_id = ? AND id <> ?", userID, tokenID); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return userID, nil
}

// --- Second factor --------------------------------------------------------

// BeginTOTP generates a secret and stores it unconfirmed. The factor only
// becomes active once the user proves they can produce a code from it -
// otherwise a mistyped setup locks the account out.
func (s *Store) BeginTOTP(ctx context.Context, userID, issuer, accountName string) (secret, uri string, err error) {
	if s.keyring == nil {
		return "", "", errors.New("no keyring configured")
	}

	// A confirmed factor is not overwritten here. Otherwise an open session
	// would be enough to disable it without a code: the new, unconfirmed key
	// would replace the old one and the account would again be protected by
	// the password only. Disabling requires a code, so replacing does too.
	enabled, err := s.TOTPEnabled(ctx, userID)
	if err != nil {
		return "", "", err
	}
	if enabled {
		return "", "", ErrTOTPAlreadyEnabled
	}

	secret, err = totp.GenerateSecret()
	if err != nil {
		return "", "", err
	}

	ciphertext, err := s.keyring.Encrypt([]byte(secret), totpContext(userID))
	if err != nil {
		return "", "", err
	}

	if _, err := s.db.ExecContext(ctx,
		"UPDATE users SET totp_secret_ciphertext = ?, totp_confirmed_at = NULL, totp_last_counter = 0, updated_at = ? WHERE id = ?",
		ciphertext, db.Now(), userID); err != nil {
		return "", "", err
	}

	return secret, totp.ProvisioningURI(secret, accountName, issuer), nil
}

// ConfirmTOTP activates the factor once a valid code arrives.
func (s *Store) ConfirmTOTP(ctx context.Context, userID, code string) error {
	secret, err := s.totpSecret(ctx, userID)
	if err != nil {
		return err
	}
	if !totp.Verify(secret, code, time.Now()) {
		return ErrTOTPInvalid
	}

	_, err = s.db.ExecContext(ctx,
		"UPDATE users SET totp_confirmed_at = ?, updated_at = ? WHERE id = ?",
		db.Now(), db.Now(), userID)
	return err
}

// VerifyTOTP checks a code for an account that has the factor enabled.
//
// A code is accepted once. The update only succeeds when the matched time
// step is newer than the last accepted one, so two requests carrying the same
// code cannot both pass - not even when they arrive at the same moment.
func (s *Store) VerifyTOTP(ctx context.Context, userID, code string) (bool, error) {
	secret, err := s.totpSecret(ctx, userID)
	if err != nil {
		return false, err
	}
	step, ok := totp.VerifyStep(secret, code, time.Now())
	if !ok {
		return false, nil
	}

	result, err := s.db.ExecContext(ctx,
		"UPDATE users SET totp_last_counter = ? WHERE id = ? AND totp_last_counter < ?",
		step, userID, step)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected == 1, nil
}

// DisableTOTP removes the factor and every unused recovery code.
func (s *Store) DisableTOTP(ctx context.Context, userID string) error {
	if _, err := s.db.ExecContext(ctx,
		"UPDATE users SET totp_secret_ciphertext = '', totp_confirmed_at = NULL, updated_at = ? WHERE id = ?",
		db.Now(), userID); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM recovery_codes WHERE user_id = ?", userID)
	return err
}

// AdminResetMFA removes the authenticator-app factor and recovery codes, but
// deliberately keeps passkeys. Existing sessions are ended because the login
// security of the account changed administratively.
func (s *Store) AdminResetMFA(ctx context.Context, userID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx,
		"UPDATE users SET totp_secret_ciphertext = '', totp_confirmed_at = NULL, updated_at = ? WHERE id = ?",
		db.Now(), userID)
	if err != nil {
		return err
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM recovery_codes WHERE user_id = ?", userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", userID); err != nil {
		return err
	}
	return tx.Commit()
}

// TOTPEnabled reports whether a confirmed second factor exists.
func (s *Store) TOTPEnabled(ctx context.Context, userID string) (bool, error) {
	var confirmed sql.NullString
	err := s.db.QueryRowContext(ctx,
		"SELECT totp_confirmed_at FROM users WHERE id = ?", userID).Scan(&confirmed)
	return confirmed.Valid, err
}

func (s *Store) totpSecret(ctx context.Context, userID string) (string, error) {
	if s.keyring == nil {
		return "", errors.New("no keyring configured")
	}

	var ciphertext string
	if err := s.db.QueryRowContext(ctx,
		"SELECT totp_secret_ciphertext FROM users WHERE id = ?", userID).
		Scan(&ciphertext); err != nil {
		return "", err
	}
	if ciphertext == "" {
		return "", ErrTOTPNotSetup
	}

	secret, err := s.keyring.Decrypt(ciphertext, totpContext(userID))
	if err != nil {
		return "", fmt.Errorf("decrypting TOTP secret: %w", err)
	}
	return string(secret), nil
}

func totpContext(userID string) string { return "user:" + userID + ":totp" }

// --- Recovery codes -------------------------------------------------------

// GenerateRecoveryCodes replaces all codes and returns the new ones. They are
// shown exactly once; only their hashes are kept.
func (s *Store) GenerateRecoveryCodes(ctx context.Context, userID string, count int) ([]string, error) {
	if count <= 0 || count > 20 {
		count = 10
	}

	if _, err := s.db.ExecContext(ctx,
		"DELETE FROM recovery_codes WHERE user_id = ?", userID); err != nil {
		return nil, err
	}

	codes := make([]string, 0, count)
	for i := 0; i < count; i++ {
		code, err := randomRecoveryCode()
		if err != nil {
			return nil, err
		}

		if _, err := s.db.ExecContext(ctx, `
			INSERT INTO recovery_codes (id, user_id, code_hash, created_at)
			VALUES (?, ?, ?, ?)`,
			ids.New(), userID, hashRecoveryCode(code), db.Now()); err != nil {
			return nil, err
		}
		codes = append(codes, code)
	}
	return codes, nil
}

// UseRecoveryCode consumes a code. Each one works exactly once.
func (s *Store) UseRecoveryCode(ctx context.Context, userID, code string) (bool, error) {
	hash := hashRecoveryCode(normaliseRecoveryCode(code))

	var id string
	err := s.db.QueryRowContext(ctx,
		"SELECT id FROM recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
		userID, hash).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	result, err := s.db.ExecContext(ctx,
		"UPDATE recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL",
		db.Now(), id)
	if err != nil {
		return false, err
	}
	affected, _ := result.RowsAffected()
	return affected == 1, nil
}

// RemainingRecoveryCodes counts the codes still usable.
func (s *Store) RemainingRecoveryCodes(ctx context.Context, userID string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
		userID).Scan(&count)
	return count, err
}

func randomRecoveryCode() (string, error) {
	raw := make([]byte, 10)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("no entropy available: %w", err)
	}

	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	// Grouped for readability when someone writes it on paper, which is
	// exactly what these are for.
	return encoded[:4] + "-" + encoded[4:8] + "-" + encoded[8:12] + "-" + encoded[12:16], nil
}

func normaliseRecoveryCode(code string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), " ", ""))
}

func hashRecoveryCode(code string) string {
	sum := sha256.Sum256([]byte(normaliseRecoveryCode(code)))
	return hex.EncodeToString(sum[:])
}

// ConstantTimeMatch is used where a comparison must not leak through timing.
func ConstantTimeMatch(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// --- Groups ---------------------------------------------------------------

func (s *Store) ListGroups(ctx context.Context) ([]Group, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, description, system_admin, global_zone_access
		  FROM groups ORDER BY LOWER(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := []Group{}
	for rows.Next() {
		var g Group
		var systemAdmin, globalZones int
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &systemAdmin, &globalZones); err != nil {
			return nil, err
		}
		g.SystemAdmin = systemAdmin != 0
		g.GlobalZoneAccess = globalZones != 0
		g.ExternalLinks = []ExternalLink{}
		result = append(result, g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range result {
		members, err := s.groupMembers(ctx, result[i].ID)
		if err != nil {
			return nil, err
		}
		result[i].MemberIDs = members
		zones, err := s.DirectLocalZoneIDs(ctx, "group", result[i].ID)
		if err != nil {
			return nil, err
		}
		result[i].ZoneIDs = zones
	}

	links, err := s.ExternalLinks(ctx)
	if err != nil {
		return nil, err
	}
	position := map[string]int{}
	for i := range result {
		position[result[i].ID] = i
	}
	for _, link := range links {
		if i, ok := position[link.GroupID]; ok {
			result[i].ExternalLinks = append(result[i].ExternalLinks, link)
		}
	}
	return result, nil
}

func (s *Store) groupMembers(ctx context.Context, groupID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT user_id FROM group_members WHERE group_id = ? ORDER BY user_id", groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		result = append(result, id)
	}
	return result, rows.Err()
}

func (s *Store) CreateGroup(ctx context.Context, name, description string) (*Group, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New(i18n.TC(ctx, "groups.error.name_empty"))
	}
	group := &Group{
		ID: ids.New(), Name: name, Description: strings.TrimSpace(description),
		MemberIDs: []string{}, ZoneIDs: []string{}, ExternalLinks: []ExternalLink{},
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO groups
			(id, name, description, role, system_admin, global_zone_access, created_at, updated_at)
		VALUES (?, ?, ?, 'viewer', 0, 0, ?, ?)`,
		group.ID, group.Name, group.Description, db.Now(), db.Now())
	if err != nil && isUniqueViolation(err) {
		return nil, errors.New(i18n.TC(ctx, "groups.error.name_taken"))
	}
	return group, err
}

func (s *Store) SetGroupScope(ctx context.Context, groupID string, systemAdmin, globalZoneAccess bool) error {
	return s.withSystemAdminInvariant(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `
			UPDATE groups
			   SET system_admin = ?, global_zone_access = ?, role = ?, updated_at = ?
			 WHERE id = ?`, boolToInt(systemAdmin), boolToInt(globalZoneAccess),
			legacyRole(systemAdmin, globalZoneAccess), db.Now(), groupID)
		if err != nil {
			return err
		}
		if affected, _ := result.RowsAffected(); affected == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (s *Store) DeleteGroup(ctx context.Context, groupID string) error {
	return s.withSystemAdminInvariant(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			"DELETE FROM zone_acl WHERE subject_type = 'group' AND subject_id = ?", groupID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			"DELETE FROM remote_zone_acl WHERE subject_type = 'group' AND subject_id = ?", groupID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, "DELETE FROM groups WHERE id = ?", groupID)
		if err != nil {
			return err
		}
		if affected, _ := result.RowsAffected(); affected == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (s *Store) AddToGroup(ctx context.Context, groupID, userID string) error {
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO group_members (group_id, user_id, added_at) VALUES (?, ?, ?)",
		groupID, userID, db.Now())
	if err != nil && isUniqueViolation(err) {
		return nil
	}
	return err
}

func (s *Store) RemoveFromGroup(ctx context.Context, groupID, userID string) error {
	return s.withSystemAdminInvariant(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			"DELETE FROM group_members WHERE group_id = ? AND user_id = ?", groupID, userID)
		return err
	})
}

// DirectLocalZoneIDs returns only grants stored directly on a user or group.
func (s *Store) DirectLocalZoneIDs(ctx context.Context, subjectType, subjectID string) ([]string, error) {
	if subjectType != "user" && subjectType != "group" {
		return nil, fmt.Errorf("unknown subject type %q", subjectType)
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT zone_id FROM zone_acl
		 WHERE subject_type = ? AND subject_id = ?
		 ORDER BY zone_id`, subjectType, subjectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []string{}
	for rows.Next() {
		var zoneID string
		if err := rows.Scan(&zoneID); err != nil {
			return nil, err
		}
		result = append(result, zoneID)
	}
	return result, rows.Err()
}

// ReplaceLocalZoneAccess atomically replaces direct local-zone assignments.
func (s *Store) ReplaceLocalZoneAccess(ctx context.Context, subjectType, subjectID string, zoneIDs []string) error {
	if subjectType != "user" && subjectType != "group" {
		return fmt.Errorf("unknown subject type %q", subjectType)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		"DELETE FROM zone_acl WHERE subject_type = ? AND subject_id = ?", subjectType, subjectID); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, zoneID := range zoneIDs {
		zoneID = strings.TrimSpace(zoneID)
		if zoneID == "" || seen[zoneID] {
			continue
		}
		seen[zoneID] = true
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO zone_acl (id, zone_id, subject_type, subject_id, access, created_at)
			VALUES (?, ?, ?, ?, 'manage', ?)`,
			ids.New(), zoneID, subjectType, subjectID, db.Now()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// --- Zone access ----------------------------------------------------------

// ACLEntry is one explicit grant on one zone.
type ACLEntry struct {
	ID          string `json:"id"`
	SubjectType string `json:"subject_type"`
	SubjectID   string `json:"subject_id"`
	SubjectName string `json:"subject_name"`
	Access      string `json:"access"`
}

func (s *Store) ZoneACL(ctx context.Context, zoneID string) ([]ACLEntry, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT a.id, a.subject_type, a.subject_id, a.access,
		       COALESCE(u.username, g.name, ?)
		  FROM zone_acl a
		  LEFT JOIN users u ON a.subject_type = 'user' AND u.id = a.subject_id
		  LEFT JOIN groups g ON a.subject_type = 'group' AND g.id = a.subject_id
		 WHERE a.zone_id = ?`, i18n.TC(ctx, "common.state.removed_parenthesised"), zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := []ACLEntry{}
	for rows.Next() {
		var entry ACLEntry
		if err := rows.Scan(&entry.ID, &entry.SubjectType, &entry.SubjectID,
			&entry.Access, &entry.SubjectName); err != nil {
			return nil, err
		}
		result = append(result, entry)
	}
	return result, rows.Err()
}

func (s *Store) GrantZoneAccess(ctx context.Context, zoneID, subjectType, subjectID, access string) error {
	if subjectType != "user" && subjectType != "group" {
		return errors.New(i18n.TC(ctx, "access.error.unknown_subject", i18n.P{"value": subjectType}))
	}
	if !permissions.HasZoneAccess(access) {
		return errors.New(i18n.TC(ctx, "access.error.unknown_level", i18n.P{"value": access}))
	}
	access = permissions.AccessManage

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO zone_acl (id, zone_id, subject_type, subject_id, access, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		ids.New(), zoneID, subjectType, subjectID, access, db.Now())
	if err != nil && isUniqueViolation(err) {
		// Re-granting is a level change, not a duplicate.
		_, err = s.db.ExecContext(ctx,
			"UPDATE zone_acl SET access = ? WHERE zone_id = ? AND subject_type = ? AND subject_id = ?",
			access, zoneID, subjectType, subjectID)
	}
	return err
}

func (s *Store) RevokeZoneAccess(ctx context.Context, zoneID, aclID string) error {
	result, err := s.db.ExecContext(ctx,
		"DELETE FROM zone_acl WHERE id = ? AND zone_id = ?", aclID, zoneID)
	if err != nil {
		return err
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}
