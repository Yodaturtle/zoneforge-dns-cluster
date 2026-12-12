// Package users owns accounts and password verification.
//
// Passwords are a fallback; passkeys are the preferred login. The hashing
// here is still built to current practice, because a fallback that is
// weak makes the strong path pointless.
package users

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"unicode"

	"golang.org/x/crypto/argon2"

	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/internal/ids"
	"zoneforge/internal/permissions"
)

var (
	ErrNotFound      = errors.New("user not found")
	ErrUsernameTaken = errors.New("username already in use")
	ErrWeakPassword  = errors.New("password does not meet the minimum requirements")
)

// MinPasswordLength is deliberately length-based rather than a character class
// rule: length is what actually resists offline cracking, and composition
// rules mostly produce predictable substitutions.
const MinPasswordLength = 12

type User struct {
	ID           string
	Username     string
	DisplayName  string
	Email        string
	PasswordHash string
	// IsGlobalAdmin is a backwards-compatible alias for effective system
	// administration. New code should use SystemAdmin.
	IsGlobalAdmin    bool
	SystemAdmin      bool
	GlobalZoneAccess bool
	// Role is retained for API/database compatibility only. Human accounts no
	// longer derive permissions from it.
	Role        string
	TOTPEnabled bool
	DisabledAt  sql.NullString
	LastLoginAt sql.NullString
	CreatedAt   string
	UpdatedAt   string

	// AuthSource says who owns the identity of this account: SourceLocal for
	// an account that lives only here, SourceSSO for one that belongs to the
	// external identity provider. The provider is identified by issuer and
	// subject - never by username or e-mail, which can change or be reused.
	AuthSource       string
	ExternalIssuer   string
	ExternalSubject  string
	ExternalSyncedAt string

	// Language is the code of the language pack the account chose. Empty
	// follows the language of the installation.
	Language string
}

const (
	SourceLocal = "local"
	SourceSSO   = "sso"
)

// Active reports whether the account may be used at all.
func (u *User) Active() bool { return !u.DisabledAt.Valid }

// External reports whether the identity provider owns this account.
func (u *User) External() bool { return u.AuthSource == SourceSSO }

// userColumns is the one column list every account query uses. Four queries
// used to carry their own copy; a column added to three of them is exactly the
// kind of mistake that only shows up as a wrong value at runtime.
const userColumns = `id, username, display_name, email, password_hash,
       is_global_admin, disabled_at, last_login_at, created_at, updated_at,
       role, CASE WHEN totp_confirmed_at IS NULL THEN 0 ELSE 1 END,
       system_admin, global_zone_access,
       auth_source, external_issuer, external_subject, external_synced_at,
       language`

type rowScanner interface{ Scan(dest ...any) error }

func scanUser(row rowScanner) (*User, error) {
	var u User
	var admin, totpEnabled, systemAdmin, globalZones int
	err := row.Scan(
		&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.PasswordHash,
		&admin, &u.DisabledAt, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt,
		&u.Role, &totpEnabled, &systemAdmin, &globalZones,
		&u.AuthSource, &u.ExternalIssuer, &u.ExternalSubject, &u.ExternalSyncedAt,
		&u.Language)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.IsGlobalAdmin = admin != 0
	u.SystemAdmin = systemAdmin != 0
	u.GlobalZoneAccess = globalZones != 0
	u.TOTPEnabled = totpEnabled != 0
	return &u, nil
}

type Store struct {
	db *db.DB
	// keyring is only needed for TOTP secrets; nil is valid everywhere else.
	keyring *crypto.Keyring
}

func NewStore(database *db.DB) *Store { return &Store{db: database} }

type CreateInput struct {
	Username         string
	DisplayName      string
	Email            string
	Password         string
	IsGlobalAdmin    bool
	SystemAdmin      bool
	GlobalZoneAccess bool
	Role             string
}

// Create validates, hashes and inserts. The querier argument lets the caller
// pass a transaction, so creating the first admin and marking the setup
// complete happen atomically.
func (s *Store) Create(ctx context.Context, q Querier, in CreateInput) (*User, error) {
	username := strings.TrimSpace(in.Username)
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if err := ValidatePassword(in.Password); err != nil {
		return nil, err
	}

	hash, err := HashPassword(in.Password)
	if err != nil {
		return nil, err
	}

	role := in.Role
	if role == "" {
		role = permissions.RoleViewer
	}
	if !permissions.KnownRole(role) {
		return nil, fmt.Errorf("unknown legacy role %q", role)
	}
	// Legacy callers may still submit a role. Translate it once at creation;
	// afterwards the two scope flags are authoritative.
	if in.Role != "" {
		switch role {
		case permissions.RoleAdmin:
			in.SystemAdmin = true
			in.GlobalZoneAccess = true
		case permissions.RoleOperator:
			in.GlobalZoneAccess = true
		}
	}
	if in.IsGlobalAdmin {
		in.SystemAdmin = true
		in.GlobalZoneAccess = true
		role = permissions.RoleAdmin
	}

	now := db.Now()
	email, err := ValidateEmail(in.Email)
	if err != nil {
		return nil, err
	}

	user := &User{
		ID:               ids.New(),
		Role:             role,
		Username:         username,
		DisplayName:      strings.TrimSpace(in.DisplayName),
		Email:            email,
		PasswordHash:     hash,
		IsGlobalAdmin:    in.SystemAdmin,
		SystemAdmin:      in.SystemAdmin,
		GlobalZoneAccess: in.GlobalZoneAccess,
		CreatedAt:        now,
		UpdatedAt:        now,
		AuthSource:       SourceLocal,
	}
	if user.DisplayName == "" {
		user.DisplayName = username
	}

	const stmt = `
		INSERT INTO users (id, username, display_name, email, password_hash,
		                   is_global_admin, role, system_admin, global_zone_access,
		                   created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err = q.ExecContext(ctx, stmt,
		user.ID, user.Username, user.DisplayName, user.Email, user.PasswordHash,
		boolToInt(user.SystemAdmin), user.Role, boolToInt(user.SystemAdmin),
		boolToInt(user.GlobalZoneAccess), user.CreatedAt, user.UpdatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrUsernameTaken
		}
		return nil, fmt.Errorf("creating user: %w", err)
	}

	return user, nil
}

// Count reports how many accounts exist. Used to decide whether an instance
// still needs its first administrator.
func (s *Store) Count(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&n)
	return n, err
}

func (s *Store) ByUsername(ctx context.Context, username string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx,
		"SELECT "+userColumns+" FROM users WHERE LOWER(username) = LOWER(?)", username))
}

// ByID returns one login account.
func (s *Store) ByID(ctx context.Context, id string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx,
		"SELECT "+userColumns+" FROM users WHERE id = ?", id))
}

// ValidateEmail accepts an empty address, but otherwise requires one mailbox
// without a display-name wrapper. The normalized address is returned.
func ValidateEmail(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	parsed, err := mail.ParseAddress(value)
	if err != nil || parsed.Address == "" {
		return "", errors.New("email address is invalid")
	}
	return parsed.Address, nil
}

// Querier is satisfied by both *sql.DB and *sql.Tx.
type Querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func isUniqueViolation(err error) bool {
	// Checked by message because each driver reports this differently and we
	// do not want a driver-specific import in this package.
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "duplicate")
}

func ValidateUsername(username string) error {
	if len(username) < 2 || len(username) > 64 {
		return errors.New("username must be between 2 and 64 characters")
	}
	for _, r := range username {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) &&
			r != '.' && r != '-' && r != '_' && r != '@' {
			return fmt.Errorf("username contains an unsupported character: %q", r)
		}
	}
	return nil
}

func ValidatePassword(password string) error {
	if len([]rune(password)) < MinPasswordLength {
		return fmt.Errorf("%w: at least %d characters required", ErrWeakPassword, MinPasswordLength)
	}
	if strings.TrimSpace(password) == "" {
		return fmt.Errorf("%w: password must not be only whitespace", ErrWeakPassword)
	}
	return nil
}

// Argon2id parameters. Raising these later is safe: the values are stored in
// the hash string, so existing hashes keep verifying with their own settings.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // 64 MiB
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16
)

// argonSlots limits how many Argon2 computations run at the same time.
//
// Each uses 64 MiB. The login endpoint is public and computes for unknown
// user names too - without a limit an attacker decides with parallel
// requests how much memory the process uses. Four concurrent computations
// are plenty for an administration interface; further ones wait.
var argonSlots = make(chan struct{}, 4)

func argonKey(password string, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
	argonSlots <- struct{}{}
	defer func() { <-argonSlots }()
	return argon2.IDKey([]byte(password), salt, time, memory, threads, keyLen)
}

// HashPassword returns a PHC formatted Argon2id hash.
func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("no entropy available: %w", err)
	}

	key := argonKey(password, salt, argonTime, argonMemory, argonThreads, argonKeyLen)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword reports whether the password matches the stored hash.
//
// An empty hash always fails: an account without a password must not become
// loginable by sending an empty one.
func VerifyPassword(encoded, password string) bool {
	if encoded == "" {
		return false
	}

	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}

	var memory uint32
	var time uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &time, &threads); err != nil {
		return false
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}

	// The parameters come from the stored hash. Implausible values are not
	// computed: a manipulated database entry must not be able to make the
	// process run a gigabyte computation.
	if memory == 0 || memory > 1024*1024 || time == 0 || time > 16 || threads == 0 || len(want) == 0 || len(want) > 128 {
		return false
	}

	got := argonKey(password, salt, time, memory, threads, uint32(len(want)))

	return subtle.ConstantTimeCompare(got, want) == 1
}

// SetLanguage stores the language an account chose. An empty code makes the
// account follow the language of the installation again.
func (s *Store) SetLanguage(ctx context.Context, id, language string) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE users SET language = ?, updated_at = ? WHERE id = ?", language, db.Now(), id)
	return err
}
