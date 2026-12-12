package auth

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
	"zoneforge/internal/users"
)

var (
	ErrNoPasskeys     = i18n.NewError("passkeys.error.none_registered")
	ErrChallengeGone  = i18n.NewError("passkeys.error.request_expired")
	ErrUnknownPasskey = i18n.NewError("passkeys.error.unknown")
	ErrCloneSuspected = i18n.NewError("passkeys.error.implausible_counter")
)

// Passkeys implements WebAuthn registration and login.
//
// Why this is the preferred path and passwords are the fallback: a passkey
// cannot be phished onto a lookalike domain, cannot be reused elsewhere, and
// never leaves the authenticator. The origin check is done by the browser, not
// by a user reading the address bar.
type Passkeys struct {
	db    *db.DB
	users *users.Store
	web   *webauthn.WebAuthn
}

// NewPasskeys configures WebAuthn from the public URL.
//
// The relying party id is derived rather than configured separately: a mismatch
// between the two is invisible until every credential silently stops working.
func PasskeyOrigin(publicURL string) (origin string, rpID string, err error) {
	parsed, err := url.Parse(strings.TrimSpace(publicURL))
	if err != nil || parsed.Host == "" || parsed.Scheme == "" {
		return "", "", fmt.Errorf("passkeys: public URL %q is unusable", publicURL)
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return "", "", fmt.Errorf("passkeys: public URL scheme %q is not HTTP(S)", parsed.Scheme)
	}
	return parsed.Scheme + "://" + parsed.Host, parsed.Hostname(), nil
}

func NewPasskeys(database *db.DB, userStore *users.Store, publicURL, displayName string) (*Passkeys, error) {
	origin, rpID, err := PasskeyOrigin(publicURL)
	if err != nil {
		return nil, err
	}

	if displayName == "" {
		displayName = "Zoneforge"
	}

	web, err := webauthn.New(&webauthn.Config{
		RPDisplayName: displayName,
		RPID:          rpID,
		RPOrigins:     []string{origin},
	})
	if err != nil {
		return nil, fmt.Errorf("passkeys: %w", err)
	}

	return &Passkeys{db: database, users: userStore, web: web}, nil
}

// --- User adapter ---------------------------------------------------------

// passkeyUser adapts a Zoneforge account to what the library expects.
type passkeyUser struct {
	id          string
	name        string
	displayName string
	credentials []webauthn.Credential
}

// WebAuthnID must be stable and must not be the username: it is the handle the
// authenticator stores, and a renamed account has to keep working.
func (u *passkeyUser) WebAuthnID() []byte { return []byte(u.id) }

func (u *passkeyUser) WebAuthnName() string { return u.name }

func (u *passkeyUser) WebAuthnDisplayName() string {
	if u.displayName != "" {
		return u.displayName
	}
	return u.name
}

func (u *passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func (p *Passkeys) load(ctx context.Context, userID string) (*passkeyUser, error) {
	user, err := p.userByID(ctx, userID)
	if err != nil {
		return nil, err
	}

	credentials, err := p.credentialsFor(ctx, userID)
	if err != nil {
		return nil, err
	}

	return &passkeyUser{
		id: user.ID, name: user.Username, displayName: user.DisplayName,
		credentials: credentials,
	}, nil
}

func (p *Passkeys) userByID(ctx context.Context, id string) (*users.User, error) {
	service := &Service{db: p.db, users: p.users}
	return service.userByID(ctx, id)
}

func (p *Passkeys) credentialsFor(ctx context.Context, userID string) ([]webauthn.Credential, error) {
	rows, err := p.db.QueryContext(ctx,
		"SELECT credential FROM webauthn_credentials WHERE user_id = ?", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []webauthn.Credential
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}

		var credential webauthn.Credential
		if err := json.Unmarshal([]byte(raw), &credential); err != nil {
			// One unreadable row must not stop a login with the other keys.
			continue
		}
		result = append(result, credential)
	}
	return result, rows.Err()
}

// --- Registration ---------------------------------------------------------

// BeginRegistration returns the challenge the browser passes to the
// authenticator.
func (p *Passkeys) BeginRegistration(ctx context.Context, userID string) (any, error) {
	user, err := p.load(ctx, userID)
	if err != nil {
		return nil, err
	}

	// Sign-in works without a username: the browser offers whatever passkeys
	// the authenticator holds for this site. That only finds a key the
	// authenticator can list on its own, so one is asked for here. Without
	// this a security key registers a key that can confirm an action but can
	// never sign in.
	options, session, err := p.web.BeginRegistration(user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired))
	if err != nil {
		return nil, fmt.Errorf("passkeys: %w", err)
	}

	if err := p.storeSession(ctx, userID, "register", session); err != nil {
		return nil, err
	}
	return options, nil
}

// FinishRegistration verifies the authenticator's answer and stores the key.
func (p *Passkeys) FinishRegistration(ctx context.Context, userID, name string, r *http.Request) error {
	user, err := p.load(ctx, userID)
	if err != nil {
		return err
	}

	session, err := p.takeSession(ctx, userID, "register")
	if err != nil {
		return err
	}

	credential, err := p.web.FinishRegistration(user, *session, r)
	if err != nil {
		return fmt.Errorf("passkeys: %w", err)
	}

	encoded, err := json.Marshal(credential)
	if err != nil {
		return err
	}

	if strings.TrimSpace(name) == "" {
		name = "Passkey"
	}

	_, err = p.db.ExecContext(ctx, `
		INSERT INTO webauthn_credentials (id, user_id, credential_id, credential,
			name, sign_count, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		ids.New(), userID, base64.RawURLEncoding.EncodeToString(credential.ID),
		string(encoded), strings.TrimSpace(name),
		credential.Authenticator.SignCount, db.Now())
	return err
}

// --- Login ----------------------------------------------------------------

// BeginLogin starts a discoverable login: the browser offers the keys it has
// for this site, so nobody has to type a username first.
//
// The second return value binds the challenge to the browser that asked for
// it. The caller hands it out as a cookie and passes it back to FinishLogin.
// With one challenge shared by all browsers each new attempt would replace
// everybody else's: two people could not sign in at the same time and the
// public endpoint could be used to keep the passkey login unusable.
func (p *Passkeys) BeginLogin(ctx context.Context) (any, string, error) {
	options, session, err := p.web.BeginDiscoverableLogin()
	if err != nil {
		return nil, "", fmt.Errorf("passkeys: %w", err)
	}

	binding, err := randomToken()
	if err != nil {
		return nil, "", err
	}
	if err := p.storeLoginSession(ctx, binding, session); err != nil {
		return nil, "", err
	}
	return options, binding, nil
}

// FinishLogin verifies the assertion and returns the account it belongs to.
func (p *Passkeys) FinishLogin(ctx context.Context, binding string, r *http.Request) (string, error) {
	session, err := p.takeLoginSession(ctx, binding)
	if err != nil {
		return "", err
	}

	var resolvedUser *passkeyUser

	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		// The user handle is the ULID we handed out at registration.
		user, err := p.load(ctx, string(userHandle))
		if err != nil {
			return nil, ErrUnknownPasskey
		}
		if !user2Active(ctx, p, user.id) {
			return nil, ErrAccountDisabled
		}
		resolvedUser = user
		return user, nil
	}

	credential, err := p.web.FinishDiscoverableLogin(handler, *session, r)
	if err != nil {
		return "", fmt.Errorf("passkeys: %w", err)
	}
	if resolvedUser == nil {
		return "", ErrUnknownPasskey
	}

	p.recordCredentialUse(ctx, credential)

	return resolvedUser.id, nil
}

func user2Active(ctx context.Context, p *Passkeys, userID string) bool {
	user, err := p.userByID(ctx, userID)
	return err == nil && user.Active()
}

// BeginStepUp starts a user-bound WebAuthn assertion for an already
// authenticated account. The assertion is an alternative to password/TOTP
// for confirming a sensitive operation.
func (p *Passkeys) BeginStepUp(ctx context.Context, userID string) (any, error) {
	user, err := p.load(ctx, userID)
	if err != nil {
		return nil, err
	}
	if len(user.credentials) == 0 {
		return nil, ErrNoPasskeys
	}

	options, session, err := p.web.BeginLogin(user)
	if err != nil {
		return nil, fmt.Errorf("passkeys: %w", err)
	}
	if err := p.storeSession(ctx, userID, "step-up", session); err != nil {
		return nil, err
	}
	return options, nil
}

// FinishStepUp verifies a user-bound assertion and updates the stored
// authenticator state. It does not create a new login session.
func (p *Passkeys) FinishStepUp(ctx context.Context, userID string, r *http.Request) error {
	user, err := p.load(ctx, userID)
	if err != nil {
		return err
	}
	session, err := p.takeSession(ctx, userID, "step-up")
	if err != nil {
		return err
	}

	credential, err := p.web.FinishLogin(user, *session, r)
	if err != nil {
		return fmt.Errorf("passkeys: %w", err)
	}
	p.recordCredentialUse(ctx, credential)
	return nil
}

func (p *Passkeys) recordCredentialUse(ctx context.Context, credential *webauthn.Credential) {
	if credential == nil {
		return
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	if credential.Authenticator.CloneWarning {
		_, _ = p.db.ExecContext(ctx,
			"UPDATE webauthn_credentials SET clone_warning = 1 WHERE credential_id = ?",
			credentialID)
	}
	if encoded, err := json.Marshal(credential); err == nil {
		_, _ = p.db.ExecContext(ctx, `
			UPDATE webauthn_credentials
			   SET credential = ?, sign_count = ?, last_used_at = ?
			 WHERE credential_id = ?`,
			string(encoded), credential.Authenticator.SignCount, db.Now(), credentialID)
	}
}

// --- Credential management ------------------------------------------------

// StoredCredential is what the account page shows.
type StoredCredential struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	CreatedAt    string `json:"created_at"`
	LastUsedAt   string `json:"last_used_at"`
	CloneWarning bool   `json:"clone_warning"`
}

func (p *Passkeys) List(ctx context.Context, userID string) ([]StoredCredential, error) {
	rows, err := p.db.QueryContext(ctx, `
		SELECT id, name, created_at, COALESCE(last_used_at, ''), clone_warning
		  FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := []StoredCredential{}
	for rows.Next() {
		var credential StoredCredential
		var warning int
		if err := rows.Scan(&credential.ID, &credential.Name, &credential.CreatedAt,
			&credential.LastUsedAt, &warning); err != nil {
			return nil, err
		}
		credential.CloneWarning = warning != 0
		result = append(result, credential)
	}
	return result, rows.Err()
}

// Delete removes one passkey.
//
// Removing the last one is allowed: the password fallback still exists, and
// refusing would strand somebody whose authenticator is broken.
func (p *Passkeys) Delete(ctx context.Context, userID, credentialID string) error {
	result, err := p.db.ExecContext(ctx,
		"DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?", credentialID, userID)
	if err != nil {
		return err
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		return ErrUnknownPasskey
	}
	return nil
}

// --- Challenge storage ----------------------------------------------------

// Challenges live in the database rather than in a cookie so they can be
// consumed exactly once, and so a restart does not leave a browser waiting on
// something the server has forgotten.
func (p *Passkeys) storeSession(ctx context.Context, userID, purpose string, session *webauthn.SessionData) error {
	encoded, err := json.Marshal(session)
	if err != nil {
		return err
	}

	// Old challenges for the same purpose are dropped: only the most recent
	// attempt can be valid.
	_, _ = p.db.ExecContext(ctx,
		"DELETE FROM webauthn_sessions WHERE user_id = ? AND purpose = ?", userID, purpose)

	expires := time.Now().UTC().Add(5 * time.Minute).Format("2006-01-02T15:04:05.000Z")

	_, err = p.db.ExecContext(ctx, `
		INSERT INTO webauthn_sessions (id, user_id, purpose, data, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		ids.New(), userID, purpose, string(encoded), expires, db.Now())
	return err
}

// maxPendingLogins caps how many unanswered login challenges are kept. The
// "begin" endpoint is public; without a cap every call would add a row for
// five minutes.
const maxPendingLogins = 2000

// storeLoginSession keeps a discoverable-login challenge under the hash of its
// browser binding. Other pending challenges are left alone.
func (p *Passkeys) storeLoginSession(ctx context.Context, binding string, session *webauthn.SessionData) error {
	encoded, err := json.Marshal(session)
	if err != nil {
		return err
	}

	now := db.Now()
	_, _ = p.db.ExecContext(ctx,
		"DELETE FROM webauthn_sessions WHERE purpose = 'login' AND expires_at < ?", now)
	// Oldest first: a flood displaces its own entries before a real attempt
	// that started seconds ago.
	_, _ = p.db.ExecContext(ctx, `
		DELETE FROM webauthn_sessions
		 WHERE purpose = 'login' AND id IN (
		   SELECT id FROM webauthn_sessions WHERE purpose = 'login'
		    ORDER BY created_at DESC LIMIT -1 OFFSET ?)`, maxPendingLogins-1)

	expires := time.Now().UTC().Add(5 * time.Minute).Format("2006-01-02T15:04:05.000Z")
	_, err = p.db.ExecContext(ctx, `
		INSERT INTO webauthn_sessions (id, user_id, purpose, data, expires_at, created_at, binding_hash)
		VALUES (?, '', 'login', ?, ?, ?, ?)`,
		ids.New(), string(encoded), expires, now, hashToken(binding))
	return err
}

func (p *Passkeys) takeLoginSession(ctx context.Context, binding string) (*webauthn.SessionData, error) {
	if strings.TrimSpace(binding) == "" {
		return nil, ErrChallengeGone
	}

	var id, data, expires string
	err := p.db.QueryRowContext(ctx, `
		SELECT id, data, expires_at FROM webauthn_sessions
		 WHERE purpose = 'login' AND binding_hash = ?`, hashToken(binding)).
		Scan(&id, &data, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrChallengeGone
	}
	if err != nil {
		return nil, err
	}

	// Consumed on read: a challenge is good for exactly one attempt.
	_, _ = p.db.ExecContext(ctx, "DELETE FROM webauthn_sessions WHERE id = ?", id)

	if expires < db.Now() {
		return nil, ErrChallengeGone
	}

	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(data), &session); err != nil {
		return nil, ErrChallengeGone
	}
	return &session, nil
}

func (p *Passkeys) takeSession(ctx context.Context, userID, purpose string) (*webauthn.SessionData, error) {
	var id, data, expires string

	err := p.db.QueryRowContext(ctx, `
		SELECT id, data, expires_at FROM webauthn_sessions
		 WHERE user_id = ? AND purpose = ? ORDER BY created_at DESC LIMIT 1`,
		userID, purpose).Scan(&id, &data, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrChallengeGone
	}
	if err != nil {
		return nil, err
	}

	// Consumed on read: a challenge is good for exactly one attempt.
	_, _ = p.db.ExecContext(ctx, "DELETE FROM webauthn_sessions WHERE id = ?", id)

	if expires < db.Now() {
		return nil, ErrChallengeGone
	}

	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(data), &session); err != nil {
		return nil, ErrChallengeGone
	}
	return &session, nil
}

// CleanupExpired removes challenges nobody will answer any more.
func (p *Passkeys) CleanupExpired(ctx context.Context) (int64, error) {
	result, err := p.db.ExecContext(ctx,
		"DELETE FROM webauthn_sessions WHERE expires_at < ?", db.Now())
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// LoginWithPasskey creates a session for an account that proved itself with a
// passkey. No password and no second factor: the passkey is both.
func (s *Service) LoginWithPasskey(ctx context.Context, userID string, in LoginInput) (*Session, string, error) {
	user, err := s.userByID(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	if !user.Active() {
		s.recordLogin(ctx, user.Username, user.ID, "failure", "account disabled", in)
		return nil, "", ErrAccountDisabled
	}
	// A passkey is a local sign-in. For a centrally managed account it would
	// be a way around the identity provider - even after the account has long
	// been disabled there.
	if !s.localAllowed(ctx, user) {
		s.recordLogin(ctx, user.Username, user.ID, "failure", "local login not permitted for this account", in)
		return nil, "", ErrLocalLoginDenied
	}

	session, token, err := s.create(ctx, user.ID, in, externalSession{method: MethodPasskey})
	if err != nil {
		return nil, "", err
	}

	if _, err := s.db.ExecContext(ctx,
		"UPDATE users SET last_login_at = ? WHERE id = ?", db.Now(), user.ID); err != nil {
		return nil, "", err
	}

	s.recordLogin(ctx, user.Username, user.ID, "success", "passkey", in)
	return session, token, nil
}
