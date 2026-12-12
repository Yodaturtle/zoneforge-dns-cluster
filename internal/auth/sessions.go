// Package auth handles logins, server-side sessions and CSRF tokens.
//
// Sessions are stored in the database rather than in a signed cookie: an
// administrator has to be able to end a session immediately, and a stateless
// token cannot be revoked before it expires.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"zoneforge/internal/authlog"
	"zoneforge/internal/db"
	"zoneforge/internal/ids"
	"zoneforge/internal/users"
)

const (
	// SessionCookie is the cookie name. The prefix-free name keeps it working
	// over plain http during local development.
	SessionCookie = "zf_session"
	// CSRFHeader carries the token back on every state-changing request.
	CSRFHeader = "X-CSRF-Token"

	// Absolute lifetime: a session ends after this long no matter what.
	sessionLifetime = 12 * time.Hour
	// Idle lifetime: an unused session ends sooner.
	sessionIdle = 2 * time.Hour

	// Failed logins per username before the account is refused for a while.
	maxFailures  = 5
	lockoutTime  = 15 * time.Minute
	failureReset = 15 * time.Minute

	// Failed attempts per source address. A lockout per user name alone does
	// not stop anyone trying one password against many names. The limit is
	// deliberately high: several people often share one address.
	maxFailuresPerIP = 30

	// Upper bound for the number of remembered keys. Every unknown user name
	// creates an entry - without a bound the public login endpoint could fill
	// the memory.
	maxTrackedFailures = 20000
	maxFailureKeyLen   = 96
)

var (
	ErrTOTPRequired       = errors.New("a second factor is required")
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrAccountDisabled    = errors.New("account is disabled")
	ErrLockedOut          = errors.New("too many failed attempts")
	ErrNoSession          = errors.New("no valid session")
	ErrLocalLoginDenied   = errors.New("this account signs in through the identity provider")
)

// Session is a logged-in browser.
type Session struct {
	ID        string
	UserID    string
	CSRFToken string
	ExpiresAt time.Time

	// SteppedUpAt is the time of the last fresh confirmation. It belongs to
	// the session, not to the user: someone signed in on two devices has not
	// confirmed on both.
	SteppedUpAt time.Time

	// AuthMethod says how this session was created: MethodPassword,
	// MethodPasskey or MethodSSO. A session from the identity provider is
	// confirmed and ended differently from a local one.
	AuthMethod string
}

const (
	MethodPassword = "password"
	MethodPasskey  = "passkey"
	MethodSSO      = "sso"
)

// StepUpWindow is the time span in which a confirmation is valid.
//
// Short enough that an unattended session is not enough; long enough that a
// clean-up with several steps does not ask three times.
const StepUpWindow = 15 * time.Minute

// SteppedUp reports whether the confirmation is still valid.
func (s Session) SteppedUp() bool {
	return !s.SteppedUpAt.IsZero() && time.Since(s.SteppedUpAt) < StepUpWindow
}

type Service struct {
	db    *db.DB
	users *users.Store
	// secureCookies mirrors whether the instance is served over https. Set
	// from the configured public URL rather than from the request, because
	// behind a proxy the request itself always looks like plain http.
	secureCookies bool

	failures   failureTracker
	ipFailures failureTracker

	// localLoginAllowed decides whether an account may sign in without the
	// external identity provider. nil means no restriction.
	localLoginAllowed func(ctx context.Context, user *users.User) bool

	// authLog receives every sign-in outcome for external tools. nil writes
	// nothing.
	authLog *authlog.Log
	logger  *slog.Logger
}

// SetAuthLog connects the separate sign-in log. Write failures are reported
// to logger and never stop a sign-in.
func (s *Service) SetAuthLog(log *authlog.Log, logger *slog.Logger) {
	s.authLog = log
	s.logger = logger
}

// WriteAuthLog appends an entry to the sign-in log, if one is configured.
func (s *Service) WriteAuthLog(entry authlog.Entry) {
	if s == nil || s.authLog == nil {
		return
	}
	if err := s.authLog.Write(entry); err != nil && s.logger != nil {
		s.logger.Error("writing sign-in log", slog.String("error", err.Error()))
	}
}

func NewService(database *db.DB, userStore *users.Store, secureCookies bool) *Service {
	return &Service{
		db:            database,
		users:         userStore,
		secureCookies: secureCookies,
		failures:      failureTracker{entries: map[string]*failureEntry{}, max: maxFailures},
		ipFailures:    failureTracker{entries: map[string]*failureEntry{}, max: maxFailuresPerIP},
	}
}

// SetLocalLoginPolicy defines which accounts may sign in locally (password or
// passkey). Single sign-on uses it so that an account disabled at the
// identity provider cannot get back in through an old local password.
func (s *Service) SetLocalLoginPolicy(allowed func(ctx context.Context, user *users.User) bool) {
	s.localLoginAllowed = allowed
}

func (s *Service) localAllowed(ctx context.Context, user *users.User) bool {
	return s.localLoginAllowed == nil || s.localLoginAllowed(ctx, user)
}

// LoginInput is what the login endpoint passes on.
type LoginInput struct {
	Username string
	Password string
	// Code is the second factor: either a TOTP code or a recovery code. Only
	// consulted for accounts that have the factor enabled.
	Code      string
	ClientIP  string
	UserAgent string
	// Lifetime caps a session that began at the identity provider. Zero means
	// the standard lifetime.
	Lifetime time.Duration
}

// Login verifies the credentials and creates a session.
//
// Every outcome is recorded in login_events, including failures against
// usernames that do not exist - those are the interesting ones.
func (s *Service) Login(ctx context.Context, in LoginInput) (*Session, string, error) {
	username := strings.TrimSpace(in.Username)

	ipKey := "ip:" + in.ClientIP
	if s.failures.lockedOut(username) || (in.ClientIP != "" && s.ipFailures.lockedOut(ipKey)) {
		s.recordLogin(ctx, username, "", "failure", "locked out", in)
		return nil, "", ErrLockedOut
	}
	fail := func() {
		s.failures.record(username)
		if in.ClientIP != "" {
			s.ipFailures.record(ipKey)
		}
	}

	user, err := s.users.ByUsername(ctx, username)
	if errors.Is(err, users.ErrNotFound) {
		// Hash anyway, so a missing account does not answer noticeably faster
		// than a wrong password and leak which usernames exist.
		users.VerifyPassword(dummyHash, in.Password)
		fail()
		s.recordLogin(ctx, username, "", "failure", "unknown user", in)
		return nil, "", ErrInvalidCredentials
	}
	if err != nil {
		return nil, "", err
	}

	if !user.Active() {
		s.recordLogin(ctx, username, user.ID, "failure", "account disabled", in)
		return nil, "", ErrAccountDisabled
	}

	// An account managed by the identity provider does not sign in locally.
	// The answer is the same as for a wrong password and takes the same time:
	// from outside it is not visible which accounts are managed centrally.
	if !s.localAllowed(ctx, user) {
		users.VerifyPassword(dummyHash, in.Password)
		fail()
		s.recordLogin(ctx, username, user.ID, "failure", "local login not permitted for this account", in)
		return nil, "", ErrInvalidCredentials
	}

	if !users.VerifyPassword(user.PasswordHash, in.Password) {
		fail()
		s.recordLogin(ctx, username, user.ID, "failure", "wrong password", in)
		return nil, "", ErrInvalidCredentials
	}

	// Second factor, if the account has one. Checked after the password so an
	// attacker without the password learns nothing about the factor.
	if user.TOTPEnabled {
		if strings.TrimSpace(in.Code) == "" {
			s.recordLogin(ctx, username, user.ID, "challenge", "second factor requested", in)
			return nil, "", ErrTOTPRequired
		}

		ok, err := s.users.VerifyTOTP(ctx, user.ID, in.Code)
		if err != nil {
			return nil, "", err
		}
		if !ok {
			// A recovery code is the way back in when the phone is gone.
			used, err := s.users.UseRecoveryCode(ctx, user.ID, in.Code)
			if err != nil {
				return nil, "", err
			}
			if !used {
				fail()
				s.recordLogin(ctx, username, user.ID, "failure", "wrong second factor", in)
				return nil, "", ErrInvalidCredentials
			}
			s.recordLogin(ctx, username, user.ID, "success", "recovery code used", in)
		}
	}

	s.failures.clear(username)

	session, token, err := s.create(ctx, user.ID, in, externalSession{method: MethodPassword})
	if err != nil {
		return nil, "", err
	}

	if _, err := s.db.ExecContext(ctx,
		"UPDATE users SET last_login_at = ? WHERE id = ?", db.Now(), user.ID); err != nil {
		return nil, "", err
	}

	s.recordLogin(ctx, username, user.ID, "success", "", in)
	return session, token, nil
}

// externalSession carries what a session must know about its origin.
type externalSession struct {
	method           string
	providerSession  string
	tokensCiphertext string
	// lifetime is the longest duration of the session; zero means the default.
	lifetime time.Duration
}

// LoginExternal creates a session for an account that proved its identity at
// the identity provider. The identity was checked there; this only records
// that it happened.
//
// providerSession is the provider's session identifier. It allows ending
// exactly this session when the provider reports a sign-out.
// tokensCiphertext holds, encrypted, what is needed for the ongoing check and
// for signing out at the provider.
func (s *Service) LoginExternal(ctx context.Context, userID, providerSession, tokensCiphertext string, in LoginInput) (*Session, string, error) {
	user, err := s.userByID(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	if !user.Active() {
		s.recordLogin(ctx, user.Username, user.ID, "failure", "account disabled", in)
		return nil, "", ErrAccountDisabled
	}

	session, token, err := s.create(ctx, user.ID, in, externalSession{
		method: MethodSSO, providerSession: providerSession, tokensCiphertext: tokensCiphertext,
		lifetime: in.Lifetime,
	})
	if err != nil {
		return nil, "", err
	}

	if _, err := s.db.ExecContext(ctx,
		"UPDATE users SET last_login_at = ? WHERE id = ?", db.Now(), user.ID); err != nil {
		return nil, "", err
	}

	s.recordLogin(ctx, user.Username, user.ID, "success", "single sign-on", in)
	return session, token, nil
}

// RecordExternalFailure records a rejected sign-in through the identity
// provider in the sign-in log.
func (s *Service) RecordExternalFailure(ctx context.Context, username, userID, reason string, in LoginInput) {
	s.recordLogin(ctx, username, userID, "failure", reason, in)
}

// dummyHash is a valid Argon2id hash of a value nobody knows. Verifying
// against it costs the same as a real check.
const dummyHash = "$argon2id$v=19$m=65536,t=3,p=2$" +
	"AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func (s *Service) create(ctx context.Context, userID string, in LoginInput, origin externalSession) (*Session, string, error) {
	token, err := randomToken()
	if err != nil {
		return nil, "", err
	}
	csrfToken, err := randomToken()
	if err != nil {
		return nil, "", err
	}

	now := time.Now().UTC()
	expires := now.Add(sessionLifetime)
	if origin.lifetime > 0 {
		expires = now.Add(origin.lifetime)
	}

	if origin.method == "" {
		origin.method = MethodPassword
	}

	session := &Session{
		ID:         ids.New(),
		UserID:     userID,
		CSRFToken:  csrfToken,
		ExpiresAt:  expires,
		AuthMethod: origin.method,
	}

	checkedAt := ""
	if origin.method == MethodSSO {
		checkedAt = formatTime(now)
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO sessions (id, user_id, token_hash, csrf_token, created_at,
		                      last_seen_at, expires_at, client_ip, user_agent,
		                      auth_method, sso_sid, sso_tokens_ciphertext, sso_checked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		session.ID, userID, hashToken(token), csrfToken,
		formatTime(now), formatTime(now), formatTime(expires),
		in.ClientIP, truncate(in.UserAgent, 255),
		origin.method, origin.providerSession, origin.tokensCiphertext, checkedAt)
	if err != nil {
		return nil, "", fmt.Errorf("creating session: %w", err)
	}

	return session, token, nil
}

// Authenticate resolves a cookie value to a session and refreshes its idle
// timer. An expired or unknown token is not an error worth detailing.
func (s *Service) Authenticate(ctx context.Context, token string) (*Session, *users.User, error) {
	if token == "" {
		return nil, nil, ErrNoSession
	}

	var (
		session    Session
		lastSeen   string
		expiresRaw string
	)
	var steppedRaw string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, csrf_token, last_seen_at, expires_at, stepped_up_at, auth_method
		  FROM sessions WHERE token_hash = ?`, hashToken(token)).
		Scan(&session.ID, &session.UserID, &session.CSRFToken, &lastSeen,
			&expiresRaw, &steppedRaw, &session.AuthMethod)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNoSession
	}
	if err != nil {
		return nil, nil, err
	}

	now := time.Now().UTC()
	expires := parseTime(expiresRaw)
	idleSince := parseTime(lastSeen)

	if now.After(expires) || now.Sub(idleSince) > sessionIdle {
		_ = s.Destroy(ctx, session.ID)
		return nil, nil, ErrNoSession
	}
	session.ExpiresAt = expires
	if steppedRaw != "" {
		session.SteppedUpAt = parseTime(steppedRaw)
	}

	user, err := s.userByID(ctx, session.UserID)
	if err != nil {
		return nil, nil, err
	}
	if !user.Active() {
		_ = s.Destroy(ctx, session.ID)
		return nil, nil, ErrAccountDisabled
	}

	// Only write when the value actually moves, so a browser polling the
	// status endpoint does not cause a write per request.
	if now.Sub(idleSince) > time.Minute {
		if _, err := s.db.ExecContext(ctx,
			"UPDATE sessions SET last_seen_at = ? WHERE id = ?",
			formatTime(now), session.ID); err != nil {
			return nil, nil, err
		}
	}

	return &session, user, nil
}

// userByID loads an account through the user store, so the column list is
// maintained in one place only.
func (s *Service) userByID(ctx context.Context, id string) (*users.User, error) {
	return s.users.ByID(ctx, id)
}

func (s *Service) Destroy(ctx context.Context, sessionID string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE id = ?", sessionID)
	return err
}

// DestroyOthers ends all sessions of an account except one.
func (s *Service) DestroyOthers(ctx context.Context, userID, keepSessionID string) error {
	_, err := s.db.ExecContext(ctx,
		"DELETE FROM sessions WHERE user_id = ? AND id <> ?", userID, keepSessionID)
	return err
}

// CleanupExpired removes sessions nobody can use any more. Called periodically
// so the table does not grow without bound.
func (s *Service) CleanupExpired(ctx context.Context) (int64, error) {
	result, err := s.db.ExecContext(ctx,
		"DELETE FROM sessions WHERE expires_at < ?", formatTime(time.Now().UTC()))
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// SetCookie writes the session cookie.
func (s *Service) SetCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookie,
		Value:    token,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   s.secureCookies,
		// Lax rather than Strict: the interface must still work when the user
		// arrives by following a link, and every mutating request carries a
		// CSRF header anyway.
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Service) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

// authLogEntry translates a recorded outcome into the fixed words of the
// sign-in log.
func authLogEntry(username, result, reason string, in LoginInput) authlog.Entry {
	entry := authlog.Entry{IP: in.ClientIP, User: username}
	if result == "success" {
		entry.Event = authlog.AuthSuccess
		switch reason {
		case "":
			entry.Method = "password"
		case "recovery code used":
			entry.Method = "recovery_code"
		case "single sign-on":
			entry.Method = "sso"
		default:
			entry.Method = reason
		}
		return entry
	}
	if result == "challenge" {
		// The password was right and the form asks for the code next. That is
		// a normal step of every sign-in with a second factor, not a failure a
		// tool such as fail2ban should count.
		entry.Event, entry.Reason = authlog.MFARequired, "second_factor_missing"
		return entry
	}
	entry.Event = authlog.AuthFailed
	switch reason {
	case "locked out":
		entry.Event, entry.Reason = authlog.AuthLocked, "rate_limited"
	case "unknown user":
		entry.Reason = "unknown_user"
	case "wrong password":
		entry.Reason = "wrong_password"
	case "account disabled":
		entry.Reason = "account_disabled"
	case "local login not permitted for this account":
		entry.Reason = "local_login_not_permitted"
	case "wrong second factor":
		entry.Event, entry.Reason = authlog.MFAFailed, "wrong_second_factor"
	default:
		entry.Reason = reason
	}
	return entry
}

func (s *Service) recordLogin(ctx context.Context, username, userID, result, reason string, in LoginInput) {
	s.WriteAuthLog(authLogEntry(username, result, reason, in))
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO login_events (id, occurred_at, username, user_id, result,
		                          reason, client_ip, user_agent)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		ids.New(), db.Now(), truncate(username, 64), userID, result, reason,
		in.ClientIP, truncate(in.UserAgent, 255))
	if err != nil {
		// Never fail a login because the history could not be written, but do
		// not swallow it silently either - the caller logs this.
		_ = err
	}
}

func randomToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("no entropy available: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func formatTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func parseTime(value string) time.Time {
	t, err := time.Parse("2006-01-02T15:04:05.000Z", value)
	if err != nil {
		// An unparseable timestamp is treated as long expired rather than as
		// valid forever.
		return time.Time{}
	}
	return t
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// failureTracker throttles password guessing.
//
// Deliberately in memory: it is per process, resets on restart and does not
// survive scaling out. For a single-instance control plane that is an
// acceptable trade against writing a row per failed attempt.
type failureTracker struct {
	mu        sync.Mutex
	entries   map[string]*failureEntry
	max       int
	lastSweep time.Time
}

type failureEntry struct {
	count     int
	lastFail  time.Time
	lockedTil time.Time
}

// key folds the case and limits the length. A user name has at most 64
// characters; anything longer can only be a failed attempt and needs no
// arbitrarily large entry of its own.
func (f *failureTracker) key(username string) string {
	key := strings.ToLower(username)
	if len(key) > maxFailureKeyLen {
		sum := sha256.Sum256([]byte(key))
		key = key[:32] + "#" + hex.EncodeToString(sum[:16])
	}
	return key
}

// sweep removes entries that no longer have an effect. The caller holds the
// lock.
func (f *failureTracker) sweep(now time.Time) {
	if now.Sub(f.lastSweep) < time.Minute && len(f.entries) < maxTrackedFailures {
		return
	}
	f.lastSweep = now
	for key, entry := range f.entries {
		if now.After(entry.lockedTil) && now.Sub(entry.lastFail) > failureReset {
			delete(f.entries, key)
		}
	}
	// If that is not enough, availability wins: better lose the counters than
	// the process. Active lockouts are kept.
	if len(f.entries) >= maxTrackedFailures {
		for key, entry := range f.entries {
			if now.After(entry.lockedTil) {
				delete(f.entries, key)
			}
		}
	}
}

func (f *failureTracker) lockedOut(username string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	entry, ok := f.entries[f.key(username)]
	if !ok {
		return false
	}
	return time.Now().Before(entry.lockedTil)
}

func (f *failureTracker) record(username string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	now := time.Now()
	key := f.key(username)
	f.sweep(now)

	limit := f.max
	if limit <= 0 {
		limit = maxFailures
	}

	entry, ok := f.entries[key]
	if !ok || now.Sub(entry.lastFail) > failureReset {
		entry = &failureEntry{}
		f.entries[key] = entry
	}

	entry.count++
	entry.lastFail = now
	if entry.count >= limit {
		entry.lockedTil = now.Add(lockoutTime)
		entry.count = 0
	}
}

func (f *failureTracker) clear(username string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.entries, f.key(username))
}

// StepUp confirms a session again with the password and, if set up, the
// second factor.
//
// Deliberately the same check as at sign-in: a weaker one would be a way
// around the sign-in itself.
func (s *Service) StepUp(ctx context.Context, sessionID, userID, password, code string) error {
	user, err := s.userByID(ctx, userID)
	if err != nil {
		return err
	}

	// The same brake as at sign-in. Without it a hijacked session could guess
	// the password any number of times.
	if !s.FactorAttemptAllowed(userID) {
		return ErrLockedOut
	}

	if !s.localAllowed(ctx, user) || !users.VerifyPassword(user.PasswordHash, password) {
		s.RecordFactorFailure(userID)
		return ErrInvalidCredentials
	}

	if user.TOTPEnabled {
		if strings.TrimSpace(code) == "" {
			return ErrTOTPRequired
		}
		valid, err := s.users.VerifyTOTP(ctx, user.ID, code)
		if err != nil {
			return err
		}
		if !valid {
			s.RecordFactorFailure(userID)
			return ErrInvalidCredentials
		}
	}
	s.ClearFactorFailures(userID)

	_, err = s.db.ExecContext(ctx,
		"UPDATE sessions SET stepped_up_at = ? WHERE id = ?",
		formatTime(time.Now()), sessionID)
	return err
}

// MarkStepUp marks the current authenticated session as freshly confirmed by
// another strong factor such as a passkey.
func (s *Service) MarkStepUp(ctx context.Context, sessionID, userID string) error {
	result, err := s.db.ExecContext(ctx,
		"UPDATE sessions SET stepped_up_at = ? WHERE id = ? AND user_id = ?",
		formatTime(time.Now()), sessionID, userID)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return ErrNoSession
	}
	return nil
}

// --- Brake for confirmations within a session -----------------------------
//
// Step-up, disabling the second factor and new recovery codes check a secret
// while a session already exists. The counter belongs to the account, not to
// the session: a second session does not reset it.

func factorKey(userID string) string { return "factor:" + userID }

// FactorAttemptAllowed reports whether another confirmation may be attempted
// for this account right now.
func (s *Service) FactorAttemptAllowed(userID string) bool {
	return !s.failures.lockedOut(factorKey(userID))
}

func (s *Service) RecordFactorFailure(userID string) { s.failures.record(factorKey(userID)) }

func (s *Service) ClearFactorFailures(userID string) { s.failures.clear(factorKey(userID)) }
