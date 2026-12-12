package sso

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"zoneforge/internal/auth"
	"zoneforge/internal/users"
)

// A session that began at the provider keeps following it.
//
// Three things can end such a session before its own lifetime is over: the
// provider says so directly (back-channel logout), the provider no longer
// renews the session when asked (account blocked, session ended there), or the
// person no longer belongs to any linked group. Rights that came from groups
// are brought up to date on the same occasion.

// sessionTokens is what is kept, encrypted, for a provider session.
type sessionTokens struct {
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
}

func tokenContext(userID string) string { return "sso:session-tokens:" + userID }

func (s *Service) sealTokens(userID string, tokens sessionTokens) (string, error) {
	if tokens.RefreshToken == "" && tokens.IDToken == "" {
		return "", nil
	}
	raw, err := json.Marshal(tokens)
	if err != nil {
		return "", err
	}
	return s.keyring.Encrypt(raw, tokenContext(userID))
}

func (s *Service) openTokens(userID, ciphertext string) (sessionTokens, error) {
	var tokens sessionTokens
	if ciphertext == "" {
		return tokens, nil
	}
	raw, err := s.keyring.Decrypt(ciphertext, tokenContext(userID))
	if err != nil {
		return tokens, err
	}
	return tokens, json.Unmarshal(raw, &tokens)
}

// LogoutURL returns the provider address that ends the provider session, or an
// empty string if signing out here should leave it alone. Must be called
// before the local session is destroyed: the identity token kept with it is
// what tells the provider which session is meant.
func (s *Service) LogoutURL(ctx context.Context, session *auth.Session) string {
	if session == nil || session.AuthMethod != auth.MethodSSO {
		return ""
	}
	cfg, err := s.Config(ctx)
	if err != nil || !cfg.Enabled() || !cfg.ProviderLogout {
		return ""
	}
	handle, err := s.handle(ctx, cfg)
	if err != nil || handle.endpoints.EndSession == "" {
		return ""
	}
	endpoint, err := url.Parse(handle.endpoints.EndSession)
	if err != nil {
		return ""
	}

	query := endpoint.Query()
	query.Set("client_id", cfg.ClientID)
	query.Set("post_logout_redirect_uri", s.postLogoutURL(cfg))

	var ciphertext string
	if err := s.db.QueryRowContext(ctx,
		"SELECT sso_tokens_ciphertext FROM sessions WHERE id = ?", session.ID).Scan(&ciphertext); err == nil {
		if tokens, err := s.openTokens(session.UserID, ciphertext); err == nil && tokens.IDToken != "" {
			query.Set("id_token_hint", tokens.IDToken)
		}
	}
	endpoint.RawQuery = query.Encode()
	return endpoint.String()
}

// BackchannelLogout handles a logout token sent by the provider and ends the
// sessions it names. It returns how many sessions were ended.
//
// The request is not authenticated in any other way: the signature of the
// token is the proof that it comes from the provider.
func (s *Service) BackchannelLogout(ctx context.Context, logoutToken string) (int64, error) {
	cfg, err := s.Config(ctx)
	if err != nil {
		return 0, err
	}
	if !cfg.Enabled() {
		return 0, flowError(CodeDisabled, "single sign-on is switched off")
	}
	handle, err := s.handle(ctx, cfg)
	if err != nil {
		return 0, flowError(CodeUnreachable, "%v", err)
	}

	token, err := handle.logout.Verify(withClient(ctx, handle), strings.TrimSpace(logoutToken))
	if err != nil {
		return 0, flowError(CodeTokenInvalid, "%v", err)
	}

	var claims struct {
		Events    map[string]any `json:"events"`
		SessionID string         `json:"sid"`
		Nonce     *string        `json:"nonce"`
		IssuedAt  int64          `json:"iat"`
		Expiry    int64          `json:"exp"`
		TokenID   string         `json:"jti"`
	}
	if err := token.Claims(&claims); err != nil {
		return 0, flowError(CodeTokenInvalid, "%v", err)
	}
	// What makes a token a logout token: the event, and the absence of a
	// nonce. Without these checks an identity token could be replayed here.
	if _, ok := claims.Events["http://schemas.openid.net/event/backchannel-logout"]; !ok {
		return 0, flowError(CodeTokenInvalid, "not a logout token")
	}
	if claims.Nonce != nil {
		return 0, flowError(CodeTokenInvalid, "a logout token must not carry a nonce")
	}
	now := time.Now()
	if claims.Expiry > 0 && now.After(time.Unix(claims.Expiry, 0).Add(time.Minute)) {
		return 0, flowError(CodeTokenInvalid, "logout token expired")
	}
	if claims.IssuedAt == 0 || now.Sub(time.Unix(claims.IssuedAt, 0)) > 10*time.Minute {
		return 0, flowError(CodeTokenInvalid, "logout token is too old")
	}
	if claims.SessionID == "" && token.Subject == "" {
		return 0, flowError(CodeTokenInvalid, "logout token names neither a session nor a person")
	}
	// A logout token is good for one use. One that is seen again is a replay,
	// whoever sends it.
	if claims.TokenID != "" {
		_, _ = s.db.ExecContext(ctx, "DELETE FROM sso_logout_tokens WHERE expires_at < ?", formatTime(now))
		result, err := s.db.ExecContext(ctx, `
			INSERT INTO sso_logout_tokens (jti, expires_at) VALUES (?, ?)
			ON CONFLICT(jti) DO NOTHING`,
			hashValue(token.Issuer+"\x00"+claims.TokenID), formatTime(now.Add(30*time.Minute)))
		if err != nil {
			return 0, err
		}
		if affected, _ := result.RowsAffected(); affected == 0 {
			return 0, flowError(CodeTokenInvalid, "logout token was already used")
		}
	}

	var ended int64
	userID := ""
	if claims.SessionID != "" {
		_ = s.db.QueryRowContext(ctx,
			"SELECT user_id FROM sessions WHERE sso_sid = ? LIMIT 1", claims.SessionID).Scan(&userID)
		result, err := s.db.ExecContext(ctx,
			"DELETE FROM sessions WHERE auth_method = ? AND sso_sid = ?", auth.MethodSSO, claims.SessionID)
		if err != nil {
			return 0, err
		}
		ended, _ = result.RowsAffected()

		// A provider that signs a person out everywhere may name only one of
		// their sessions - Keycloak does when an administrator ends all
		// sessions of a user. Ending the others on that word alone would be
		// wrong, because a logout on one device looks exactly the same. So
		// the other sessions of this person are asked about right away: those
		// the provider no longer renews end within seconds, the rest stay.
		if userID == "" && token.Subject != "" {
			if user, lookupErr := s.users.ByExternalIdentity(ctx, token.Issuer, token.Subject); lookupErr == nil {
				userID = user.ID
			}
		}
		if userID != "" {
			if _, err := s.db.ExecContext(ctx,
				"UPDATE sessions SET sso_checked_at = '' WHERE auth_method = ? AND user_id = ?",
				auth.MethodSSO, userID); err == nil {
				select {
				case s.kick <- struct{}{}:
				default:
				}
			}
		}
	} else {
		user, err := s.users.ByExternalIdentity(ctx, token.Issuer, token.Subject)
		if errors.Is(err, users.ErrNotFound) {
			return 0, nil
		}
		if err != nil {
			return 0, err
		}
		userID = user.ID
		result, err := s.db.ExecContext(ctx,
			"DELETE FROM sessions WHERE auth_method = ? AND user_id = ?", auth.MethodSSO, user.ID)
		if err != nil {
			return 0, err
		}
		ended, _ = result.RowsAffected()
	}

	if ended > 0 && s.OnSessionsEnded != nil {
		s.OnSessionsEnded(ctx, userID, "the identity provider reported a logout", ended)
	}
	return ended, nil
}

// Run keeps provider sessions in step with the provider until the context
// ends. One pass a minute; each session is only looked at when its interval
// has elapsed.
func (s *Service) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.recheckDue(ctx)
			s.syncDue(ctx)
		case <-s.kick:
			s.recheckDue(ctx)
		}
	}
}

// RecheckAll has every provider session checked at the next pass, which is
// asked for at once. Used when the assignments change: what a session may do
// must follow without waiting for its interval.
func (s *Service) RecheckAll(ctx context.Context) {
	if _, err := s.db.ExecContext(ctx,
		"UPDATE sessions SET sso_checked_at = '' WHERE auth_method = ?", auth.MethodSSO); err != nil {
		s.log.Warn("flagging provider sessions for a check failed", slog.String("error", err.Error()))
		return
	}
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// RecheckNow runs one pass immediately instead of waiting for the next tick.
func (s *Service) RecheckNow(ctx context.Context) { s.recheckDue(ctx) }

type dueSession struct {
	id         string
	userID     string
	ciphertext string
}

func (s *Service) recheckDue(ctx context.Context) {
	s.recheckMu.Lock()
	defer s.recheckMu.Unlock()
	defer func() {
		// The loop runs for the life of the process. One unexpected value in
		// a provider response must not end it - or the process.
		if recovered := recover(); recovered != nil {
			s.log.Error("session recheck panicked", slog.Any("panic", recovered))
		}
	}()

	_, _ = s.db.ExecContext(ctx,
		"DELETE FROM sso_login_states WHERE expires_at < ?", formatTime(time.Now()))

	cfg, err := s.Config(ctx)
	if err != nil || !cfg.Enabled() {
		return
	}

	now := time.Now().UTC()
	// With the regular check switched off, only sessions that were flagged
	// for an immediate check are looked at: their marker is empty and sorts
	// before every timestamp.
	cutoff := "0"
	if cfg.RecheckMinutes > 0 {
		cutoff = formatTime(now.Add(-time.Duration(cfg.RecheckMinutes) * time.Minute))
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, sso_tokens_ciphertext FROM sessions
		 WHERE auth_method = ? AND sso_checked_at < ? AND expires_at > ?
		 ORDER BY sso_checked_at LIMIT 50`, auth.MethodSSO, cutoff, formatTime(now))
	if err != nil {
		s.log.Warn("listing provider sessions failed", slog.String("error", err.Error()))
		return
	}
	var due []dueSession
	for rows.Next() {
		var item dueSession
		if err := rows.Scan(&item.id, &item.userID, &item.ciphertext); err == nil {
			due = append(due, item)
		}
	}
	rows.Close()
	if len(due) == 0 {
		return
	}

	handle, err := s.handle(ctx, cfg)
	if err != nil {
		// The provider is down. Sessions stay as they are: an outage there
		// must not sign everybody out here.
		s.log.Warn("identity provider unreachable, session recheck skipped", slog.String("error", err.Error()))
		return
	}
	oauthCfg, err := s.oauthConfig(cfg, handle)
	if err != nil {
		s.log.Error("building the provider client failed", slog.String("error", err.Error()))
		return
	}

	for _, item := range due {
		if ctx.Err() != nil {
			return
		}
		s.recheckSession(ctx, cfg, handle, oauthCfg, item)
	}
}

// recheckSession asks the provider whether one session is still good and
// brings the account up to date with what the provider says now.
func (s *Service) recheckSession(ctx context.Context, cfg Config, handle *providerHandle, oauthCfg *oauth2.Config, item dueSession) {
	ctx, cancel := context.WithTimeout(withClient(ctx, handle), 20*time.Second)
	defer cancel()

	markChecked := func(ciphertext string) {
		_, _ = s.db.ExecContext(ctx,
			"UPDATE sessions SET sso_checked_at = ?, sso_tokens_ciphertext = ? WHERE id = ?",
			formatTime(time.Now()), ciphertext, item.id)
	}
	end := func(reason string) {
		result, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE id = ?", item.id)
		if err != nil {
			return
		}
		if affected, _ := result.RowsAffected(); affected > 0 && s.OnSessionsEnded != nil {
			s.OnSessionsEnded(ctx, item.userID, reason, affected)
		}
	}

	tokens, err := s.openTokens(item.userID, item.ciphertext)
	if err != nil {
		s.log.Warn("provider session tokens unreadable", slog.String("session_id", item.id), slog.String("error", err.Error()))
		markChecked(item.ciphertext)
		return
	}
	if tokens.RefreshToken == "" {
		// The provider issued nothing to ask again with. The session runs on
		// its own lifetime; there is nothing to check.
		markChecked(item.ciphertext)
		return
	}

	fresh, err := oauthCfg.TokenSource(ctx, &oauth2.Token{RefreshToken: tokens.RefreshToken}).Token()
	if err != nil {
		var retrieve *oauth2.RetrieveError
		if errors.As(err, &retrieve) && retrieve.Response != nil &&
			retrieve.Response.StatusCode >= 400 && retrieve.Response.StatusCode < 500 {
			// A definite answer: the provider no longer stands behind this
			// session - ended there, account blocked, or consent withdrawn.
			s.log.Info("provider no longer renews a session, ending it",
				slog.String("user_id", item.userID), slog.String("provider_error", retrieve.ErrorCode))
			end("the identity provider no longer renews this session")
			return
		}
		// Anything else is a failure to ask, not an answer. Try again later.
		s.log.Debug("session recheck could not reach the provider", slog.String("error", err.Error()))
		return
	}

	next := sessionTokens{RefreshToken: fresh.RefreshToken, IDToken: tokens.IDToken}
	if next.RefreshToken == "" {
		next.RefreshToken = tokens.RefreshToken
	}

	user, err := s.users.ByID(ctx, item.userID)
	if err != nil {
		end("the account no longer exists")
		return
	}

	// A renewed identity token is the provider's current word on the person.
	if raw, _ := fresh.Extra("id_token").(string); raw != "" {
		claims, _, verifyErr := s.verifiedClaims(ctx, cfg, handle, fresh, "")
		if verifyErr != nil {
			s.log.Warn("renewed identity token rejected", slog.String("user_id", item.userID), slog.String("error", verifyErr.Error()))
		} else if claims.Issuer != user.ExternalIssuer ||
			(claims.Subject != user.ExternalSubject && claims.LegacySubject != user.ExternalSubject) {
			end("the identity provider answered for a different person")
			return
		} else {
			next.IDToken = raw
			if _, _, _, resolveErr := s.resolveAccount(ctx, cfg, claims); resolveErr != nil {
				var flow *FlowError
				if errors.As(resolveErr, &flow) && (flow.Code == CodeNotPermitted || flow.Code == CodeAccountDisabled) {
					end("the account is no longer permitted to sign in (" + flow.Code + ")")
					return
				}
				s.log.Warn("bringing an account up to date failed", slog.String("user_id", item.userID), slog.String("error", resolveErr.Error()))
			}
		}
	}

	ciphertext, err := s.sealTokens(item.userID, next)
	if err != nil {
		ciphertext = item.ciphertext
	}
	markChecked(ciphertext)
}

// FrontchannelLogout ends the sessions of a provider session. The provider
// has the browser call it, inside a hidden frame, when the person signs out
// there.
//
// Nobody is signed in to this request, and anybody can send it. What makes it
// harmless is what it can do: end the sessions that belong to one session
// identifier of the provider, which is a long random value only the provider
// and this instance know. Calling it twice changes nothing.
func (s *Service) FrontchannelLogout(ctx context.Context, issuer, sessionID string) (int64, error) {
	cfg, err := s.Config(ctx)
	if err != nil {
		return 0, err
	}
	sessionID = strings.TrimSpace(sessionID)
	if !cfg.Enabled() || sessionID == "" || len(sessionID) > 255 {
		return 0, nil
	}
	if issuer = strings.TrimRight(strings.TrimSpace(issuer), "/"); issuer != "" && issuer != cfg.Issuer {
		return 0, nil
	}

	userID := ""
	_ = s.db.QueryRowContext(ctx,
		"SELECT user_id FROM sessions WHERE sso_sid = ? LIMIT 1", sessionID).Scan(&userID)
	result, err := s.db.ExecContext(ctx,
		"DELETE FROM sessions WHERE auth_method = ? AND sso_sid = ?", auth.MethodSSO, sessionID)
	if err != nil {
		return 0, err
	}
	ended, _ := result.RowsAffected()
	if ended > 0 && s.OnSessionsEnded != nil {
		s.OnSessionsEnded(ctx, userID, "the identity provider reported a logout (front channel)", ended)
	}
	return ended, nil
}
