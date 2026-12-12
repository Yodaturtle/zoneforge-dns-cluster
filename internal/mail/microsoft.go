package mail

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"zoneforge/internal/db"
)

// Scopes of the two routes of a connected account. Graph and SMTP tokens
// are not interchangeable.
var (
	graphScopes = []string{"https://graph.microsoft.com/Mail.Send", "https://graph.microsoft.com/User.Read", "offline_access"}
	smtpScopes  = []string{"https://outlook.office.com/SMTP.Send", "offline_access", "openid", "email"}
)

// refreshEvery is how often the token of a connected account is renewed
// even without sending, so a rarely used connection does not lapse.
const refreshEvery = 7 * 24 * time.Hour

func (s *Service) tokenURL(tenant string) string {
	return s.loginBase + "/" + url.PathEscape(tenant) + "/oauth2/v2.0/token"
}

func (s *Service) authURL(tenant string) string {
	return s.loginBase + "/" + url.PathEscape(tenant) + "/oauth2/v2.0/authorize"
}

func (s *Service) oauthContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, oauth2.HTTPClient, s.httpClient)
}

// appToken fetches an application token for Microsoft Graph.
func (s *Service) appToken(ctx context.Context, st stored) (string, error) {
	secret, err := s.m365Secret(st)
	if err != nil {
		return "", err
	}
	cfg := clientcredentials.Config{
		ClientID: st.M365.ClientID, ClientSecret: secret,
		TokenURL: s.tokenURL(st.M365.TenantID),
		Scopes:   []string{"https://graph.microsoft.com/.default"},
	}
	token, err := cfg.Token(s.oauthContext(ctx))
	if err != nil {
		return "", tokenError(err)
	}
	return token.AccessToken, nil
}

func (s *Service) accountConfig(st stored, secret, route string) oauth2.Config {
	scopes := graphScopes
	if route == RouteSMTP {
		scopes = smtpScopes
	}
	return oauth2.Config{
		ClientID: st.Account.ClientID, ClientSecret: secret,
		Endpoint: oauth2.Endpoint{
			AuthURL:   s.authURL(st.Account.AccountType),
			TokenURL:  s.tokenURL(st.Account.AccountType),
			AuthStyle: oauth2.AuthStyleInParams,
		},
		RedirectURL: s.CallbackURL(),
		Scopes:      scopes,
	}
}

// accountToken renews the access token of the connected account and keeps
// a rotated refresh token.
func (s *Service) accountToken(ctx context.Context, st stored) (string, error) {
	refresh, err := s.open(st.refreshTokenCiphertext, contextRefreshToken)
	if err != nil {
		return "", err
	}
	if refresh == "" {
		return "", errors.New("no Microsoft account is connected")
	}
	secret, err := s.accountSecret(st)
	if err != nil {
		return "", err
	}
	cfg := s.accountConfig(st, secret, st.Account.ConnectedRoute)
	token, err := cfg.TokenSource(s.oauthContext(ctx), &oauth2.Token{RefreshToken: refresh}).Token()
	if err != nil {
		s.markExpired(ctx)
		return "", tokenError(err)
	}
	next := refresh
	if token.RefreshToken != "" {
		next = token.RefreshToken
	}
	sealed, err := s.seal(next, contextRefreshToken)
	if err != nil {
		return "", err
	}
	_, _ = s.db.ExecContext(ctx, `
		UPDATE mail_settings SET msa_refresh_token_ciphertext = ?, msa_token_refreshed_at = ?, msa_token_expired = 0
		 WHERE id = 'default' AND msa_refresh_token_ciphertext = ?`,
		sealed, db.Now(), st.refreshTokenCiphertext)
	return token.AccessToken, nil
}

func (s *Service) markExpired(ctx context.Context) {
	_, _ = s.db.ExecContext(ctx, "UPDATE mail_settings SET msa_token_expired = 1 WHERE id = 'default'")
}

// RefreshAccountIfDue renews the token of a connected account once a week.
// A failure marks the connection as expired, which the administration area
// shows.
func (s *Service) RefreshAccountIfDue(ctx context.Context) {
	st, err := s.load(ctx)
	if err != nil || !st.Account.Connected || st.Account.TokenExpired {
		return
	}
	last, err := time.Parse("2006-01-02T15:04:05.000Z", st.Account.TokenRefreshedAt)
	if err == nil && s.now().Sub(last) < refreshEvery {
		return
	}
	if _, err := s.accountToken(ctx, st); err != nil {
		s.log.Warn("renewing the Microsoft account token failed", "error", err.Error())
	}
}

// tokenError keeps the error code and description of the identity platform
// and drops everything else of the response.
func tokenError(err error) error {
	var retrieve *oauth2.RetrieveError
	if errors.As(err, &retrieve) {
		description := retrieve.ErrorDescription
		if i := strings.Index(description, "\r\n"); i > 0 {
			description = description[:i]
		}
		if retrieve.ErrorCode != "" {
			return fmt.Errorf("token request refused: %s %s", retrieve.ErrorCode, truncate(description, 300))
		}
		if retrieve.Response != nil {
			return fmt.Errorf("token request refused: HTTP %d", retrieve.Response.StatusCode)
		}
	}
	return fmt.Errorf("token request failed: %w", err)
}

// graphSendMIME posts a MIME message to a sendMail endpoint.
func (s *Service) graphSendMIME(ctx context.Context, token, path string, raw []byte) (string, error) {
	body := base64.StdEncoding.EncodeToString(raw)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.graphBase+path, strings.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "text/plain")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("Microsoft Graph unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusAccepted {
		return "202 Accepted", nil
	}
	return "", graphError(resp)
}

func graphError(resp *http.Response) error {
	var payload struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if json.Unmarshal(raw, &payload) == nil && payload.Error.Code != "" {
		return fmt.Errorf("Microsoft Graph answered HTTP %d: %s %s", resp.StatusCode,
			payload.Error.Code, truncate(payload.Error.Message, 300))
	}
	return fmt.Errorf("Microsoft Graph answered HTTP %d", resp.StatusCode)
}

// graphMe returns the address of the signed-in account.
func (s *Service) graphMe(ctx context.Context, token string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.graphBase+"/v1.0/me?$select=mail,userPrincipalName", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("Microsoft Graph unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", graphError(resp)
	}
	var me struct {
		Mail              string `json:"mail"`
		UserPrincipalName string `json:"userPrincipalName"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&me); err != nil {
		return "", err
	}
	if me.Mail != "" {
		return me.Mail, nil
	}
	return me.UserPrincipalName, nil
}

// --- connecting an account -------------------------------------------------

type pendingConnect struct {
	binding  string
	verifier string
	route    string
	created  time.Time
}

type pendingConnects struct {
	mu      sync.Mutex
	entries map[string]pendingConnect
}

// connectLifetime is how long the Microsoft sign-in window may stay open.
const connectLifetime = 10 * time.Minute

// BeginConnect starts connecting an account. binding is a random value the
// caller keeps in a cookie of the administrator's browser; the callback only
// completes in that browser.
func (s *Service) BeginConnect(ctx context.Context, binding string) (string, error) {
	st, err := s.load(ctx)
	if err != nil {
		return "", err
	}
	if s.CallbackURL() == "" {
		return "", errors.New("the public address is not set")
	}
	if st.Account.ClientID == "" || !st.Account.SecretSet {
		return "", errors.New("client ID and client secret are needed first")
	}
	secret, err := s.accountSecret(st)
	if err != nil {
		return "", err
	}
	state, err := randomValue()
	if err != nil {
		return "", err
	}
	verifier := oauth2.GenerateVerifier()

	s.pending.mu.Lock()
	for key, entry := range s.pending.entries {
		if s.now().Sub(entry.created) > connectLifetime {
			delete(s.pending.entries, key)
		}
	}
	if len(s.pending.entries) > 100 {
		s.pending.mu.Unlock()
		return "", errors.New("too many pending connections")
	}
	s.pending.entries[state] = pendingConnect{
		binding: hashBinding(binding), verifier: verifier, route: st.Account.Route, created: s.now(),
	}
	s.pending.mu.Unlock()

	cfg := s.accountConfig(st, secret, st.Account.Route)
	return cfg.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("prompt", "select_account")), nil
}

// CompleteConnect exchanges the code from the callback and stores the
// connection. It returns the connected account.
func (s *Service) CompleteConnect(ctx context.Context, state, code, binding, actor string) (string, error) {
	s.pending.mu.Lock()
	pending, ok := s.pending.entries[state]
	delete(s.pending.entries, state)
	s.pending.mu.Unlock()
	if !ok || s.now().Sub(pending.created) > connectLifetime {
		return "", errors.New("the connection attempt is unknown or expired")
	}
	if subtle.ConstantTimeCompare([]byte(pending.binding), []byte(hashBinding(binding))) != 1 {
		return "", errors.New("the connection was started in another browser")
	}

	st, err := s.load(ctx)
	if err != nil {
		return "", err
	}
	secret, err := s.accountSecret(st)
	if err != nil {
		return "", err
	}
	cfg := s.accountConfig(st, secret, pending.route)
	token, err := cfg.Exchange(s.oauthContext(ctx), code, oauth2.VerifierOption(pending.verifier))
	if err != nil {
		return "", tokenError(err)
	}
	if token.RefreshToken == "" {
		return "", errors.New("Microsoft returned no refresh token; offline_access was not granted")
	}

	account := ""
	if pending.route == RouteGraph {
		account, err = s.graphMe(ctx, token.AccessToken)
		if err != nil {
			return "", err
		}
	} else {
		// The ID token comes straight from the token endpoint over TLS, which
		// OpenID Connect accepts in place of a signature check for this flow.
		idToken, _ := token.Extra("id_token").(string)
		account = idTokenAddress(idToken)
	}
	if account == "" {
		return "", errors.New("the account address could not be determined")
	}

	sealed, err := s.seal(token.RefreshToken, contextRefreshToken)
	if err != nil {
		return "", err
	}
	now := db.Now()
	_, err = s.db.ExecContext(ctx, `
		UPDATE mail_settings SET
			msa_refresh_token_ciphertext = ?, msa_account = ?, msa_connected_route = ?,
			msa_connected_at = ?, msa_token_refreshed_at = ?, msa_token_expired = 0,
			from_email = CASE WHEN transport = 'ms_account' THEN ? ELSE from_email END,
			updated_at = ?, updated_by = ?
		 WHERE id = 'default'`,
		sealed, account, pending.route, now, now, account, now, strings.TrimSpace(actor))
	if err != nil {
		return "", err
	}
	return account, nil
}

// Disconnect forgets the connected account. The mode falls back to "off" if
// the account was the active transport.
func (s *Service) Disconnect(ctx context.Context, actor string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE mail_settings SET
			msa_refresh_token_ciphertext = '', msa_account = '', msa_connected_route = '',
			msa_connected_at = '', msa_token_refreshed_at = '', msa_token_expired = 0,
			mode = CASE WHEN transport = 'ms_account' AND mode = 'live' THEN 'off' ELSE mode END,
			updated_at = ?, updated_by = ?
		 WHERE id = 'default'`, db.Now(), strings.TrimSpace(actor))
	return err
}

func idTokenAddress(idToken string) string {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Email             string `json:"email"`
		PreferredUsername string `json:"preferred_username"`
	}
	if json.Unmarshal(raw, &claims) != nil {
		return ""
	}
	if claims.Email != "" {
		return claims.Email
	}
	return claims.PreferredUsername
}

func randomValue() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("no entropy available: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// NewBinding returns a value for the browser binding cookie.
func NewBinding() (string, error) { return randomValue() }

func hashBinding(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func pathEscape(value string) string { return url.PathEscape(value) }
