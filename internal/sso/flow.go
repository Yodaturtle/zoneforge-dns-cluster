package sso

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"zoneforge/internal/auth"
	"zoneforge/internal/db"
	"zoneforge/internal/users"
)

const (
	PurposeLogin  = "login"
	PurposeStepUp = "step_up"
	// PurposeTest is a trial sign-in from the settings: everything happens as
	// at a real one, but no session is opened and no account is touched.
	PurposeTest = "test"

	// stateLifetime is how long somebody may spend on the provider's login
	// page, including a forgotten password and a second factor.
	stateLifetime = 10 * time.Minute

	// stepUpFreshness is how old the authentication at the provider may be to
	// count as a fresh confirmation. The provider is asked to authenticate
	// again; this only allows for clock differences and network time.
	stepUpFreshness = 2 * time.Minute

	maxPendingStates = 5000
)

// FlowError is a sign-in that did not succeed for a reason the person or the
// administrator can understand. Code is stable and is what the login page
// receives; Detail goes to the log only.
type FlowError struct {
	Code   string
	Detail string
}

func (e *FlowError) Error() string {
	if e.Detail != "" {
		return e.Code + ": " + e.Detail
	}
	return e.Code
}

const (
	CodeDisabled        = "sso_disabled"
	CodeStateInvalid    = "sso_state_invalid"
	CodeProviderError   = "sso_provider_error"
	CodeProviderDenied  = "sso_provider_denied"
	CodeUnreachable     = "sso_unreachable"
	CodeTokenInvalid    = "sso_token_invalid"
	CodeNotPermitted    = "sso_not_permitted"
	CodeAccountDisabled = "sso_account_disabled"
	CodeAccountConflict = "sso_account_conflict"
	CodeStepUpMismatch  = "sso_step_up_mismatch"
	CodeStepUpStale     = "sso_step_up_stale"
)

func flowError(code, format string, args ...any) *FlowError {
	return &FlowError{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// StartInput describes a sign-in that is about to begin.
type StartInput struct {
	Purpose string
	// ReturnTo is the page to show afterwards. Only local paths are accepted.
	ReturnTo string
	// SessionID is the session that wants to be confirmed, for a step-up.
	SessionID string
}

// SafeReturnPath keeps a return address only if it stays on this instance. An
// address that leaves it would turn the login into an open redirect: a link
// that looks like this site and ends on somebody else's.
func SafeReturnPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/\\") {
		return "/"
	}
	if strings.ContainsAny(raw, "\\\r\n\t") || len(raw) > 1024 {
		return "/"
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host != "" || parsed.Scheme != "" {
		return "/"
	}
	// Never return into the API: the browser would be shown JSON.
	if strings.HasPrefix(parsed.Path, "/api/") {
		return "/"
	}
	return raw
}

// Start prepares a sign-in and returns the provider address to send the
// browser to, plus the value that binds the attempt to this browser.
//
// The binding only ever travels in a cookie. Without it the callback is
// refused, so a link prepared by somebody else cannot sign a person into an
// account they did not choose.
func (s *Service) Start(ctx context.Context, in StartInput) (redirectURL, binding string, err error) {
	cfg, err := s.Config(ctx)
	if err != nil {
		return "", "", err
	}
	// A trial sign-in is what comes before switching on.
	if !cfg.Enabled() && in.Purpose != PurposeTest {
		return "", "", flowError(CodeDisabled, "single sign-on is switched off")
	}

	handle, err := s.handle(ctx, cfg)
	if err != nil {
		return "", "", flowError(CodeUnreachable, "%v", err)
	}
	oauthCfg, err := s.oauthConfig(cfg, handle)
	if err != nil {
		return "", "", err
	}

	state, err := randomValue()
	if err != nil {
		return "", "", err
	}
	binding, err = randomValue()
	if err != nil {
		return "", "", err
	}
	nonce, err := randomValue()
	if err != nil {
		return "", "", err
	}
	verifier := oauth2.GenerateVerifier()

	purpose := in.Purpose
	if purpose != PurposeStepUp && purpose != PurposeTest {
		purpose = PurposeLogin
	}

	now := time.Now().UTC()
	_, _ = s.db.ExecContext(ctx, "DELETE FROM sso_login_states WHERE expires_at < ?", formatTime(now))
	_, _ = s.db.ExecContext(ctx, `
		DELETE FROM sso_login_states WHERE state_hash IN (
		  SELECT state_hash FROM sso_login_states ORDER BY created_at DESC LIMIT -1 OFFSET ?)`,
		maxPendingStates-1)

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO sso_login_states
			(state_hash, binding_hash, nonce, code_verifier, purpose, session_id,
			 return_to, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		hashValue(state), hashValue(binding), nonce, verifier, purpose, in.SessionID,
		SafeReturnPath(in.ReturnTo), formatTime(now), formatTime(now.Add(stateLifetime)))
	if err != nil {
		return "", "", err
	}

	options := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	switch purpose {
	case PurposeStepUp:
		// Ask for a real authentication, not for the existing provider session.
		options = append(options,
			oauth2.SetAuthURLParam("prompt", "login"),
			oauth2.SetAuthURLParam("max_age", "0"))
	case PurposeTest:
		// The administrator is usually signed in at the provider already; the
		// point of the trial is to choose whom to try it with.
		options = append(options, oauth2.SetAuthURLParam("prompt", "login"))
	}
	return oauthCfg.AuthCodeURL(state, options...), binding, nil
}

// CompleteInput is what arrives at the callback address.
type CompleteInput struct {
	State   string
	Code    string
	Binding string
	// ProviderError is the "error" parameter the provider sends when it
	// refuses, for example because the person cancelled.
	ProviderError string
	ClientIP      string
	UserAgent     string
}

// Result is a finished sign-in.
type Result struct {
	Purpose  string
	ReturnTo string
	User     *users.User
	// Session and Token are set for a login.
	Session *auth.Session
	Token   string
	// Created and Linked say what the sign-in did to the account.
	Created bool
	Linked  bool
	// SessionID is the confirmed session, for a step-up.
	SessionID string
}

type pendingState struct {
	binding   string
	nonce     string
	verifier  string
	purpose   string
	sessionID string
	returnTo  string
	createdAt time.Time
	expiresAt time.Time
}

// takeState reads and removes a pending sign-in.
//
// The browser binding is checked before anything is removed: a request from
// another browser is turned away without using the state up, so knowing
// somebody's state value is not enough to spoil their sign-in. Removing the
// row is what makes it usable exactly once, even if two callbacks arrive
// together - only one of them sees its own delete succeed.
func (s *Service) takeState(ctx context.Context, state, binding string) (*pendingState, error) {
	if strings.TrimSpace(state) == "" {
		return nil, flowError(CodeStateInvalid, "no state parameter")
	}
	hash := hashValue(state)

	var pending pendingState
	var created, expires string
	err := s.db.QueryRowContext(ctx, `
		SELECT binding_hash, nonce, code_verifier, purpose, session_id, return_to,
		       created_at, expires_at
		  FROM sso_login_states WHERE state_hash = ?`, hash).Scan(
		&pending.binding, &pending.nonce, &pending.verifier, &pending.purpose,
		&pending.sessionID, &pending.returnTo, &created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, flowError(CodeStateInvalid, "unknown or already used state")
	}
	if err != nil {
		return nil, err
	}

	// The comparison runs on hashes of equal length, in constant time.
	if subtle.ConstantTimeCompare([]byte(hashValue(binding)), []byte(pending.binding)) != 1 {
		return nil, flowError(CodeStateInvalid, "the browser that finished the sign-in is not the one that started it")
	}

	result, err := s.db.ExecContext(ctx, "DELETE FROM sso_login_states WHERE state_hash = ?", hash)
	if err != nil {
		return nil, err
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return nil, flowError(CodeStateInvalid, "state was used by another request")
	}

	pending.createdAt = parseTime(created)
	pending.expiresAt = parseTime(expires)
	if time.Now().UTC().After(pending.expiresAt) {
		return nil, flowError(CodeStateInvalid, "state expired")
	}
	return &pending, nil
}

// PurposeOfState reports what a pending sign-in is for without consuming it.
// The callback handler needs it to choose the right error page when the
// sign-in fails before the state has been taken.
func (s *Service) PurposeOfState(ctx context.Context, state string) string {
	var purpose string
	if err := s.db.QueryRowContext(ctx,
		"SELECT purpose FROM sso_login_states WHERE state_hash = ?", hashValue(state)).
		Scan(&purpose); err != nil {
		return PurposeLogin
	}
	return purpose
}

// Complete finishes a sign-in: it exchanges the authorization code, verifies
// the identity token and either creates a session, confirms an existing one,
// or - for a trial - reports what a sign-in would do.
func (s *Service) Complete(ctx context.Context, in CompleteInput) (*Result, error) {
	cfg, err := s.Config(ctx)
	if err != nil {
		return nil, err
	}

	pending, err := s.takeState(ctx, in.State, in.Binding)
	if err != nil {
		return nil, err
	}
	result := &Result{Purpose: pending.purpose, ReturnTo: pending.returnTo, SessionID: pending.sessionID}

	if !cfg.Enabled() && pending.purpose != PurposeTest {
		return result, flowError(CodeDisabled, "single sign-on is switched off")
	}

	if in.ProviderError != "" {
		code := CodeProviderError
		if in.ProviderError == "access_denied" {
			code = CodeProviderDenied
		}
		return result, s.testFailure(ctx, cfg, pending, flowError(code, "provider answered %q", truncate(in.ProviderError, 80)))
	}
	if strings.TrimSpace(in.Code) == "" {
		return result, s.testFailure(ctx, cfg, pending, flowError(CodeProviderError, "no authorization code"))
	}

	handle, err := s.handle(ctx, cfg)
	if err != nil {
		return result, s.testFailure(ctx, cfg, pending, flowError(CodeUnreachable, "%v", err))
	}
	oauthCfg, err := s.oauthConfig(cfg, handle)
	if err != nil {
		return result, err
	}

	ctx = withClient(ctx, handle)
	token, err := oauthCfg.Exchange(ctx, in.Code, oauth2.VerifierOption(pending.verifier))
	if err != nil {
		var retrieve *oauth2.RetrieveError
		if errors.As(err, &retrieve) {
			return result, s.testFailure(ctx, cfg, pending, flowError(CodeProviderError, "token endpoint refused: %s %s",
				retrieve.ErrorCode, truncate(retrieve.ErrorDescription, 200)))
		}
		return result, s.testFailure(ctx, cfg, pending, flowError(CodeUnreachable, "%v", err))
	}

	claims, rawIDToken, err := s.verifiedClaims(ctx, cfg, handle, token, pending.nonce)
	if err != nil {
		return result, s.testFailure(ctx, cfg, pending, err)
	}

	switch pending.purpose {
	case PurposeStepUp:
		return s.completeStepUp(ctx, cfg, pending, claims, result)
	case PurposeTest:
		return result, s.completeTest(ctx, cfg, pending, claims)
	}
	return s.completeLogin(ctx, cfg, in, claims, token, rawIDToken, result)
}

// verifiedClaims checks the identity token and returns what it says.
//
// Groups and roles are not always in the identity token - providers let the
// administrator choose where they go, and Keycloak puts roles into the access
// token unless told otherwise. So what the identity token lacks is looked up
// in the access token and then at the userinfo endpoint. All three come from
// the same provider in answer to the same request; the identity token is
// never overruled by the other two.
func (s *Service) verifiedClaims(ctx context.Context, cfg Config, handle *providerHandle, token *oauth2.Token, nonce string) (*identityClaims, string, error) {
	raw, _ := token.Extra("id_token").(string)
	if raw == "" {
		return nil, "", flowError(CodeTokenInvalid, "the provider returned no identity token")
	}
	// Signature, issuer and audience.
	idToken, err := handle.verifier.Verify(ctx, raw)
	if err != nil {
		return nil, "", flowError(CodeTokenInvalid, "%v", err)
	}
	if err := handle.checkTimes(idToken); err != nil {
		return nil, "", flowError(CodeTokenInvalid, "%v", err)
	}
	if nonce != "" && subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(nonce)) != 1 {
		return nil, "", flowError(CodeTokenInvalid, "the identity token does not belong to this sign-in")
	}

	all := map[string]any{}
	if err := idToken.Claims(&all); err != nil {
		return nil, "", flowError(CodeTokenInvalid, "%v", err)
	}
	if err := handle.checkAuthorizedParty(all, false); err != nil {
		return nil, "", flowError(CodeTokenInvalid, "%v", err)
	}

	subject, legacySubject, err := subjectKey(cfg, all, idToken.Subject)
	if err != nil {
		return nil, "", flowError(CodeTokenInvalid, "%v", err)
	}
	claims := claimsFrom(cfg, idToken.Issuer, subject, all)
	claims.LegacySubject = legacySubject
	claims.raw = all

	if cfg.Provider == ProviderEntra {
		// Entra's word is the identity token. Its access token is addressed to
		// Microsoft Graph and not meant to be read by the client.
		if err := s.completeEntraGroups(ctx, cfg, handle, claims, all); err != nil {
			return nil, "", err
		}
		return claims, raw, nil
	}

	// A signed access token that was read is the provider's complete word on
	// roles: what it does not list, the person does not hold. Only when it
	// could not be read is the userinfo endpoint asked for roles as well.
	accessTokenRead := false
	if claims.incomplete(cfg) {
		if extra, ok := s.accessTokenClaims(ctx, cfg, handle, token.AccessToken, idToken.Subject); ok {
			accessTokenRead = true
			claims.merge(claimsFrom(cfg, idToken.Issuer, subject, extra))
		}
	}

	if claims.Username == "" || !claims.groupsPresent || (claims.incomplete(cfg) && !accessTokenRead) {
		info, err := handle.provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
		if err == nil && info.Subject == idToken.Subject {
			extra := map[string]any{}
			if info.Claims(&extra) == nil {
				claims.merge(claimsFrom(cfg, idToken.Issuer, subject, extra))
			}
		} else if err != nil {
			// Not fatal: a provider without a userinfo endpoint is valid, and
			// the access rules below decide with what is there.
			s.log.Debug("userinfo request failed", slog.String("error", err.Error()))
		}
	}
	return claims, raw, nil
}

// subjectKey returns the lasting identifier of the person at the provider.
//
// For most providers that is "sub". Entra hands every application its own
// "sub" for the same person; what stays the same is the object id within the
// tenant. legacy is the value an earlier version would have stored.
func subjectKey(cfg Config, all map[string]any, sub string) (key, legacy string, err error) {
	if cfg.Provider != ProviderEntra {
		return sub, "", nil
	}
	tenant, oid := stringClaim(all, "tid"), stringClaim(all, "oid")
	if oid == "" {
		return "", "", errors.New("the identity token carries no object id (oid)")
	}
	if !strings.EqualFold(tenant, EntraTenant(cfg.Issuer)) {
		return "", "", errors.New("the identity token comes from another tenant")
	}
	return oid, sub, nil
}

// accessTokenClaims reads the access token if it is a signed token of the
// same provider for the same person. An opaque access token, which is just as
// valid, yields nothing.
//
// The audience is not checked: an access token is addressed to the services it
// opens, not to the client that asked for it. What ties it to this client is
// the party it was issued to - Keycloak always names it.
func (s *Service) accessTokenClaims(ctx context.Context, cfg Config, handle *providerHandle, raw, subject string) (map[string]any, bool) {
	if strings.Count(raw, ".") != 2 {
		return nil, false
	}
	unusable := func(err error) (map[string]any, bool) {
		s.log.Debug("access token not usable as a source of claims", slog.String("error", err.Error()))
		return nil, false
	}

	token, err := handle.access.Verify(ctx, raw)
	if err != nil {
		return unusable(err)
	}
	if err := handle.checkTimes(token); err != nil {
		return unusable(err)
	}
	if token.Subject != "" && token.Subject != subject {
		return nil, false
	}

	all := map[string]any{}
	if err := token.Claims(&all); err != nil {
		return nil, false
	}
	if err := handle.checkAuthorizedParty(all, cfg.Provider == ProviderKeycloak); err != nil {
		return unusable(err)
	}
	return all, true
}

func (s *Service) completeStepUp(ctx context.Context, cfg Config, pending *pendingState, claims *identityClaims, result *Result) (*Result, error) {
	if pending.sessionID == "" {
		return result, flowError(CodeStateInvalid, "confirmation without a session")
	}

	var userID string
	err := s.db.QueryRowContext(ctx,
		"SELECT user_id FROM sessions WHERE id = ?", pending.sessionID).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return result, flowError(CodeStateInvalid, "the session to confirm no longer exists")
	}
	if err != nil {
		return result, err
	}

	user, err := s.users.ByID(ctx, userID)
	if err != nil {
		return result, err
	}
	result.User = user

	// Somebody else signing in at the provider must not confirm this session.
	sameSubject := user.ExternalSubject == claims.Subject ||
		(claims.LegacySubject != "" && user.ExternalSubject == claims.LegacySubject)
	if !user.External() || user.ExternalIssuer != claims.Issuer || !sameSubject {
		return result, flowError(CodeStepUpMismatch, "confirmed as a different person than the one signed in")
	}

	// The provider was asked to authenticate again. Whether it did is what
	// auth_time says; without it there is no proof and no confirmation.
	if claims.AuthTime.IsZero() {
		return result, flowError(CodeStepUpStale, "the provider did not report when the person authenticated")
	}
	if claims.AuthTime.Before(pending.createdAt.Add(-stepUpFreshness)) {
		return result, flowError(CodeStepUpStale, "authentication at the provider is older than this request")
	}

	if err := s.auth.MarkStepUp(ctx, pending.sessionID, user.ID); err != nil {
		return result, err
	}
	return result, nil
}

func (s *Service) completeLogin(ctx context.Context, cfg Config, in CompleteInput, claims *identityClaims, token *oauth2.Token, rawIDToken string, result *Result) (*Result, error) {
	loginInput := auth.LoginInput{
		ClientIP: in.ClientIP, UserAgent: in.UserAgent,
		Lifetime: time.Duration(cfg.MaxSessionHours) * time.Hour,
	}

	user, created, linked, err := s.resolveAccount(ctx, cfg, claims)
	if err != nil {
		var flow *FlowError
		if errors.As(err, &flow) {
			userID := ""
			if user != nil {
				userID = user.ID
			}
			s.auth.RecordExternalFailure(ctx, claims.Username, userID, "single sign-on: "+flow.Code, loginInput)
		}
		return result, err
	}
	result.User, result.Created, result.Linked = user, created, linked

	ciphertext, err := s.sealTokens(user.ID, sessionTokens{RefreshToken: token.RefreshToken, IDToken: rawIDToken})
	if err != nil {
		return result, err
	}

	session, cookie, err := s.auth.LoginExternal(ctx, user.ID, claims.SessionID, ciphertext, loginInput)
	if err != nil {
		if errors.Is(err, auth.ErrAccountDisabled) {
			return result, flowError(CodeAccountDisabled, "account %s is disabled", user.Username)
		}
		return result, err
	}
	result.Session, result.Token = session, cookie
	return result, nil
}

// The outcomes a first look at an identity can have.
const (
	actionExisting = "existing"
	actionLink     = "link"
	actionCreate   = "create"
	actionReject   = "reject"
)

// accountDecision is what a sign-in would do, before anything is done.
type accountDecision struct {
	Action string
	// Existing is the account the identity is linked to already; Candidate a
	// local account that would be handed over to the provider.
	Existing  *users.User
	Candidate *users.User
	// Username is the name a new account would get.
	Username string
	// Matched are the groups the person belongs to; Links the assignments
	// that put them there.
	Matched []string
	Links   []users.ExternalLink
	// Reported is what the provider said about groups, after the stem.
	Reported []string
	// rekey says the account is stored under the identifier of an earlier
	// version and is to be moved to the lasting one.
	rekey bool
	// Reject is why the sign-in is turned away.
	Reject *FlowError
}

// decide works out what a verified identity means here. It changes nothing
// about accounts; the only thing it may do is look at the provider's
// directory again, so that a rename there does not turn anybody away.
//
// The order matters. Whether the person may enter at all is decided before
// anything would be created or linked, so somebody the access rule turns away
// leaves no account behind.
func (s *Service) decide(ctx context.Context, cfg Config, claims *identityClaims) (*accountDecision, error) {
	decision := &accountDecision{}

	membership := users.ExternalMembership{
		Roles: claims.Roles, ClientRoles: claims.ClientRoles,
		UseGroups: cfg.UsesGroups(), UseRoles: cfg.UsesRoles(),
	}
	if cfg.Provider == ProviderEntra {
		// Entra reports groups by their object id; a path does not exist.
		membership.GroupIDs = claims.Groups
		decision.Reported = claims.Groups
	} else {
		decision.Reported = claims.groupsWithin(cfg.GroupsBase)
		membership.Groups = decision.Reported
	}

	// A group or role that was renamed at the provider a moment ago must not
	// lock out the people who hold it. So the assignments are brought up to
	// date first: when the last look at the directory is a while ago, and at
	// once when this person reports something the directory did not contain.
	s.refreshDirectoryIfStale(ctx, cfg)
	s.refreshDirectoryIfUnknown(ctx, cfg, membership)

	links, err := s.users.ExternalLinks(ctx)
	if err != nil {
		return nil, err
	}
	decision.Matched = users.MatchExternalLinks(links, membership)
	matchedGroups := map[string]bool{}
	for _, id := range decision.Matched {
		matchedGroups[id] = true
	}
	for _, link := range links {
		if matchedGroups[link.GroupID] && len(users.MatchExternalLinks([]users.ExternalLink{link}, membership)) > 0 {
			decision.Links = append(decision.Links, link)
		}
	}

	if cfg.Provider != ProviderEntra && cfg.GroupsBase != "" && len(claims.Groups) > 0 && len(decision.Reported) == 0 {
		// Somebody who simply has no group below the stem is ordinary. Names
		// without a path are not: that is a group mapper sending bare names,
		// and with a stem configured nothing can ever match. Saying so here
		// saves a long search.
		barePaths := false
		for _, group := range claims.Groups {
			if !strings.HasPrefix(strings.TrimSpace(group), "/") {
				barePaths = true
				break
			}
		}
		if barePaths {
			s.log.Warn("the identity provider reports group names without their path; with a stem configured the full group path is required",
				slog.String("stem", cfg.GroupsBase), slog.String("example", truncate(claims.Groups[0], 120)))
		}
	}

	existing, err := s.users.ByExternalIdentity(ctx, claims.Issuer, claims.Subject)
	if errors.Is(err, users.ErrNotFound) && claims.LegacySubject != "" {
		// An account stored under the identifier an earlier version used.
		existing, err = s.users.ByExternalIdentity(ctx, claims.Issuer, claims.LegacySubject)
		if err == nil {
			decision.rekey = true
		}
	}
	if err != nil && !errors.Is(err, users.ErrNotFound) {
		return nil, err
	}
	decision.Existing = existing

	reject := func(code, format string, args ...any) (*accountDecision, error) {
		decision.Action = actionReject
		decision.Reject = flowError(code, format, args...)
		return decision, nil
	}

	// Without an assignment there is no access. "Every account" is the one
	// assignment that names nobody in particular.
	if cfg.AccessPolicy != AccessAnyAccount && len(decision.Matched) == 0 {
		return reject(CodeNotPermitted,
			"%s holds no group or role that is assigned here (%d groups reported, %d usable; %d roles, %d client roles)",
			claims.Username, len(claims.Groups), len(decision.Reported), len(claims.Roles), len(claims.ClientRoles))
	}

	if existing != nil {
		decision.Action = actionExisting
		if !existing.Active() {
			return reject(CodeAccountDisabled, "account %s is disabled here", existing.Username)
		}
		return decision, nil
	}

	candidate, ambiguous, err := s.linkCandidate(ctx, cfg, claims)
	if err != nil {
		return nil, err
	}
	if ambiguous {
		// More than one account could be meant. Guessing would hand one person
		// the other's rights.
		return reject(CodeAccountConflict, "more than one local account matches %s", claims.Username)
	}
	if candidate != nil {
		decision.Action, decision.Candidate = actionLink, candidate
		if !candidate.Active() {
			return reject(CodeAccountDisabled, "account %s is disabled here", candidate.Username)
		}
		return decision, nil
	}

	if !cfg.AutoCreate {
		return reject(CodeNotPermitted, "no account exists for %s and accounts are not created at sign-in", claims.Username)
	}
	wanted := users.ExternalUsername(claims.Username, claims.Email, claims.Subject)
	decision.Username, err = s.users.FreeExternalUsername(ctx, wanted)
	if err != nil {
		return reject(CodeAccountConflict, "no free username for %q", wanted)
	}
	decision.Action = actionCreate
	return decision, nil
}

// resolveAccount finds, links or creates the account for a verified identity
// and brings its profile and group memberships in line with the provider.
func (s *Service) resolveAccount(ctx context.Context, cfg Config, claims *identityClaims) (user *users.User, created, linked bool, err error) {
	decision, err := s.decide(ctx, cfg, claims)
	if err != nil {
		return nil, false, false, err
	}

	if cfg.Provider != ProviderEntra {
		s.rememberValues(ctx, users.LinkGroup, decision.Reported)
	}
	s.rememberValues(ctx, users.LinkRole, claims.Roles)
	s.rememberValues(ctx, users.LinkClientRole, claims.ClientRoles)

	if decision.rekey && decision.Existing != nil {
		if err := s.users.RekeyExternal(ctx, decision.Existing.ID, claims.Issuer, claims.Subject); err != nil {
			s.log.Warn("moving an account to the lasting identifier failed",
				slog.String("user_id", decision.Existing.ID), slog.String("error", err.Error()))
		}
	}

	identity := claims.identity()
	switch decision.Action {
	case actionReject:
		if decision.Existing != nil && decision.Reject.Code == CodeNotPermitted {
			// The person lost their last group at the provider. Rights that
			// came from those groups must go, even though nobody signs in.
			if _, _, syncErr := s.users.ReplaceExternalMemberships(ctx, decision.Existing.ID, nil); syncErr != nil {
				s.log.Error("removing group memberships of a rejected account",
					slog.String("user_id", decision.Existing.ID), slog.String("error", syncErr.Error()))
			}
			if !cfg.KeepManualRights {
				if _, stripErr := s.users.StripManualRights(ctx, decision.Existing.ID); stripErr != nil {
					s.log.Error("removing rights of a rejected account",
						slog.String("user_id", decision.Existing.ID), slog.String("error", stripErr.Error()))
				}
			}
			if markErr := s.users.MarkAccessLost(ctx, decision.Existing.ID, users.AccessLostAssignment); markErr != nil {
				s.log.Warn("marking an account without access failed", slog.String("error", markErr.Error()))
			}
		}
		return decision.Existing, false, false, decision.Reject

	case actionExisting:
		user = decision.Existing

	case actionLink:
		if err := s.users.LinkExternal(ctx, decision.Candidate.ID, identity); err != nil {
			return decision.Candidate, false, false, err
		}
		if !cfg.LocalLoginLinked {
			// The provider is the only way in from now on.
			if err := s.users.ClearLocalCredentials(ctx, decision.Candidate.ID); err != nil {
				return decision.Candidate, false, false, err
			}
		}
		user, linked = decision.Candidate, true

	case actionCreate:
		named := identity
		named.Username = decision.Username
		user, err = s.users.CreateExternal(ctx, named)
		if errors.Is(err, users.ErrExternalConflict) {
			return nil, false, false, flowError(CodeAccountConflict, "the name %q was taken in the meantime", decision.Username)
		}
		if err != nil {
			return nil, false, false, err
		}
		created = true
	}

	if created {
		// The name was chosen to be free; the provider's own name may be taken.
		identity.Username = decision.Username
	}
	if _, kept, syncErr := s.users.SyncExternalProfile(ctx, user, identity); syncErr != nil {
		return user, created, linked, syncErr
	} else if kept {
		s.log.Debug("username from the identity provider is taken by another account; keeping the previous one",
			slog.String("user_id", user.ID), slog.String("reported", claims.Username))
	}

	if _, _, err := s.users.ReplaceExternalMemberships(ctx, user.ID, decision.Matched); err != nil {
		return user, created, linked, err
	}
	if !cfg.KeepManualRights {
		// For accounts of the provider, rights come from assignments only.
		if _, err := s.users.StripManualRights(ctx, user.ID); err != nil {
			return user, created, linked, err
		}
	}
	if err := s.users.ClearAccessLost(ctx, user.ID); err != nil {
		s.log.Warn("clearing the mark of an account failed", slog.String("error", err.Error()))
	}

	fresh, err := s.users.ByID(ctx, user.ID)
	if err != nil {
		return user, created, linked, err
	}
	return fresh, created, linked, nil
}

// linkCandidate looks for a local account that is the same person.
//
// An address only proves anything if the provider vouches for it; an
// unverified address is one the person typed in themselves. A local
// administrator is never a candidate: that account is what still opens the
// instance on the day the provider is down, and it must not come to depend
// on the provider.
//
// Earlier versions could also link by username. Where that rule is still
// configured it keeps working, with the same exception.
func (s *Service) linkCandidate(ctx context.Context, cfg Config, claims *identityClaims) (candidate *users.User, ambiguous bool, err error) {
	usable := func(found *users.User) (*users.User, error) {
		if found == nil || found.External() {
			return nil, nil
		}
		admin, err := s.users.IsSystemAdministrator(ctx, found.ID)
		if err != nil {
			return nil, err
		}
		if admin {
			s.log.Info("a local administrator account is never linked to the identity provider",
				slog.String("username", found.Username))
			return nil, nil
		}
		return found, nil
	}

	if cfg.LinksByEmail() && claims.Email != "" && claims.EmailVerified {
		found, count, err := s.users.LocalByEmailCount(ctx, claims.Email)
		if err != nil {
			return nil, false, err
		}
		if count > 1 {
			return nil, true, nil
		}
		if found, err = usable(found); err != nil || found != nil {
			return found, false, err
		}
	}

	if cfg.LinksByUsername() && claims.Username != "" {
		found, err := s.users.ByUsername(ctx, users.ExternalUsername(claims.Username, "", claims.Subject))
		if err != nil && !errors.Is(err, users.ErrNotFound) {
			return nil, false, err
		}
		if found, err = usable(found); err != nil || found != nil {
			return found, false, err
		}
	}
	return nil, false, nil
}

// rememberValues records the group paths and role names the provider
// reported, so the interface can offer them when the provider's directory
// cannot be read. Names only - who holds what is not kept beyond the
// memberships that are actually linked.
func (s *Service) rememberValues(ctx context.Context, kind string, values []string) {
	now := db.Now()
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || len(value) > 512 {
			continue
		}
		if _, err := s.db.ExecContext(ctx, `
			INSERT INTO sso_known_values (kind, value, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?)
			ON CONFLICT(kind, value) DO UPDATE SET last_seen_at = excluded.last_seen_at`,
			kind, value, now, now); err != nil {
			s.log.Debug("remembering a provider value failed", slog.String("error", err.Error()))
			return
		}
	}
}

// knownValues lists what has been reported at sign-ins so far.
func (s *Service) knownValues(ctx context.Context) ([]DirectoryEntry, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT kind, value FROM sso_known_values ORDER BY kind, LOWER(value)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := []DirectoryEntry{}
	for rows.Next() {
		entry := DirectoryEntry{Source: SourceSeen}
		if err := rows.Scan(&entry.Kind, &entry.Value); err != nil {
			return nil, err
		}
		result = append(result, entry)
	}
	return result, rows.Err()
}

// --- Claims ---------------------------------------------------------------

type identityClaims struct {
	Issuer  string
	Subject string
	// LegacySubject is the identifier an earlier version stored for the same
	// person, where it differs from Subject.
	LegacySubject string
	Username      string
	DisplayName   string
	Email         string
	EmailVerified bool
	SessionID     string
	AuthTime      time.Time
	Groups        []string
	groupsPresent bool
	// Roles are the roles the person holds at the provider as a whole,
	// ClientRoles those of this instance's client.
	Roles              []string
	ClientRoles        []string
	rolesPresent       bool
	clientRolesPresent bool
	// raw is what the identity token said, for the trial sign-in.
	raw map[string]any
}

// incomplete reports whether another source should be asked: the name is
// missing, or groups or roles that are configured to be read were not found.
func (c *identityClaims) incomplete(cfg Config) bool {
	if c.Username == "" || !c.groupsPresent {
		return true
	}
	if !cfg.UsesRoles() {
		return false
	}
	return (cfg.RolesClaim != "" && !c.rolesPresent) ||
		(cfg.ClientRolesClaim != "" && !c.clientRolesPresent)
}

func (c *identityClaims) identity() users.ExternalIdentity {
	return users.ExternalIdentity{
		Issuer: c.Issuer, Subject: c.Subject, Username: c.Username,
		DisplayName: c.DisplayName, Email: c.Email, EmailVerified: c.EmailVerified,
	}
}

// merge fills gaps with values from the userinfo endpoint. What the signed
// identity token says is never overwritten.
func (c *identityClaims) merge(other *identityClaims) {
	if c.Username == "" {
		c.Username = other.Username
	}
	if c.DisplayName == "" {
		c.DisplayName = other.DisplayName
	}
	if c.Email == "" {
		c.Email, c.EmailVerified = other.Email, other.EmailVerified
	}
	if !c.groupsPresent && other.groupsPresent {
		c.Groups, c.groupsPresent = other.Groups, true
	}
	if !c.rolesPresent && other.rolesPresent {
		c.Roles, c.rolesPresent = other.Roles, true
	}
	if !c.clientRolesPresent && other.clientRolesPresent {
		c.ClientRoles, c.clientRolesPresent = other.ClientRoles, true
	}
}

// groupsWithin returns the reported paths below the stem, normalised and
// without duplicates.
func (c *identityClaims) groupsWithin(base string) []string {
	seen := map[string]bool{}
	result := []string{}
	for _, raw := range c.Groups {
		path := users.NormalizeGroupPath(raw)
		if path == "" || !users.GroupPathWithin(path, base) {
			continue
		}
		key := strings.ToLower(path)
		if !seen[key] {
			seen[key] = true
			result = append(result, path)
		}
	}
	return result
}

func claimsFrom(cfg Config, issuer, subject string, all map[string]any) *identityClaims {
	claims := &identityClaims{
		Issuer: issuer, Subject: subject,
		Username:    pathClaim(all, cfg.UsernameClaim, "preferred_username"),
		DisplayName: pathClaim(all, cfg.NameClaim, "name"),
		Email:       pathClaim(all, cfg.EmailClaim, "email"),
		SessionID:   stringClaim(all, "sid"),
	}
	if claims.DisplayName == "" {
		claims.DisplayName = strings.TrimSpace(stringClaim(all, "given_name") + " " + stringClaim(all, "family_name"))
	}
	switch verified := all["email_verified"].(type) {
	case bool:
		claims.EmailVerified = verified
	case string:
		claims.EmailVerified = strings.EqualFold(verified, "true")
	}
	if cfg.Provider == ProviderEntra {
		// Entra does not vouch for addresses one by one. An account of the
		// configured tenant - which is checked before this point - counts.
		claims.EmailVerified = claims.Email != ""
	}
	if seconds, ok := numberClaim(all["auth_time"]); ok && seconds > 0 {
		claims.AuthTime = time.Unix(seconds, 0).UTC()
	}
	if raw, ok := lookupClaim(all, cfg.GroupsClaim); ok {
		claims.groupsPresent = true
		claims.Groups = stringList(raw)
	}
	if raw, ok := lookupClientClaim(all, cfg.RolesClaim, cfg.ClientID); ok {
		claims.rolesPresent = true
		claims.Roles = uniqueStrings(stringList(raw))
	}
	if raw, ok := lookupClientClaim(all, cfg.ClientRolesClaim, cfg.ClientID); ok {
		claims.clientRolesPresent = true
		claims.ClientRoles = uniqueStrings(stringList(raw))
	}
	return claims
}

// lookupClientClaim reads a claim whose place depends on the client id, such
// as resource_access → <client id> → roles. The client id is looked up as one
// key, because it may itself contain dots. A name without the placeholder is
// an ordinary claim.
func lookupClientClaim(all map[string]any, name, clientID string) (any, bool) {
	name = strings.TrimSpace(name)
	before, after, found := strings.Cut(name, clientPlaceholder)
	if !found {
		return lookupClaim(all, name)
	}

	var current any = all
	if before = strings.Trim(before, "."); before != "" {
		value, ok := lookupClaim(all, before)
		if !ok {
			return nil, false
		}
		current = value
	}
	object, ok := current.(map[string]any)
	if !ok {
		return nil, false
	}
	current, ok = object[clientID]
	if !ok {
		return nil, false
	}
	if after = strings.Trim(after, "."); after == "" {
		return current, true
	}
	object, ok = current.(map[string]any)
	if !ok {
		return nil, false
	}
	return lookupClaim(object, after)
}

func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}

// pathClaim reads a text claim by its configured name, falling back to the
// usual name when none is configured.
func pathClaim(all map[string]any, name, fallback string) string {
	if strings.TrimSpace(name) == "" {
		name = fallback
	}
	raw, ok := lookupClaim(all, name)
	if !ok {
		return ""
	}
	text, _ := raw.(string)
	return strings.TrimSpace(text)
}

func stringClaim(all map[string]any, key string) string {
	value, _ := all[key].(string)
	return strings.TrimSpace(value)
}

func numberClaim(value any) (int64, bool) {
	switch typed := value.(type) {
	case float64:
		return int64(typed), true
	case json.Number:
		parsed, err := typed.Int64()
		return parsed, err == nil
	case int64:
		return typed, true
	}
	return 0, false
}

// lookupClaim reads a claim by name. A name with dots is tried as written
// first and then as a path into nested objects, so both a claim literally
// called "my.groups" and one nested as resource_access → client → roles work.
func lookupClaim(all map[string]any, name string) (any, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, false
	}
	if value, ok := all[name]; ok {
		return value, true
	}
	var current any = all
	for _, part := range strings.Split(name, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = object[part]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

func stringList(raw any) []string {
	switch typed := raw.(type) {
	case []any:
		result := make([]string, 0, len(typed))
		for _, item := range typed {
			if text, ok := item.(string); ok && strings.TrimSpace(text) != "" {
				result = append(result, text)
			}
		}
		return result
	case []string:
		return typed
	case string:
		if strings.TrimSpace(typed) == "" {
			return nil
		}
		return []string{typed}
	}
	return nil
}

// --- Small helpers --------------------------------------------------------

func randomValue() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("no entropy available: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func hashValue(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

const timeLayout = "2006-01-02T15:04:05.000Z"

func formatTime(t time.Time) string { return t.UTC().Format(timeLayout) }

func parseTime(value string) time.Time {
	parsed, err := time.Parse(timeLayout, value)
	if err != nil {
		return time.Time{}
	}
	return parsed
}
