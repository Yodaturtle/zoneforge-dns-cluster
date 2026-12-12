package sso

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"zoneforge/internal/db"
	"zoneforge/internal/users"
)

// The trial sign-in.
//
// An administrator signs in at the provider in a second window, and nothing
// happens: no session, no account, no change. What comes back is what a real
// sign-in would have done - which claims arrived, which groups and roles were
// read from them, which assignments matched and what the person could do.
// It answers the questions that otherwise only a locked-out colleague asks.
//
// No token is kept; the claims are what the provider chose to tell this
// client about the person who signed in.

// loginTestLifetime is how long an outcome is kept for the administrator.
const loginTestLifetime = 15 * time.Minute

// LoginTestAssignment is an assignment that matched.
type LoginTestAssignment struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Group string `json:"group"`
}

// LoginTestGroup is a group the person would belong to, with what it grants.
type LoginTestGroup struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	SystemAdmin      bool   `json:"system_admin"`
	GlobalZoneAccess bool   `json:"global_zone_access"`
	Zones            int    `json:"zones"`
}

// LoginTestResult is the outcome of a trial sign-in.
type LoginTestResult struct {
	At string `json:"at"`
	// OK says the sign-in itself worked: the provider answered and its token
	// was accepted. Whether the person would get in is Outcome.
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
	ErrorDetail string `json:"error_detail,omitempty"`

	Subject       string         `json:"subject"`
	Username      string         `json:"username"`
	DisplayName   string         `json:"display_name"`
	Email         string         `json:"email"`
	EmailVerified bool           `json:"email_verified"`
	Claims        map[string]any `json:"claims"`
	Groups        []string       `json:"groups"`
	Roles         []string       `json:"roles"`
	ClientRoles   []string       `json:"client_roles"`

	Assignments []LoginTestAssignment `json:"assignments"`
	Memberships []LoginTestGroup      `json:"memberships"`

	// Outcome is existing | link | create | reject; Account the account that
	// is or would be used; Reason the code of a rejection.
	Outcome string `json:"outcome"`
	Account string `json:"account"`
	Reason  string `json:"reason,omitempty"`
}

// hiddenClaims are parts of an identity token that say nothing about the
// person and are of use only to whoever holds the token.
var hiddenClaims = map[string]bool{
	"nonce": true, "at_hash": true, "c_hash": true, "s_hash": true, "jti": true,
	"sid": true, "session_state": true, "aio": true, "rh": true, "uti": true,
}

func (s *Service) storeLoginTest(ctx context.Context, sessionID string, result LoginTestResult) error {
	encoded, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, _ = s.db.ExecContext(ctx, "DELETE FROM sso_login_tests WHERE created_at < ?",
		formatTime(time.Now().Add(-loginTestLifetime)))
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO sso_login_tests (session_id, result, created_at) VALUES (?, ?, ?)
		ON CONFLICT(session_id) DO UPDATE SET result = excluded.result, created_at = excluded.created_at`,
		sessionID, string(encoded), formatTime(time.Now()))
	return err
}

// ClearLoginTest forgets the outcome kept for a session, before a new trial.
func (s *Service) ClearLoginTest(ctx context.Context, sessionID string) {
	_, _ = s.db.ExecContext(ctx, "DELETE FROM sso_login_tests WHERE session_id = ?", sessionID)
}

// LoginTest returns the outcome of the trial sign-in started from a session,
// or nil while there is none.
func (s *Service) LoginTest(ctx context.Context, sessionID string) (*LoginTestResult, error) {
	var encoded, created string
	err := s.db.QueryRowContext(ctx,
		"SELECT result, created_at FROM sso_login_tests WHERE session_id = ?", sessionID).Scan(&encoded, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if time.Since(parseTime(created)) > loginTestLifetime {
		return nil, nil
	}
	var result LoginTestResult
	if err := json.Unmarshal([]byte(encoded), &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// testFailure records a trial sign-in that did not get as far as a verified
// identity, and passes the error on. For any other purpose it does nothing.
func (s *Service) testFailure(ctx context.Context, cfg Config, pending *pendingState, failure error) error {
	if pending.purpose != PurposeTest || pending.sessionID == "" {
		return failure
	}
	result := LoginTestResult{At: db.Now(), Error: "sso_failed"}
	var flow *FlowError
	if errors.As(failure, &flow) {
		result.Error, result.ErrorDetail = flow.Code, flow.Detail
	}
	if err := s.storeLoginTest(ctx, pending.sessionID, result); err != nil {
		s.log.Warn("keeping the outcome of a trial sign-in failed", "error", err.Error())
	}
	return failure
}

// completeTest works out what the sign-in would do and keeps the answer for
// the administrator who started it.
func (s *Service) completeTest(ctx context.Context, cfg Config, pending *pendingState, claims *identityClaims) error {
	if pending.sessionID == "" {
		return flowError(CodeStateInvalid, "trial sign-in without a session")
	}

	result := LoginTestResult{
		At: db.Now(), OK: true,
		Subject: claims.Subject, Username: claims.Username, DisplayName: claims.DisplayName,
		Email: claims.Email, EmailVerified: claims.EmailVerified,
		Claims: map[string]any{}, Groups: orEmpty(claims.Groups),
		Roles: orEmpty(claims.Roles), ClientRoles: orEmpty(claims.ClientRoles),
		Assignments: []LoginTestAssignment{}, Memberships: []LoginTestGroup{},
	}
	for name, value := range claims.raw {
		if !hiddenClaims[name] {
			result.Claims[name] = value
		}
	}

	decision, err := s.decide(ctx, cfg, claims)
	if err != nil {
		return err
	}

	groups, err := s.users.ListGroups(ctx)
	if err != nil {
		return err
	}
	byID := map[string]users.Group{}
	for _, group := range groups {
		byID[group.ID] = group
	}
	for _, link := range decision.Links {
		result.Assignments = append(result.Assignments, LoginTestAssignment{
			Kind: link.Kind, Value: link.Value, Group: byID[link.GroupID].Name,
		})
	}
	for _, id := range decision.Matched {
		group := byID[id]
		result.Memberships = append(result.Memberships, LoginTestGroup{
			ID: id, Name: group.Name, SystemAdmin: group.SystemAdmin,
			GlobalZoneAccess: group.GlobalZoneAccess, Zones: len(group.ZoneIDs),
		})
	}
	sort.Slice(result.Memberships, func(i, j int) bool {
		return strings.ToLower(result.Memberships[i].Name) < strings.ToLower(result.Memberships[j].Name)
	})

	result.Outcome = decision.Action
	switch decision.Action {
	case actionExisting:
		result.Account = decision.Existing.Username
	case actionLink:
		result.Account = decision.Candidate.Username
	case actionCreate:
		result.Account = decision.Username
	case actionReject:
		result.Reason = decision.Reject.Code
		if decision.Existing != nil {
			result.Account = decision.Existing.Username
		}
	}

	if err := s.storeLoginTest(ctx, pending.sessionID, result); err != nil {
		return err
	}

	// The connection has now carried a sign-in from start to end. That is the
	// proof switching on asks for when the client cannot prove its secret by
	// itself.
	if _, err := s.db.ExecContext(ctx, `
		UPDATE sso_config SET login_tested_at = ?, login_test_fingerprint = ? WHERE id = 'default'`,
		result.At, s.fingerprint(cfg)); err != nil {
		return err
	}
	if stored, err := s.loadConfig(ctx); err == nil {
		s.config.Store(&stored)
	}
	return nil
}

func orEmpty(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
