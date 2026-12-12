package sso

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
)

// Checking the connection, and switching the sign-in on.
//
// Saving stores what was typed. Whether it works is a separate question with
// a separate answer, and only a connection that was checked may be switched
// on. That is what keeps a typing mistake from locking everybody out the
// moment it is saved.

// CheckStep is the outcome of one part of the check.
type CheckStep struct {
	OK bool `json:"ok"`
	// Skipped means the step could not be carried out at all, which is not a
	// failure: a client without a service account cannot prove its secret by
	// itself.
	Skipped bool   `json:"skipped"`
	Detail  string `json:"detail,omitempty"`
}

// CheckResult is what "check connection" reports.
type CheckResult struct {
	At string `json:"at"`
	// OK is true when nothing that was tried failed.
	OK        bool      `json:"ok"`
	Discovery CheckStep `json:"discovery"`
	Client    CheckStep `json:"client"`
	// Directory is set when reading the directory is switched on.
	Directory *DirectoryStatus `json:"directory,omitempty"`

	ProviderLogout     bool `json:"provider_logout_supported"`
	BackchannelLogout  bool `json:"backchannel_logout_supported"`
	FrontchannelLogout bool `json:"frontchannel_logout_supported"`
}

// ActivationError says why the sign-in was not switched on. Its text is meant
// to be shown. NeedsLoginTest asks for a trial sign-in first.
type ActivationError struct {
	Message        string
	NeedsLoginTest bool
	Result         *CheckResult
}

func (e *ActivationError) Error() string { return e.Message }

// serviceToken asks the provider for a token of the client's own account.
func (s *Service) serviceToken(ctx context.Context, cfg Config, handle *providerHandle, scopes ...string) (*oauth2.Token, error) {
	secret, err := s.clientSecret(cfg)
	if err != nil {
		return nil, err
	}
	credentials := clientcredentials.Config{
		ClientID: cfg.ClientID, ClientSecret: secret,
		TokenURL: handle.provider.Endpoint().TokenURL, Scopes: scopes,
	}
	return credentials.Token(context.WithValue(ctx, oauth2.HTTPClient, handle.client))
}

// serviceScopes are the scopes the client asks for with its own account.
func serviceScopes(cfg Config) []string {
	if cfg.Provider == ProviderEntra {
		return []string{"https://graph.microsoft.com/.default"}
	}
	return nil
}

// Check tries the stored connection and remembers the outcome.
func (s *Service) Check(ctx context.Context) (Config, CheckResult, error) {
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return Config{}, CheckResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()

	result := CheckResult{At: db.Now()}
	result.Discovery, result.Client = s.checkConnection(ctx, cfg, &result)
	result.OK = result.Discovery.OK && (result.Client.OK || result.Client.Skipped)

	if result.Discovery.OK && cfg.DirectoryEnabled {
		// Asked through the ordinary path, so the reading also serves the
		// interface and the assignments are brought up to date.
		s.config.Store(&cfg)
		if snapshot := s.fetchAndStore(ctx, cfg, s.currentDirectory(cfg), 30*time.Second, true); snapshot != nil {
			status := snapshot.status
			result.Directory = &status
		}
	}

	encoded, err := json.Marshal(result)
	if err != nil {
		return Config{}, result, err
	}
	if _, err := s.db.ExecContext(ctx, `
		UPDATE sso_config
		   SET checked_at = ?, check_ok = ?, check_fingerprint = ?, check_result = ?
		 WHERE id = 'default'`,
		result.At, boolInt(result.OK), s.fingerprint(cfg), string(encoded)); err != nil {
		return Config{}, result, err
	}

	stored, err := s.loadConfig(ctx)
	if err != nil {
		return Config{}, result, err
	}
	s.config.Store(&stored)
	return stored, result, nil
}

func (s *Service) checkConnection(ctx context.Context, cfg Config, result *CheckResult) (discovery, client CheckStep) {
	client.Skipped = true

	issuer, err := ValidateIssuer(ctx, cfg.Issuer)
	if err != nil {
		discovery.Detail = err.Error()
		return discovery, client
	}
	if cfg.Provider == ProviderEntra && EntraTenant(issuer) == "" {
		discovery.Detail = i18n.TC(ctx, "sso.check.tenant_missing")
		return discovery, client
	}
	if cfg.Provider == ProviderKeycloak {
		if _, ok := keycloakAdminBase(issuer); !ok {
			discovery.Detail = i18n.TC(ctx, "sso.check.server_or_realm_missing")
			return discovery, client
		}
	}

	handle, err := s.discover(ctx, cfg, issuer)
	if err != nil {
		discovery.Detail = discoveryMessage(ctx, err)
		return discovery, client
	}
	discovery.OK = true
	discovery.Detail = issuer
	result.ProviderLogout = handle.endpoints.EndSession != ""
	result.BackchannelLogout = handle.endpoints.BackchannelLogoutSupport
	result.FrontchannelLogout = handle.endpoints.FrontchannelLogoutSupport

	switch {
	case cfg.ClientID == "":
		return discovery, CheckStep{Detail: i18n.TC(ctx, "sso.check.client_id_missing")}
	case !cfg.ClientSecretSet:
		return discovery, CheckStep{Detail: i18n.TC(ctx, "sso.check.client_secret_missing")}
	}

	if _, err := s.serviceToken(ctx, cfg, handle, serviceScopes(cfg)...); err != nil {
		return discovery, clientStep(ctx, err)
	}
	return discovery, CheckStep{OK: true}
}

// clientStep reads the answer to the client's own sign-in. Only a refusal of
// the client or its secret is a failure; a provider that does not let this
// client sign in by itself has said nothing about the secret.
func clientStep(ctx context.Context, err error) CheckStep {
	var retrieve *oauth2.RetrieveError
	if errors.As(err, &retrieve) {
		switch {
		case clientRefused(retrieve):
			return CheckStep{Detail: i18n.TC(ctx, "sso.check.client_rejected")}
		case oneOf(retrieve.ErrorCode, "unauthorized_client", "unsupported_grant_type", "access_denied"):
			return CheckStep{Skipped: true, Detail: i18n.TC(ctx, "sso.check.no_service_account")}
		}
		// Entra answers a wrong secret with invalid_client, a missing
		// permission with other codes. Anything that is not a clear refusal of
		// the secret leaves the question open.
		if strings.Contains(retrieve.ErrorDescription, "AADSTS7000215") ||
			strings.Contains(retrieve.ErrorDescription, "AADSTS7000222") {
			return CheckStep{Detail: i18n.TC(ctx, "sso.check.secret_rejected")}
		}
		return CheckStep{Skipped: true, Detail: i18n.TC(ctx, "sso.check.not_checkable", i18n.P{"reason": truncate(retrieve.ErrorCode, 80)})}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return CheckStep{Detail: i18n.TC(ctx, "sso.check.timeout")}
	}
	return CheckStep{Detail: i18n.TC(ctx, "sso.check.unreachable", i18n.P{"reason": truncate(err.Error(), 160)})}
}

// clientRefused reports whether the provider turned the client itself away:
// an unknown client or a wrong secret.
//
// Keycloak answers both that and "this client has no service account" with
// the same code, unauthorized_client. Only the description tells them apart,
// and mixing them up would let a wrong secret pass as "cannot be checked".
func clientRefused(retrieve *oauth2.RetrieveError) bool {
	if retrieve.ErrorCode == "invalid_client" {
		return true
	}
	description := strings.ToLower(retrieve.ErrorDescription)
	return retrieve.ErrorCode == "unauthorized_client" &&
		(strings.Contains(description, "invalid client") || strings.Contains(description, "client secret"))
}

// SetActive switches the sign-in on or off.
//
// Switching on runs the check first and only goes through if it succeeds. If
// the client could not prove its secret by itself, a trial sign-in with the
// same connection data has to have succeeded as well.
func (s *Service) SetActive(ctx context.Context, active bool, actor string) (Config, error) {
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return Config{}, err
	}

	if active {
		if s.publicURL == "" {
			return cfg, &ActivationError{Message: i18n.TC(ctx, "sso.check.public_url_missing")}
		}
		checked, result, err := s.Check(ctx)
		if err != nil {
			return cfg, err
		}
		cfg = checked
		switch {
		case !result.Discovery.OK:
			return cfg, &ActivationError{Message: result.Discovery.Detail, Result: &result}
		case !result.Client.OK && !result.Client.Skipped:
			return cfg, &ActivationError{Message: result.Client.Detail, Result: &result}
		case result.Client.Skipped && !cfg.LoginTested:
			return cfg, &ActivationError{
				Message:        i18n.TC(ctx, "sso.check.client_untested"),
				NeedsLoginTest: true, Result: &result,
			}
		}
	}

	mode := ModeDisabled
	if active {
		mode = modeFor(cfg.Behavior)
	}
	if _, err := s.db.ExecContext(ctx, `
		UPDATE sso_config SET mode = ?, updated_at = ?, updated_by = ? WHERE id = 'default'`,
		mode, db.Now(), strings.TrimSpace(actor)); err != nil {
		return cfg, err
	}
	return s.reload(ctx)
}
