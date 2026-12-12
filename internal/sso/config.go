// Package sso signs people in through an external OpenID Connect identity
// provider.
//
// What it deliberately is not: a second permission system. The provider says
// who somebody is, which of its groups they belong to and which of its roles
// they hold. What that means here is assigned in Zoneforge, on an ordinary
// Zoneforge group that is tied to group paths or roles of the provider.
// Nothing has to be modelled in advance; a path or role that is not tied to a
// group simply has no meaning here.
//
// The provider is only ever read. Zoneforge never writes to it. Signing in
// needs no administrative access; listing the provider's groups and roles for
// the interface does, and is therefore a separate switch (see directory.go).
package sso

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
	"zoneforge/internal/netguard"
	"zoneforge/internal/users"
)

const (
	ModeDisabled = "disabled"
	// ModeOptional offers the provider next to the local form. For instances
	// where some people have a provider account and others do not.
	ModeOptional = "optional"
	// ModeEnforced forwards the login page straight to the provider. The local
	// form stays reachable through the local link, for the accounts that are
	// not managed by the provider and for the day the provider is down.
	ModeEnforced = "enforced"

	// The provider profiles. OpenID Connect only standardises the sign-in;
	// groups, roles and reading a directory differ from provider to provider.
	ProviderKeycloak = "keycloak"
	ProviderEntra    = "entra"
	ProviderGeneric  = "generic"

	// What the login page does while the sign-in is switched on.
	BehaviorRedirect = "redirect"
	BehaviorButton   = "button"

	AccessAnyAccount   = "any_account"
	AccessMappedGroups = "mapped_groups"

	// Which assignments decide about group membership.
	SourcesGroupsAndRoles = "groups_and_roles"
	SourcesGroups         = "groups"
	SourcesRoles          = "roles"

	// clientPlaceholder stands for the client id in the claim of the client
	// roles. A client id may contain dots, so it cannot simply be written
	// into a dotted path.
	clientPlaceholder = "{client}"

	LinkNone  = "none"
	LinkEmail = "email"
	// LinkUsername and LinkUsernameOrEmail are rules of earlier versions. They
	// keep working where they are configured and are no longer offered.
	LinkUsername        = "username"
	LinkUsernameOrEmail = "username_or_email"

	maxRecheckMinutes   = 24 * 60
	maxSessionHoursCap  = 24 * 30
	maxClockSkewSeconds = 120
	maxOrphanDays       = 3650

	entraAuthority = "https://login.microsoftonline.com/"
)

// Config is the stored configuration. The client secret is never part of it:
// it is written through SaveInput and only ever read inside this package.
type Config struct {
	// Mode is the effective state: disabled while the sign-in is switched off,
	// otherwise what the login page does. Kept in this form because earlier
	// versions stored exactly this.
	Mode     string `json:"mode"`
	Provider string `json:"provider"`
	// Behavior is the chosen behaviour of the login page; it survives
	// switching the sign-in off.
	Behavior        string `json:"behavior"`
	ProviderName    string `json:"provider_name"`
	ButtonLabel     string `json:"button_label"`
	Issuer          string `json:"issuer"`
	ClientID        string `json:"client_id"`
	ClientSecretSet bool   `json:"client_secret_set"`
	SecretExpiresOn string `json:"secret_expires_on"`
	Scopes          string `json:"scopes"`
	GroupsClaim     string `json:"groups_claim"`
	GroupsBase      string `json:"groups_base"`
	// RolesClaim and ClientRolesClaim say where the roles are found in what
	// the provider reports.
	RolesClaim       string `json:"roles_claim"`
	ClientRolesClaim string `json:"client_roles_claim"`
	UsernameClaim    string `json:"username_claim"`
	NameClaim        string `json:"name_claim"`
	EmailClaim       string `json:"email_claim"`
	// MembershipSources switches group paths or roles off as a whole.
	MembershipSources string `json:"membership_sources"`
	// DirectoryEnabled lets Zoneforge list the provider's groups and roles.
	DirectoryEnabled     bool   `json:"directory_enabled"`
	DirectorySyncMinutes int    `json:"directory_sync_minutes"`
	AccessPolicy         string `json:"access_policy"`
	LinkPolicy           string `json:"link_policy"`
	AutoCreate           bool   `json:"auto_create"`
	OrphanAutoDelete     bool   `json:"orphan_auto_delete"`
	OrphanDays           int    `json:"orphan_days"`
	LocalLoginLinked     bool   `json:"local_login_linked"`
	// KeepManualRights leaves rights alone that an administrator gave to a
	// provider account by hand. Set for configurations of earlier versions.
	KeepManualRights bool `json:"keep_manual_rights"`
	// LegacyPaths says that the addresses of earlier versions are the ones
	// registered at the provider.
	LegacyPaths      bool   `json:"legacy_paths"`
	RecheckMinutes   int    `json:"recheck_minutes"`
	MaxSessionHours  int    `json:"max_session_hours"`
	ClockSkewSeconds int    `json:"clock_skew_seconds"`
	ProviderLogout   bool   `json:"provider_logout"`
	UpdatedAt        string `json:"updated_at"`
	UpdatedBy        string `json:"updated_by"`

	// The last check of the connection. CheckCurrent says whether it was run
	// for the connection data as they are stored now.
	CheckedAt     string       `json:"checked_at"`
	CheckOK       bool         `json:"check_ok"`
	CheckCurrent  bool         `json:"check_current"`
	Check         *CheckResult `json:"check,omitempty"`
	LoginTestedAt string       `json:"login_tested_at"`
	// LoginTested says whether a trial sign-in succeeded with the connection
	// data as they are stored now.
	LoginTested bool `json:"login_tested"`

	// Managed names the fields that are given by the environment of the
	// process. They take precedence and cannot be changed in the interface.
	Managed []string `json:"managed"`

	clientSecretCiphertext string
	envSecret              string
	checkFingerprint       string
	loginTestFingerprint   string
}

// UsesGroups reports whether assignments to group paths count.
func (c Config) UsesGroups() bool { return c.MembershipSources != SourcesRoles }

// UsesRoles reports whether assignments to roles count.
func (c Config) UsesRoles() bool { return c.MembershipSources != SourcesGroups }

// Enabled reports whether people can sign in through the provider at all.
func (c Config) Enabled() bool { return c.Mode == ModeOptional || c.Mode == ModeEnforced }

// Configured reports whether anything has been entered yet.
func (c Config) Configured() bool {
	return c.Issuer != "" || c.ClientID != "" || c.ClientSecretSet
}

// Status is the one-line state shown at the top of the settings.
func (c Config) Status() string {
	switch {
	case c.Enabled() && c.CheckedAt != "" && c.CheckCurrent && !c.CheckOK:
		return "active_check_failed"
	case c.Enabled():
		return "active"
	case c.Configured():
		return "saved"
	}
	return "not_configured"
}

// ProviderTypeName is how a profile is called.
func ProviderTypeName(provider string) string {
	switch provider {
	case ProviderEntra:
		return "Microsoft Entra ID"
	case ProviderGeneric:
		return "OpenID Connect"
	}
	return "Keycloak"
}

// DisplayName is how the provider is called in the interface.
func (c Config) DisplayName() string {
	if name := strings.TrimSpace(c.ProviderName); name != "" {
		return name
	}
	return ProviderTypeName(c.Provider)
}

// Button is the label of the sign-in button.
func (c Config) Button(ctx context.Context) string {
	if label := strings.TrimSpace(c.ButtonLabel); label != "" {
		return label
	}
	return i18n.TC(ctx, "sso.button.default", i18n.P{"provider": c.DisplayName()})
}

// LinksByEmail and LinksByUsername say how a first sign-in may find an
// existing local account.
func (c Config) LinksByEmail() bool {
	return c.LinkPolicy == LinkEmail || c.LinkPolicy == LinkUsernameOrEmail
}

func (c Config) LinksByUsername() bool {
	return c.LinkPolicy == LinkUsername || c.LinkPolicy == LinkUsernameOrEmail
}

func (c Config) managed(field string) bool {
	for _, name := range c.Managed {
		if name == field {
			return true
		}
	}
	return false
}

// defaultConfig is what a fresh instance starts with.
func defaultConfig() Config {
	return Config{
		Mode: ModeDisabled, Provider: ProviderKeycloak, Behavior: BehaviorButton,
		Scopes: "openid profile email", GroupsClaim: "groups",
		RolesClaim: "realm_access.roles", ClientRolesClaim: "resource_access." + clientPlaceholder + ".roles",
		UsernameClaim: "preferred_username", NameClaim: "name", EmailClaim: "email",
		MembershipSources: SourcesGroupsAndRoles,
		AccessPolicy:      AccessMappedGroups, LinkPolicy: LinkNone,
		AutoCreate: true, OrphanDays: 30, DirectorySyncMinutes: 60,
		RecheckMinutes: 15, MaxSessionHours: 12, ClockSkewSeconds: 60,
		ProviderLogout: true, Managed: []string{},
	}
}

// profileClaims are the claim names a profile starts with.
func profileClaims(provider string) (groups, roles, clientRoles string) {
	switch provider {
	case ProviderEntra:
		// Entra reports group object ids in "groups" and the roles of the
		// application in "roles". It has nothing like realm-wide roles.
		return "groups", "", "roles"
	case ProviderGeneric:
		return "groups", "", ""
	}
	return "groups", "realm_access.roles", "resource_access." + clientPlaceholder + ".roles"
}

// KeycloakIssuer builds the issuer from the server address and the realm.
func KeycloakIssuer(server, realm string) string {
	server = strings.TrimRight(strings.TrimSpace(server), "/")
	realm = strings.Trim(strings.TrimSpace(realm), "/")
	if server == "" && realm == "" {
		return ""
	}
	return server + "/realms/" + realm
}

// KeycloakParts splits an issuer into server address and realm.
func KeycloakParts(issuer string) (server, realm string) {
	issuer = strings.TrimRight(strings.TrimSpace(issuer), "/")
	index := strings.LastIndex(issuer, "/realms/")
	if index < 0 {
		return issuer, ""
	}
	return issuer[:index], issuer[index+len("/realms/"):]
}

// EntraIssuer builds the issuer of a tenant.
func EntraIssuer(tenant string) string {
	tenant = strings.Trim(strings.TrimSpace(tenant), "/")
	if tenant == "" {
		return ""
	}
	return entraAuthority + tenant + "/v2.0"
}

// EntraTenant reads the tenant from an issuer; empty if it is not one of
// Entra's.
func EntraTenant(issuer string) string {
	rest, ok := strings.CutPrefix(strings.TrimSpace(issuer), entraAuthority)
	if !ok {
		return ""
	}
	tenant, _, _ := strings.Cut(rest, "/")
	return tenant
}

// providerFromIssuer guesses the profile from the shape of an issuer.
func providerFromIssuer(issuer string) string {
	switch {
	case EntraTenant(issuer) != "":
		return ProviderEntra
	case strings.Contains(issuer, "/realms/"):
		return ProviderKeycloak
	}
	return ProviderGeneric
}

// SaveInput is what the settings form sends. Every field is optional: what is
// not sent stays as it is stored, so a client written for another version
// changes nothing it does not know. ClientSecret nil keeps the stored secret.
type SaveInput struct {
	// Mode is the field of earlier versions: it carried both the behaviour of
	// the login page and whether the sign-in is switched on.
	Mode         *string `json:"mode"`
	Provider     *string `json:"provider"`
	Behavior     *string `json:"behavior"`
	ProviderName *string `json:"provider_name"`
	ButtonLabel  *string `json:"button_label"`
	// The connection is sent in the form the profile asks for: server address
	// and realm, a tenant, or the issuer itself.
	Issuer               *string `json:"issuer"`
	ServerURL            *string `json:"server_url"`
	Realm                *string `json:"realm"`
	Tenant               *string `json:"tenant"`
	ClientID             *string `json:"client_id"`
	ClientSecret         *string `json:"client_secret"`
	SecretExpiresOn      *string `json:"secret_expires_on"`
	Scopes               *string `json:"scopes"`
	GroupsClaim          *string `json:"groups_claim"`
	GroupsBase           *string `json:"groups_base"`
	RolesClaim           *string `json:"roles_claim"`
	ClientRolesClaim     *string `json:"client_roles_claim"`
	UsernameClaim        *string `json:"username_claim"`
	NameClaim            *string `json:"name_claim"`
	EmailClaim           *string `json:"email_claim"`
	MembershipSources    *string `json:"membership_sources"`
	DirectoryEnabled     *bool   `json:"directory_enabled"`
	DirectorySyncMinutes *int    `json:"directory_sync_minutes"`
	AccessPolicy         *string `json:"access_policy"`
	LinkPolicy           *string `json:"link_policy"`
	AutoCreate           *bool   `json:"auto_create"`
	OrphanAutoDelete     *bool   `json:"orphan_auto_delete"`
	OrphanDays           *int    `json:"orphan_days"`
	LocalLoginLinked     *bool   `json:"local_login_linked"`
	KeepManualRights     *bool   `json:"keep_manual_rights"`
	LegacyPaths          *bool   `json:"legacy_paths"`
	RecheckMinutes       *int    `json:"recheck_minutes"`
	MaxSessionHours      *int    `json:"max_session_hours"`
	ClockSkewSeconds     *int    `json:"clock_skew_seconds"`
	ProviderLogout       *bool   `json:"provider_logout"`
	UpdatedBy            string  `json:"-"`
}

// ValidationError is a problem with the submitted configuration that the
// administrator can fix. Its text is meant to be shown.
type ValidationError struct{ Message string }

func (e *ValidationError) Error() string { return e.Message }

func invalid(message string) error {
	return &ValidationError{Message: message}
}

// ValidateIssuer accepts https only. Signing in over an unprotected
// connection would hand the authorization code and the tokens to anybody on
// the path. Plain http to the own machine is accepted solely where the guard
// allows the own machine at all, which is the case in tests and in the
// development build.
func ValidateIssuer(ctx context.Context, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", invalid(i18n.TC(ctx, "sso.error.url_missing"))
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return "", invalid(i18n.TC(ctx, "sso.error.url_invalid"))
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", invalid(i18n.TC(ctx, "sso.error.url_credentials"))
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(parsed.Hostname()) || !netguard.Default.LoopbackAllowed() {
			return "", invalid(i18n.TC(ctx, "sso.error.https_required"))
		}
	default:
		return "", invalid(i18n.TC(ctx, "sso.error.https_required"))
	}
	// The issuer is compared character by character with the value inside the
	// tokens; a trailing slash typed by habit must not break the sign-in.
	return strings.TrimRight(parsed.String(), "/"), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func normalizeScopes(raw string) string {
	seen := map[string]bool{"openid": true}
	result := []string{"openid"}
	for _, scope := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
		if !seen[scope] {
			seen[scope] = true
			result = append(result, scope)
		}
	}
	return strings.Join(result, " ")
}

func oneOf(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func text(target *string, value *string, max int) {
	if value != nil {
		*target = truncate(strings.TrimSpace(*value), max)
	}
}

func number(ctx context.Context, target *int, value *int, min, max int, labelKey string) error {
	if value == nil {
		return nil
	}
	if *value < min || *value > max {
		return invalid(i18n.TC(ctx, "sso.error.number_range", i18n.P{"label": i18n.TC(ctx, labelKey), "min": min, "max": max}))
	}
	*target = *value
	return nil
}

// apply merges what the form sent into the stored configuration.
//
// Saving is not switching on. Whatever is entered can be stored, complete or
// not - only values that cannot mean anything (an unknown profile, a number
// out of range) are turned away. Whether the connection works is found out by
// checking it, and that is what switching on asks for.
func (s *Service) apply(ctx context.Context, in SaveInput, current Config) (Config, error) {
	cfg := current

	if in.Provider != nil {
		provider := strings.TrimSpace(*in.Provider)
		if !oneOf(provider, ProviderKeycloak, ProviderEntra, ProviderGeneric) {
			return cfg, invalid(i18n.TC(ctx, "sso.error.unknown_provider", i18n.P{"value": provider}))
		}
		if provider != cfg.Provider {
			// Another profile reads groups and roles from other places. A form
			// sends every field back, so a claim still at the old profile's
			// value is not a choice of the administrator and must not undo the
			// switch; anything else sent is applied below as usual.
			oldGroups, oldRoles, oldClientRoles := profileClaims(cfg.Provider)
			cfg.GroupsClaim, cfg.RolesClaim, cfg.ClientRolesClaim = profileClaims(provider)
			for _, claim := range []struct {
				input       **string
				stored, old string
			}{
				{&in.GroupsClaim, current.GroupsClaim, oldGroups},
				{&in.RolesClaim, current.RolesClaim, oldRoles},
				{&in.ClientRolesClaim, current.ClientRolesClaim, oldClientRoles},
			} {
				if *claim.input == nil {
					continue
				}
				sent := strings.TrimSpace(**claim.input)
				if sent == strings.TrimSpace(claim.stored) || sent == claim.old {
					*claim.input = nil
				}
			}
		}
		cfg.Provider = provider
	}

	if !cfg.managed("issuer") {
		switch {
		case in.Issuer != nil:
			cfg.Issuer = truncate(strings.TrimSpace(*in.Issuer), 500)
		case cfg.Provider == ProviderKeycloak && (in.ServerURL != nil || in.Realm != nil):
			server, realm := KeycloakParts(cfg.Issuer)
			text(&server, in.ServerURL, 400)
			text(&realm, in.Realm, 100)
			cfg.Issuer = KeycloakIssuer(server, realm)
		case cfg.Provider == ProviderEntra && in.Tenant != nil:
			cfg.Issuer = EntraIssuer(truncate(*in.Tenant, 100))
		}
		// A well-formed address is stored in its one spelling; anything else is
		// kept as typed and reported by the check.
		if normalized, err := ValidateIssuer(ctx, cfg.Issuer); err == nil {
			cfg.Issuer = normalized
		}
	}
	if !cfg.managed("client_id") {
		text(&cfg.ClientID, in.ClientID, 200)
	}

	text(&cfg.ProviderName, in.ProviderName, 80)
	text(&cfg.ButtonLabel, in.ButtonLabel, 80)
	text(&cfg.RolesClaim, in.RolesClaim, 200)
	text(&cfg.ClientRolesClaim, in.ClientRolesClaim, 200)
	if in.Scopes != nil {
		cfg.Scopes = normalizeScopes(*in.Scopes)
	}
	if in.GroupsBase != nil {
		cfg.GroupsBase = users.NormalizeGroupPath(*in.GroupsBase)
	}
	for _, claim := range []struct {
		target *string
		value  *string
	}{
		{&cfg.GroupsClaim, in.GroupsClaim}, {&cfg.UsernameClaim, in.UsernameClaim},
		{&cfg.NameClaim, in.NameClaim}, {&cfg.EmailClaim, in.EmailClaim},
	} {
		// These have no meaningful empty value; an emptied field falls back to
		// what it was.
		if claim.value != nil && strings.TrimSpace(*claim.value) != "" {
			text(claim.target, claim.value, 200)
		}
	}

	if in.SecretExpiresOn != nil {
		day := strings.TrimSpace(*in.SecretExpiresOn)
		if day != "" {
			if _, err := time.Parse("2006-01-02", day); err != nil {
				return cfg, invalid(i18n.TC(ctx, "sso.error.expiry_invalid"))
			}
		}
		cfg.SecretExpiresOn = day
	}

	if in.MembershipSources != nil && strings.TrimSpace(*in.MembershipSources) != "" {
		cfg.MembershipSources = strings.TrimSpace(*in.MembershipSources)
	}
	if !oneOf(cfg.MembershipSources, SourcesGroupsAndRoles, SourcesGroups, SourcesRoles) {
		return cfg, invalid(i18n.TC(ctx, "sso.error.unknown_membership_sources", i18n.P{"value": cfg.MembershipSources}))
	}
	if in.AccessPolicy != nil && strings.TrimSpace(*in.AccessPolicy) != "" {
		cfg.AccessPolicy = strings.TrimSpace(*in.AccessPolicy)
	}
	if !oneOf(cfg.AccessPolicy, AccessAnyAccount, AccessMappedGroups) {
		return cfg, invalid(i18n.TC(ctx, "sso.error.unknown_access_policy", i18n.P{"value": cfg.AccessPolicy}))
	}
	if in.LinkPolicy != nil && strings.TrimSpace(*in.LinkPolicy) != "" {
		cfg.LinkPolicy = strings.TrimSpace(*in.LinkPolicy)
	}
	if !oneOf(cfg.LinkPolicy, LinkNone, LinkUsername, LinkEmail, LinkUsernameOrEmail) {
		return cfg, invalid(i18n.TC(ctx, "sso.error.unknown_link_policy", i18n.P{"value": cfg.LinkPolicy}))
	}

	for _, flag := range []struct {
		target *bool
		value  *bool
	}{
		{&cfg.DirectoryEnabled, in.DirectoryEnabled}, {&cfg.AutoCreate, in.AutoCreate},
		{&cfg.OrphanAutoDelete, in.OrphanAutoDelete}, {&cfg.LocalLoginLinked, in.LocalLoginLinked},
		{&cfg.KeepManualRights, in.KeepManualRights}, {&cfg.LegacyPaths, in.LegacyPaths},
		{&cfg.ProviderLogout, in.ProviderLogout},
	} {
		if flag.value != nil {
			*flag.target = *flag.value
		}
	}

	if err := number(ctx, &cfg.RecheckMinutes, in.RecheckMinutes, 0, maxRecheckMinutes, "sso.validation_label.recheck_minutes"); err != nil {
		return cfg, err
	}
	if err := number(ctx, &cfg.DirectorySyncMinutes, in.DirectorySyncMinutes, 0, maxRecheckMinutes, "sso.validation_label.directory_sync_minutes"); err != nil {
		return cfg, err
	}
	if err := number(ctx, &cfg.MaxSessionHours, in.MaxSessionHours, 1, maxSessionHoursCap, "sso.validation_label.max_session_hours"); err != nil {
		return cfg, err
	}
	if err := number(ctx, &cfg.ClockSkewSeconds, in.ClockSkewSeconds, 0, maxClockSkewSeconds, "sso.validation_label.clock_skew_seconds"); err != nil {
		return cfg, err
	}
	if err := number(ctx, &cfg.OrphanDays, in.OrphanDays, 1, maxOrphanDays, "sso.validation_label.orphan_days"); err != nil {
		return cfg, err
	}

	// The behaviour of the login page. The field of earlier versions carries
	// it too; whether it also switches the sign-in on or off is the caller's
	// business (see Save).
	if in.Behavior != nil {
		cfg.Behavior = strings.TrimSpace(*in.Behavior)
	} else if in.Mode != nil {
		switch strings.TrimSpace(*in.Mode) {
		case ModeEnforced:
			cfg.Behavior = BehaviorRedirect
		case ModeOptional:
			cfg.Behavior = BehaviorButton
		case ModeDisabled, "":
		default:
			return cfg, invalid(i18n.TC(ctx, "sso.error.unknown_mode", i18n.P{"value": *in.Mode}))
		}
	}
	if !oneOf(cfg.Behavior, BehaviorRedirect, BehaviorButton) {
		return cfg, invalid(i18n.TC(ctx, "sso.error.unknown_behavior", i18n.P{"value": cfg.Behavior}))
	}
	if cfg.Enabled() {
		cfg.Mode = modeFor(cfg.Behavior)
	}

	cfg.UpdatedBy = strings.TrimSpace(in.UpdatedBy)
	return cfg, nil
}

func modeFor(behavior string) string {
	if behavior == BehaviorRedirect {
		return ModeEnforced
	}
	return ModeOptional
}

func secretContext() string { return "sso:client-secret" }

// Environment holds the values given to the process from outside. They take
// precedence over what is stored, so a deployment can keep the secret in a
// secret file and out of the database.
type Environment struct {
	Issuer       string
	ClientID     string
	ClientSecret string
}

// SetEnvironment hands the service the values from the environment. To be
// called once, before the service is used.
func (s *Service) SetEnvironment(env Environment) {
	env.Issuer = strings.TrimSpace(env.Issuer)
	env.ClientID = strings.TrimSpace(env.ClientID)
	env.ClientSecret = strings.TrimSpace(env.ClientSecret)
	s.env = env
	s.config.Store(nil)
}

// Config returns the stored configuration. It is kept in memory because the
// login path asks for it on every local sign-in; Save replaces the copy.
func (s *Service) Config(ctx context.Context) (Config, error) {
	if cached := s.config.Load(); cached != nil {
		return *cached, nil
	}
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return Config{}, err
	}
	s.config.Store(&cfg)
	return cfg, nil
}

const configColumns = `mode, provider_type, behavior, provider_name, button_label, issuer, client_id,
       client_secret_ciphertext, secret_expires_on, scopes, groups_claim, groups_base,
       roles_claim, client_roles_claim, username_claim, name_claim, email_claim,
       membership_sources, directory_enabled, directory_sync_minutes,
       access_policy, link_policy, auto_create, orphan_auto_delete, orphan_days,
       local_login_linked, keep_manual_rights, legacy_paths,
       recheck_minutes, max_session_hours, clock_skew_seconds, provider_logout,
       checked_at, check_ok, check_fingerprint, check_result,
       login_tested_at, login_test_fingerprint, updated_at, updated_by`

func (s *Service) loadConfig(ctx context.Context) (Config, error) {
	cfg := defaultConfig()
	var directory, autoCreate, orphanDelete, localLinked, keepManual, legacy, providerLogout, checkOK int
	var checkResult string
	err := s.db.QueryRowContext(ctx, "SELECT "+configColumns+" FROM sso_config WHERE id = 'default'").Scan(
		&cfg.Mode, &cfg.Provider, &cfg.Behavior, &cfg.ProviderName, &cfg.ButtonLabel, &cfg.Issuer, &cfg.ClientID,
		&cfg.clientSecretCiphertext, &cfg.SecretExpiresOn, &cfg.Scopes, &cfg.GroupsClaim, &cfg.GroupsBase,
		&cfg.RolesClaim, &cfg.ClientRolesClaim, &cfg.UsernameClaim, &cfg.NameClaim, &cfg.EmailClaim,
		&cfg.MembershipSources, &directory, &cfg.DirectorySyncMinutes,
		&cfg.AccessPolicy, &cfg.LinkPolicy, &autoCreate, &orphanDelete, &cfg.OrphanDays,
		&localLinked, &keepManual, &legacy,
		&cfg.RecheckMinutes, &cfg.MaxSessionHours, &cfg.ClockSkewSeconds, &providerLogout,
		&cfg.CheckedAt, &checkOK, &cfg.checkFingerprint, &checkResult,
		&cfg.LoginTestedAt, &cfg.loginTestFingerprint, &cfg.UpdatedAt, &cfg.UpdatedBy)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return Config{}, err
	default:
		cfg.DirectoryEnabled = directory != 0
		cfg.AutoCreate = autoCreate != 0
		cfg.OrphanAutoDelete = orphanDelete != 0
		cfg.LocalLoginLinked = localLinked != 0
		cfg.KeepManualRights = keepManual != 0
		cfg.LegacyPaths = legacy != 0
		cfg.ProviderLogout = providerLogout != 0
		cfg.CheckOK = checkOK != 0
		if checkResult != "" {
			var result CheckResult
			if json.Unmarshal([]byte(checkResult), &result) == nil {
				cfg.Check = &result
			}
		}
	}

	// What the environment gives wins over what is stored.
	if s.env.Issuer != "" {
		cfg.Issuer = strings.TrimRight(s.env.Issuer, "/")
		cfg.Provider = providerFromIssuer(cfg.Issuer)
		cfg.Managed = append(cfg.Managed, "issuer")
	}
	if s.env.ClientID != "" {
		cfg.ClientID = s.env.ClientID
		cfg.Managed = append(cfg.Managed, "client_id")
	}
	if s.env.ClientSecret != "" {
		cfg.envSecret = s.env.ClientSecret
		cfg.Managed = append(cfg.Managed, "client_secret")
	}
	cfg.ClientSecretSet = cfg.clientSecretCiphertext != "" || cfg.envSecret != ""

	if cfg.Enabled() {
		cfg.Behavior = BehaviorButton
		if cfg.Mode == ModeEnforced {
			cfg.Behavior = BehaviorRedirect
		}
	}

	fingerprint := s.fingerprint(cfg)
	cfg.CheckCurrent = cfg.checkFingerprint != "" && cfg.checkFingerprint == fingerprint
	cfg.LoginTested = cfg.loginTestFingerprint != "" && cfg.loginTestFingerprint == fingerprint
	return cfg, nil
}

// fingerprint identifies the connection data a check was run for. It changes
// with the provider, the client and the secret, and says nothing about them.
func (s *Service) fingerprint(cfg Config) string {
	secret, _ := s.clientSecret(cfg)
	return hashValue(strings.Join([]string{
		"v1", cfg.Provider, cfg.Issuer, cfg.ClientID, hashValue(secret),
	}, "\x00"))
}

// Save stores the configuration. It does not switch the sign-in on or off -
// with one exception: a client of an earlier version says both in one field,
// and for it the change of state is carried out as well, under the same rule
// as everywhere (see SetActive).
func (s *Service) Save(ctx context.Context, in SaveInput) (Config, error) {
	current, err := s.loadConfig(ctx)
	if err != nil {
		return Config{}, err
	}

	ciphertext := current.clientSecretCiphertext
	if in.ClientSecret != nil {
		ciphertext = ""
		if secret := strings.TrimSpace(*in.ClientSecret); secret != "" {
			ciphertext, err = s.keyring.Encrypt([]byte(secret), secretContext())
			if err != nil {
				return Config{}, err
			}
		}
	}

	cfg, err := s.apply(ctx, in, current)
	if err != nil {
		return Config{}, err
	}
	cfg.clientSecretCiphertext = ciphertext
	if err := s.store(ctx, cfg); err != nil {
		return Config{}, err
	}

	stored, err := s.reload(ctx)
	if err != nil {
		return Config{}, err
	}

	if in.Mode != nil {
		wanted := strings.TrimSpace(*in.Mode) != ModeDisabled && strings.TrimSpace(*in.Mode) != ""
		if wanted != stored.Enabled() {
			return s.SetActive(ctx, wanted, cfg.UpdatedBy)
		}
	}
	return stored, nil
}

// reload drops everything that was derived from the previous configuration
// and reads it again.
func (s *Service) reload(ctx context.Context) (Config, error) {
	// The provider handle and the directory belong to the old issuer and
	// client.
	s.dropProvider()
	s.dropDirectory()
	stored, err := s.loadConfig(ctx)
	if err != nil {
		return Config{}, err
	}
	s.config.Store(&stored)
	return stored, nil
}

func (s *Service) store(ctx context.Context, cfg Config) error {
	// The environment's values are never written back: taking them away must
	// bring back what was stored.
	issuer, clientID := cfg.Issuer, cfg.ClientID
	if cfg.managed("issuer") || cfg.managed("client_id") {
		var storedIssuer, storedClient string
		err := s.db.QueryRowContext(ctx,
			"SELECT issuer, client_id FROM sso_config WHERE id = 'default'").Scan(&storedIssuer, &storedClient)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if cfg.managed("issuer") {
			issuer = storedIssuer
		}
		if cfg.managed("client_id") {
			clientID = storedClient
		}
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sso_config
			(id, mode, provider_type, behavior, provider_name, button_label, issuer, client_id,
			 client_secret_ciphertext, secret_expires_on, scopes, groups_claim, groups_base,
			 roles_claim, client_roles_claim, username_claim, name_claim, email_claim,
			 membership_sources, directory_enabled, directory_sync_minutes,
			 access_policy, link_policy, auto_create, orphan_auto_delete, orphan_days,
			 local_login_linked, keep_manual_rights, legacy_paths,
			 recheck_minutes, max_session_hours, clock_skew_seconds, provider_logout,
			 updated_at, updated_by)
		VALUES ('default', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			mode = excluded.mode,
			provider_type = excluded.provider_type,
			behavior = excluded.behavior,
			provider_name = excluded.provider_name,
			button_label = excluded.button_label,
			issuer = excluded.issuer,
			client_id = excluded.client_id,
			client_secret_ciphertext = excluded.client_secret_ciphertext,
			secret_expires_on = excluded.secret_expires_on,
			scopes = excluded.scopes,
			groups_claim = excluded.groups_claim,
			groups_base = excluded.groups_base,
			roles_claim = excluded.roles_claim,
			client_roles_claim = excluded.client_roles_claim,
			username_claim = excluded.username_claim,
			name_claim = excluded.name_claim,
			email_claim = excluded.email_claim,
			membership_sources = excluded.membership_sources,
			directory_enabled = excluded.directory_enabled,
			directory_sync_minutes = excluded.directory_sync_minutes,
			access_policy = excluded.access_policy,
			link_policy = excluded.link_policy,
			auto_create = excluded.auto_create,
			orphan_auto_delete = excluded.orphan_auto_delete,
			orphan_days = excluded.orphan_days,
			local_login_linked = excluded.local_login_linked,
			keep_manual_rights = excluded.keep_manual_rights,
			legacy_paths = excluded.legacy_paths,
			recheck_minutes = excluded.recheck_minutes,
			max_session_hours = excluded.max_session_hours,
			clock_skew_seconds = excluded.clock_skew_seconds,
			provider_logout = excluded.provider_logout,
			updated_at = excluded.updated_at,
			updated_by = excluded.updated_by`,
		cfg.Mode, cfg.Provider, cfg.Behavior, cfg.ProviderName, cfg.ButtonLabel, issuer, clientID,
		cfg.clientSecretCiphertext, cfg.SecretExpiresOn, cfg.Scopes, cfg.GroupsClaim, cfg.GroupsBase,
		cfg.RolesClaim, cfg.ClientRolesClaim, cfg.UsernameClaim, cfg.NameClaim, cfg.EmailClaim,
		cfg.MembershipSources, boolInt(cfg.DirectoryEnabled), cfg.DirectorySyncMinutes,
		cfg.AccessPolicy, cfg.LinkPolicy, boolInt(cfg.AutoCreate), boolInt(cfg.OrphanAutoDelete), cfg.OrphanDays,
		boolInt(cfg.LocalLoginLinked), boolInt(cfg.KeepManualRights), boolInt(cfg.LegacyPaths),
		cfg.RecheckMinutes, cfg.MaxSessionHours, cfg.ClockSkewSeconds, boolInt(cfg.ProviderLogout),
		db.Now(), cfg.UpdatedBy)
	return err
}

func (s *Service) clientSecret(cfg Config) (string, error) {
	if cfg.envSecret != "" {
		return cfg.envSecret, nil
	}
	if cfg.clientSecretCiphertext == "" {
		return "", nil
	}
	raw, err := s.keyring.Decrypt(cfg.clientSecretCiphertext, secretContext())
	if err != nil {
		return "", fmt.Errorf("decrypting the client secret: %w", err)
	}
	return string(raw), nil
}

// SecretExpiryWarning returns the day the client secret runs out, if that is
// at most thirty days away or already past. Empty otherwise.
func (c Config) SecretExpiryWarning(now time.Time) string {
	if c.SecretExpiresOn == "" {
		return ""
	}
	day, err := time.Parse("2006-01-02", c.SecretExpiresOn)
	if err != nil || day.Sub(now) > 30*24*time.Hour {
		return ""
	}
	return c.SecretExpiresOn
}

// PublicInfo is what the login page may know before anybody is signed in.
type PublicInfo struct {
	Enabled      bool   `json:"enabled"`
	Mode         string `json:"mode"`
	ProviderName string `json:"provider_name"`
	ButtonLabel  string `json:"button_label"`
}

// Public returns the part of the configuration the login page needs.
func (s *Service) Public(ctx context.Context) PublicInfo {
	cfg, err := s.Config(ctx)
	if err != nil || !cfg.Enabled() {
		return PublicInfo{Mode: ModeDisabled}
	}
	return PublicInfo{
		Enabled: true, Mode: cfg.Mode,
		ProviderName: cfg.DisplayName(), ButtonLabel: cfg.Button(ctx),
	}
}

// LocalLoginAllowed is the policy the login path asks: may this account sign
// in with a local password or passkey?
//
// An account the provider owns may not. Otherwise blocking somebody at the
// provider would not keep them out: the old local password would still open
// the door. Earlier versions let an administrator allow it; where that is
// configured it keeps working.
//
// While the sign-in is switched off the question does not arise. That is what
// keeps an instance usable if the feature is turned off again.
func (s *Service) LocalLoginAllowed(ctx context.Context, user *users.User) bool {
	if user == nil || !user.External() {
		return true
	}
	cfg, err := s.Config(ctx)
	if err != nil {
		// Unreadable configuration must not open a path that may be closed.
		return false
	}
	return !cfg.Enabled() || cfg.LocalLoginLinked
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func truncate(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max]
}
