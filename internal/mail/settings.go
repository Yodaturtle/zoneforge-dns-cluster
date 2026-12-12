package mail

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/mail"
	"sort"
	"strings"
	"time"

	"zoneforge/internal/db"
)

// Operating modes.
const (
	ModeOff        = "off"
	ModeSimulation = "simulation"
	ModeLive       = "live"
)

// Transports.
const (
	TransportSMTP      = "smtp"
	TransportM365App   = "m365_app"
	TransportMSAccount = "ms_account"
)

// Routes of a connected Microsoft account.
const (
	RouteGraph = "graph"
	RouteSMTP  = "smtp"
)

// Status of the connection, shown at the top of the settings.
const (
	StatusNotConfigured   = "not_configured"
	StatusSavedInactive   = "saved_inactive"
	StatusActive          = "active"
	StatusActiveCheckFail = "active_check_failed"
)

// MaxLogRetentionDays is the longest period the mail log can be limited to.
const MaxLogRetentionDays = 3650

// DefaultLogRetentionDays is how long mail log entries are kept unless the
// administrator sets otherwise.
const DefaultLogRetentionDays = 90

// Key contexts of the encrypted values. The SMTP password keeps the context
// of earlier versions so its ciphertext could be taken over as it was.
const (
	contextSMTPPassword   = "notify:smtp:password"
	contextM365Secret     = "mail:m365:client_secret"
	contextAccountSecret  = "mail:account:client_secret"
	contextRefreshToken   = "mail:account:refresh_token"
	contextQueuedMessage  = "mail:queue:"
	defaultAccountTypeKey = "organizations"
)

// EnvSecrets are secrets given through the environment. They take
// precedence over stored values and cannot be changed in the interface.
type EnvSecrets struct {
	SMTPPassword        string
	M365ClientSecret    string
	AccountClientSecret string
}

// Settings is what the interface sees. Secrets are reported only as set or
// not set.
type Settings struct {
	Mode             string          `json:"mode"`
	Transport        string          `json:"transport"`
	FromEmail        string          `json:"from_email"`
	FromName         string          `json:"from_name"`
	ReplyTo          string          `json:"reply_to"`
	SMTP             SMTPSettings    `json:"smtp"`
	M365             M365Settings    `json:"m365"`
	Account          AccountSettings `json:"account"`
	LogRetentionDays int             `json:"log_retention_days"`
	LastCheck        LastCheck       `json:"last_check"`
	Status           string          `json:"status"`
	Configured       bool            `json:"configured"`
	CallbackURL      string          `json:"callback_url"`
	UpdatedAt        string          `json:"updated_at"`
	UpdatedBy        string          `json:"updated_by"`
}

type SMTPSettings struct {
	Host            string `json:"host"`
	Port            int    `json:"port"`
	Security        string `json:"security"`
	Auth            bool   `json:"auth"`
	Username        string `json:"username"`
	PasswordSet     bool   `json:"password_set"`
	PasswordFromEnv bool   `json:"password_from_env"`
}

type M365Settings struct {
	TenantID        string `json:"tenant_id"`
	ClientID        string `json:"client_id"`
	SecretSet       bool   `json:"secret_set"`
	SecretFromEnv   bool   `json:"secret_from_env"`
	SecretExpiresOn string `json:"secret_expires_on"`
	ObjectID        string `json:"object_id"`
}

type AccountSettings struct {
	AccountType      string `json:"account_type"`
	ClientID         string `json:"client_id"`
	SecretSet        bool   `json:"secret_set"`
	SecretFromEnv    bool   `json:"secret_from_env"`
	SecretExpiresOn  string `json:"secret_expires_on"`
	Route            string `json:"route"`
	SMTPHost         string `json:"smtp_host"`
	Connected        bool   `json:"connected"`
	Account          string `json:"account"`
	ConnectedRoute   string `json:"connected_route"`
	ConnectedAt      string `json:"connected_at"`
	TokenRefreshedAt string `json:"token_refreshed_at"`
	TokenExpired     bool   `json:"token_expired"`
}

type LastCheck struct {
	At      string `json:"at"`
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

// stored is the full row, including the encrypted values.
type stored struct {
	Settings
	smtpPasswordCiphertext  string
	m365SecretCiphertext    string
	accountSecretCiphertext string
	refreshTokenCiphertext  string
}

// Input changes the settings. A nil secret keeps the stored one; an empty
// string removes it.
type Input struct {
	Transport        string  `json:"transport"`
	FromEmail        string  `json:"from_email"`
	FromName         string  `json:"from_name"`
	ReplyTo          string  `json:"reply_to"`
	SMTPHost         string  `json:"smtp_host"`
	SMTPPort         int     `json:"smtp_port"`
	SMTPSecurity     string  `json:"smtp_security"`
	SMTPAuth         bool    `json:"smtp_auth"`
	SMTPUsername     string  `json:"smtp_username"`
	SMTPPassword     *string `json:"smtp_password"`
	M365TenantID     string  `json:"m365_tenant_id"`
	M365ClientID     string  `json:"m365_client_id"`
	M365Secret       *string `json:"m365_client_secret"`
	M365SecretExpiry string  `json:"m365_secret_expires_on"`
	M365ObjectID     string  `json:"m365_object_id"`
	AccountType      string  `json:"account_type"`
	AccountClientID  string  `json:"account_client_id"`
	AccountSecret    *string `json:"account_client_secret"`
	AccountExpiry    string  `json:"account_secret_expires_on"`
	AccountRoute     string  `json:"account_route"`
	AccountSMTPHost  string  `json:"account_smtp_host"`
}

// SaveResult tells what changed. ConnectionChanged is set when values that
// decide how messages leave the instance changed.
type SaveResult struct {
	Settings          Settings `json:"settings"`
	ChangedAreas      []string `json:"changed_areas"`
	ConnectionChanged bool     `json:"connection_changed"`
	ReconnectNeeded   bool     `json:"reconnect_needed"`
}

const selectColumns = `
	mode, transport, from_email, from_name, reply_to,
	smtp_host, smtp_port, smtp_security, smtp_auth, smtp_username, smtp_password_ciphertext,
	m365_tenant_id, m365_client_id, m365_client_secret_ciphertext, m365_secret_expires_on, m365_object_id,
	msa_account_type, msa_client_id, msa_client_secret_ciphertext, msa_secret_expires_on, msa_route,
	msa_smtp_host, msa_refresh_token_ciphertext, msa_account, msa_connected_route, msa_connected_at,
	msa_token_refreshed_at, msa_token_expired,
	log_retention_days, last_check_at, last_check_ok, last_check_message, updated_at, updated_by`

func (s *Service) load(ctx context.Context) (stored, error) {
	var st stored
	var smtpAuth, tokenExpired, checkOK int
	err := s.db.QueryRowContext(ctx, "SELECT"+selectColumns+" FROM mail_settings WHERE id = 'default'").Scan(
		&st.Mode, &st.Transport, &st.FromEmail, &st.FromName, &st.ReplyTo,
		&st.SMTP.Host, &st.SMTP.Port, &st.SMTP.Security, &smtpAuth, &st.SMTP.Username, &st.smtpPasswordCiphertext,
		&st.M365.TenantID, &st.M365.ClientID, &st.m365SecretCiphertext, &st.M365.SecretExpiresOn, &st.M365.ObjectID,
		&st.Account.AccountType, &st.Account.ClientID, &st.accountSecretCiphertext, &st.Account.SecretExpiresOn, &st.Account.Route,
		&st.Account.SMTPHost, &st.refreshTokenCiphertext, &st.Account.Account, &st.Account.ConnectedRoute, &st.Account.ConnectedAt,
		&st.Account.TokenRefreshedAt, &tokenExpired,
		&st.LogRetentionDays, &st.LastCheck.At, &checkOK, &st.LastCheck.Message, &st.UpdatedAt, &st.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err := s.db.ExecContext(ctx,
			"INSERT INTO mail_settings (id, updated_at) VALUES ('default', ?) ON CONFLICT(id) DO NOTHING", db.Now()); err != nil {
			return stored{}, err
		}
		return s.load(ctx)
	}
	if err != nil {
		return stored{}, err
	}
	st.SMTP.Auth = smtpAuth != 0
	st.Account.TokenExpired = tokenExpired != 0
	st.LastCheck.OK = checkOK != 0
	s.complete(&st)
	return st, nil
}

// complete fills the derived fields.
func (s *Service) complete(st *stored) {
	st.SMTP.PasswordFromEnv = s.env.SMTPPassword != ""
	st.SMTP.PasswordSet = st.smtpPasswordCiphertext != "" || st.SMTP.PasswordFromEnv
	st.M365.SecretFromEnv = s.env.M365ClientSecret != ""
	st.M365.SecretSet = st.m365SecretCiphertext != "" || st.M365.SecretFromEnv
	st.Account.SecretFromEnv = s.env.AccountClientSecret != ""
	st.Account.SecretSet = st.accountSecretCiphertext != "" || st.Account.SecretFromEnv
	st.Account.Connected = st.refreshTokenCiphertext != ""
	if st.Account.AccountType == "" {
		st.Account.AccountType = defaultAccountTypeKey
	}
	if st.Account.SMTPHost == "" {
		st.Account.SMTPHost = defaultAccountSMTPHost(st.Account.AccountType)
	}
	if st.LogRetentionDays < 0 {
		st.LogRetentionDays = DefaultLogRetentionDays
	}
	st.CallbackURL = s.CallbackURL()
	st.Configured = configured(st)
	st.Status = status(st)
}

func defaultAccountSMTPHost(accountType string) string {
	if accountType == "consumers" {
		return "smtp-mail.outlook.com"
	}
	return "smtp.office365.com"
}

// configured reports whether everything needed for the chosen transport is
// there. It says nothing about whether it works.
func configured(st *stored) bool {
	if st.FromEmail == "" && st.Transport != TransportMSAccount {
		return false
	}
	switch st.Transport {
	case TransportSMTP:
		if st.SMTP.Host == "" || st.SMTP.Port <= 0 {
			return false
		}
		return !st.SMTP.Auth || (st.SMTP.Username != "" && st.SMTP.PasswordSet)
	case TransportM365App:
		return st.M365.TenantID != "" && st.M365.ClientID != "" && st.M365.SecretSet
	case TransportMSAccount:
		return st.Account.ClientID != "" && st.Account.SecretSet && st.Account.Connected
	}
	return false
}

func status(st *stored) string {
	switch {
	case !st.Configured:
		return StatusNotConfigured
	case st.Mode != ModeLive:
		return StatusSavedInactive
	case st.LastCheck.At != "" && !st.LastCheck.OK, st.Account.TokenExpired && st.Transport == TransportMSAccount:
		return StatusActiveCheckFail
	}
	return StatusActive
}

// Settings returns the current settings without secrets.
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	st, err := s.load(ctx)
	if err != nil {
		return Settings{}, err
	}
	return st.Settings, nil
}

// Save stores the settings. Saving never checks the connection and accepts
// incomplete values; the status tells what is missing.
func (s *Service) Save(ctx context.Context, in Input, actor string) (SaveResult, error) {
	old, err := s.load(ctx)
	if err != nil {
		return SaveResult{}, err
	}
	next := old

	next.Transport = oneOf(in.Transport, old.Transport, TransportSMTP, TransportM365App, TransportMSAccount)
	next.FromEmail = strings.TrimSpace(in.FromEmail)
	next.FromName = strings.TrimSpace(in.FromName)
	next.ReplyTo = strings.TrimSpace(in.ReplyTo)

	next.SMTP.Host = strings.TrimSpace(in.SMTPHost)
	next.SMTP.Port = in.SMTPPort
	if next.SMTP.Port <= 0 || next.SMTP.Port > 65535 {
		next.SMTP.Port = 587
	}
	next.SMTP.Security = oneOf(in.SMTPSecurity, old.SMTP.Security, "starttls", "tls", "none")
	next.SMTP.Auth = in.SMTPAuth
	next.SMTP.Username = strings.TrimSpace(in.SMTPUsername)

	next.M365.TenantID = strings.TrimSpace(in.M365TenantID)
	next.M365.ClientID = strings.TrimSpace(in.M365ClientID)
	next.M365.ObjectID = strings.TrimSpace(in.M365ObjectID)
	next.M365.SecretExpiresOn = day(in.M365SecretExpiry)

	next.Account.AccountType = oneOf(in.AccountType, old.Account.AccountType, "organizations", "consumers", "common")
	next.Account.ClientID = strings.TrimSpace(in.AccountClientID)
	next.Account.SecretExpiresOn = day(in.AccountExpiry)
	next.Account.Route = oneOf(in.AccountRoute, old.Account.Route, RouteGraph, RouteSMTP)
	next.Account.SMTPHost = strings.TrimSpace(in.AccountSMTPHost)

	secretsChanged := false
	if in.SMTPPassword != nil {
		next.smtpPasswordCiphertext, err = s.seal(*in.SMTPPassword, contextSMTPPassword)
		if err != nil {
			return SaveResult{}, err
		}
		secretsChanged = true
	}
	if in.M365Secret != nil {
		next.m365SecretCiphertext, err = s.seal(*in.M365Secret, contextM365Secret)
		if err != nil {
			return SaveResult{}, err
		}
		secretsChanged = true
	}
	if in.AccountSecret != nil {
		next.accountSecretCiphertext, err = s.seal(*in.AccountSecret, contextAccountSecret)
		if err != nil {
			return SaveResult{}, err
		}
		secretsChanged = true
	}

	// A connection belongs to one application and one account type. When
	// either changes, the stored token no longer fits.
	if next.Account.ClientID != old.Account.ClientID || next.Account.AccountType != old.Account.AccountType {
		next.refreshTokenCiphertext = ""
		next.Account.Account, next.Account.ConnectedRoute, next.Account.ConnectedAt = "", "", ""
		next.Account.TokenRefreshedAt, next.Account.TokenExpired = "", false
	}
	if next.Transport == TransportMSAccount && next.Account.Account != "" {
		next.FromEmail = next.Account.Account
	}

	areas := changedAreas(old, next, secretsChanged)
	connectionChanged := false
	for _, area := range areas {
		if area != "log" {
			connectionChanged = true
		}
	}
	if len(areas) == 0 {
		return SaveResult{Settings: old.Settings, ChangedAreas: []string{}}, nil
	}

	_, err = s.db.ExecContext(ctx, `
		UPDATE mail_settings SET
			transport = ?, from_email = ?, from_name = ?, reply_to = ?,
			smtp_host = ?, smtp_port = ?, smtp_security = ?, smtp_auth = ?, smtp_username = ?, smtp_password_ciphertext = ?,
			m365_tenant_id = ?, m365_client_id = ?, m365_client_secret_ciphertext = ?, m365_secret_expires_on = ?, m365_object_id = ?,
			msa_account_type = ?, msa_client_id = ?, msa_client_secret_ciphertext = ?, msa_secret_expires_on = ?, msa_route = ?,
			msa_smtp_host = ?, msa_refresh_token_ciphertext = ?, msa_account = ?, msa_connected_route = ?, msa_connected_at = ?,
			msa_token_refreshed_at = ?, msa_token_expired = ?,
			updated_at = ?, updated_by = ?
		 WHERE id = 'default'`,
		next.Transport, next.FromEmail, next.FromName, next.ReplyTo,
		next.SMTP.Host, next.SMTP.Port, next.SMTP.Security, boolInt(next.SMTP.Auth), next.SMTP.Username, next.smtpPasswordCiphertext,
		next.M365.TenantID, next.M365.ClientID, next.m365SecretCiphertext, next.M365.SecretExpiresOn, next.M365.ObjectID,
		next.Account.AccountType, next.Account.ClientID, next.accountSecretCiphertext, next.Account.SecretExpiresOn, next.Account.Route,
		next.Account.SMTPHost, next.refreshTokenCiphertext, next.Account.Account, next.Account.ConnectedRoute, next.Account.ConnectedAt,
		next.Account.TokenRefreshedAt, boolInt(next.Account.TokenExpired),
		db.Now(), strings.TrimSpace(actor))
	if err != nil {
		return SaveResult{}, err
	}
	saved, err := s.load(ctx)
	if err != nil {
		return SaveResult{}, err
	}
	return SaveResult{
		Settings:          saved.Settings,
		ChangedAreas:      areas,
		ConnectionChanged: connectionChanged,
		ReconnectNeeded: saved.Transport == TransportMSAccount && saved.Account.Connected &&
			saved.Account.ConnectedRoute != saved.Account.Route,
	}, nil
}

// changedAreas names the parts of the settings that differ, for the audit
// log. Secret values never appear, only that the area changed.
func changedAreas(old, next stored, secretsChanged bool) []string {
	set := map[string]bool{}
	if old.Transport != next.Transport {
		set["transport"] = true
	}
	if old.FromEmail != next.FromEmail || old.FromName != next.FromName || old.ReplyTo != next.ReplyTo {
		set["sender"] = true
	}
	if old.SMTP.Host != next.SMTP.Host || old.SMTP.Port != next.SMTP.Port || old.SMTP.Security != next.SMTP.Security ||
		old.SMTP.Auth != next.SMTP.Auth || old.SMTP.Username != next.SMTP.Username ||
		old.smtpPasswordCiphertext != next.smtpPasswordCiphertext {
		set["smtp"] = true
	}
	if old.M365.TenantID != next.M365.TenantID || old.M365.ClientID != next.M365.ClientID ||
		old.M365.ObjectID != next.M365.ObjectID || old.M365.SecretExpiresOn != next.M365.SecretExpiresOn ||
		old.m365SecretCiphertext != next.m365SecretCiphertext {
		set["m365_app"] = true
	}
	if old.Account.AccountType != next.Account.AccountType || old.Account.ClientID != next.Account.ClientID ||
		old.Account.SecretExpiresOn != next.Account.SecretExpiresOn || old.Account.Route != next.Account.Route ||
		old.Account.SMTPHost != next.Account.SMTPHost || old.accountSecretCiphertext != next.accountSecretCiphertext {
		set["ms_account"] = true
	}
	_ = secretsChanged
	areas := make([]string, 0, len(set))
	for area := range set {
		areas = append(areas, area)
	}
	sort.Strings(areas)
	return areas
}

// SetMode switches the operating mode. "live" is only set after a
// successful connection check; the result of that check is returned either
// way.
func (s *Service) SetMode(ctx context.Context, mode, actor string) (Settings, *CheckResult, error) {
	switch mode {
	case ModeOff, ModeSimulation, ModeLive:
	default:
		return Settings{}, nil, fmt.Errorf("unknown mail mode %q", mode)
	}
	var check *CheckResult
	if mode == ModeLive {
		result := s.Check(ctx, actor)
		check = &result
		if !result.OK {
			current, err := s.Settings(ctx)
			if err != nil {
				return Settings{}, check, err
			}
			return current, check, ErrCheckFailed
		}
	}
	if _, err := s.db.ExecContext(ctx,
		"UPDATE mail_settings SET mode = ?, updated_at = ?, updated_by = ? WHERE id = 'default'",
		mode, db.Now(), strings.TrimSpace(actor)); err != nil {
		return Settings{}, check, err
	}
	s.wake()
	current, err := s.Settings(ctx)
	return current, check, err
}

// ErrCheckFailed is returned when "live" was requested and the check failed.
var ErrCheckFailed = errors.New("mail connection check failed")

func (s *Service) recordCheck(ctx context.Context, ok bool, message string) {
	_, _ = s.db.ExecContext(ctx,
		"UPDATE mail_settings SET last_check_at = ?, last_check_ok = ?, last_check_message = ? WHERE id = 'default'",
		db.Now(), boolInt(ok), truncate(message, 500))
}

func (s *Service) seal(value, context string) (string, error) {
	if value == "" {
		return "", nil
	}
	return s.keyring.Encrypt([]byte(value), context)
}

func (s *Service) open(ciphertext, context string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	plain, err := s.keyring.Decrypt(ciphertext, context)
	if err != nil {
		return "", fmt.Errorf("decrypting stored mail secret: %w", err)
	}
	return string(plain), nil
}

// secrets returns the secrets for sending, with environment values first.
func (s *Service) smtpPassword(st stored) (string, error) {
	if s.env.SMTPPassword != "" {
		return s.env.SMTPPassword, nil
	}
	return s.open(st.smtpPasswordCiphertext, contextSMTPPassword)
}

func (s *Service) m365Secret(st stored) (string, error) {
	if s.env.M365ClientSecret != "" {
		return s.env.M365ClientSecret, nil
	}
	return s.open(st.m365SecretCiphertext, contextM365Secret)
}

func (s *Service) accountSecret(st stored) (string, error) {
	if s.env.AccountClientSecret != "" {
		return s.env.AccountClientSecret, nil
	}
	return s.open(st.accountSecretCiphertext, contextAccountSecret)
}

// SecretExpiry lists client secrets of the chosen transport that run out
// within thirty days or ran out already.
func (s *Service) SecretExpiry(ctx context.Context, now time.Time) []string {
	st, err := s.load(ctx)
	if err != nil {
		return nil
	}
	var expiring string
	switch st.Transport {
	case TransportM365App:
		expiring = st.M365.SecretExpiresOn
	case TransportMSAccount:
		expiring = st.Account.SecretExpiresOn
	}
	if expiring == "" {
		return nil
	}
	date, err := time.Parse("2006-01-02", expiring)
	if err != nil || date.Sub(now) > 30*24*time.Hour {
		return nil
	}
	return []string{expiring}
}

func oneOf(value, fallback string, allowed ...string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	for _, candidate := range allowed {
		if value == candidate {
			return value
		}
	}
	for _, candidate := range allowed {
		if fallback == candidate {
			return fallback
		}
	}
	return allowed[0]
}

func day(value string) string {
	value = strings.TrimSpace(value)
	if _, err := time.Parse("2006-01-02", value); err != nil {
		return ""
	}
	return value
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
	cut := max
	for cut > 0 && !utf8Start(value[cut]) {
		cut--
	}
	return value[:cut] + "…"
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

// validAddress reports whether value is a single e-mail address.
func validAddress(value string) bool {
	parsed, err := mail.ParseAddress(value)
	return err == nil && parsed.Address == value
}

// SetLogRetention stores how many days mail log entries are kept. Zero keeps
// them permanently. The value is set with the other retention periods, not
// with the delivery settings.
func (s *Service) SetLogRetention(ctx context.Context, days int, actor string) error {
	if days < 0 || days > MaxLogRetentionDays {
		return fmt.Errorf("mail log retention out of range: %d", days)
	}
	if _, err := s.load(ctx); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		"UPDATE mail_settings SET log_retention_days = ?, updated_at = ?, updated_by = ? WHERE id = 'default'",
		days, db.Now(), strings.TrimSpace(actor))
	return err
}
