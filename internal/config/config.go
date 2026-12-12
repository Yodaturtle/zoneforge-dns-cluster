// Package config loads the non-sensitive runtime configuration from the
// environment and the sensitive material from mounted secret files.
//
// Secrets are never accepted as environment values - only as a file path.
// That keeps them out of `docker inspect`, out of crash dumps and out of
// process listings.
package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// SecretProblem distinguishes the three failure modes an operator has to be
// able to tell apart from the log line alone. Guessing between "file is not
// there" and "file is there but unreadable" costs real debugging time.
type SecretProblem int

const (
	SecretMissing SecretProblem = iota
	SecretUnreadable
	SecretMalformed
)

// SecretError never carries the secret content, only the path and the
// consequence.
type SecretError struct {
	Path     string
	Problem  SecretProblem
	Expected string
	cause    error
}

func (e *SecretError) Error() string {
	switch e.Problem {
	case SecretMissing:
		return fmt.Sprintf("secret file %s does not exist (expected: %s); "+
			"the container cannot start without it", e.Path, e.Expected)
	case SecretUnreadable:
		return fmt.Sprintf("secret file %s exists but cannot be read - check "+
			"owner and mode, the runtime user is uid 65532", e.Path)
	default:
		return fmt.Sprintf("secret file %s has an invalid format (expected: %s)",
			e.Path, e.Expected)
	}
}

func (e *SecretError) Unwrap() error { return e.cause }

// Config holds everything the process needs to start. Anything an admin
// changes through the user interface belongs in the database instead.
type Config struct {
	ListenAddr string
	PublicURL  string

	// Values for the sign-in through an identity provider that are given by
	// the environment. They take precedence over what is stored in the
	// interface, where they are shown as given and cannot be changed.
	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string
	TrustedProxies   []string
	LogLevel         string

	// Mail secrets given as files. They take precedence over the values
	// stored in the interface.
	MailSMTPPassword        string
	MailM365ClientSecret    string
	MailAccountClientSecret string

	// PrivateTargets lists hosts, addresses and networks in private networks
	// that webhooks, instance connections and the identity provider may
	// reach, in addition to the list in the settings.
	PrivateTargets []string

	// AuthLogFile is the path of the separate sign-in log for external tools
	// such as fail2ban. Empty means no such file is written.
	AuthLogFile string

	// Resolver is used for the public view of a zone: parent DS records and
	// delegation. It is not used for anything Zoneforge changes.
	Resolver string

	DBDriver string
	DBDSN    string
	DataDir  string

	MasterKeyPath string

	// MasterKey is the decoded key material. It is held in memory only.
	MasterKey []byte
}

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// Load reads the configuration and fails fast on anything that would make the
// process only appear healthy.
func Load() (*Config, error) {
	c := &Config{
		ListenAddr:    env("ZONEFORGE_LISTEN_ADDR", "0.0.0.0:8080"),
		PublicURL:     strings.TrimRight(env("ZONEFORGE_PUBLIC_URL", ""), "/"),
		LogLevel:      strings.ToLower(env("ZONEFORGE_LOG_LEVEL", "info")),
		Resolver:      env("ZONEFORGE_RESOLVER", "9.9.9.9"),
		DBDriver:      env("ZONEFORGE_DB_DRIVER", "sqlite"),
		DBDSN:         env("ZONEFORGE_DB_DSN", ""),
		DataDir:       env("ZONEFORGE_DATA_DIR", "/var/lib/zoneforge"),
		MasterKeyPath: env("ZONEFORGE_MASTER_KEY_FILE", "/run/secrets/zoneforge_master_key"),
	}

	// The DSN is derived from the data directory unless it was set explicitly.
	// That keeps the container configuration to one path instead of two values
	// that can drift apart.
	if c.DBDSN == "" {
		if strings.HasPrefix(c.DBDriver, "sqlite") {
			c.DBDSN = "file:" + filepath.Join(c.DataDir, "zoneforge.db") +
				"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)"
		} else {
			return nil, fmt.Errorf("ZONEFORGE_DB_DSN is required for driver %q", c.DBDriver)
		}
	}

	if c.PublicURL == "" {
		return nil, errors.New("ZONEFORGE_PUBLIC_URL is not set; passkey origin " +
			"and generated links depend on it, so starting without it would " +
			"produce a broken instance")
	}

	for _, p := range strings.Split(env("ZONEFORGE_TRUSTED_PROXIES", ""), ",") {
		if p = strings.TrimSpace(p); p != "" {
			c.TrustedProxies = append(c.TrustedProxies, p)
		}
	}

	for _, p := range strings.Split(env("ZONEFORGE_PRIVATE_TARGETS", ""), ",") {
		if p = strings.TrimSpace(p); p != "" {
			c.PrivateTargets = append(c.PrivateTargets, p)
		}
	}
	c.AuthLogFile = env("ZONEFORGE_AUTH_LOG_FILE", "")

	for _, secret := range []struct {
		name   string
		target *string
	}{
		{"ZONEFORGE_MAIL_SMTP_PASSWORD_FILE", &c.MailSMTPPassword},
		{"ZONEFORGE_MAIL_M365_CLIENT_SECRET_FILE", &c.MailM365ClientSecret},
		{"ZONEFORGE_MAIL_ACCOUNT_CLIENT_SECRET_FILE", &c.MailAccountClientSecret},
	} {
		path := env(secret.name, "")
		if path == "" {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", secret.name, err)
		}
		*secret.target = strings.TrimSpace(string(raw))
	}

	c.OIDCIssuer = env("ZONEFORGE_OIDC_ISSUER", "")
	c.OIDCClientID = env("ZONEFORGE_OIDC_CLIENT_ID", "")
	c.OIDCClientSecret = env("ZONEFORGE_OIDC_CLIENT_SECRET", "")
	if path := env("ZONEFORGE_OIDC_CLIENT_SECRET_FILE", ""); path != "" {
		// A secret file that is named has to be readable. Starting without it
		// would silently fall back to whatever is stored.
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading ZONEFORGE_OIDC_CLIENT_SECRET_FILE: %w", err)
		}
		c.OIDCClientSecret = strings.TrimSpace(string(raw))
	}

	key, err := loadMasterKey(c.MasterKeyPath)
	if err != nil {
		return nil, err
	}
	c.MasterKey = key

	return c, nil
}

func readSecretFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return "", &SecretError{Path: path, Problem: SecretMissing,
				Expected: "64 hex characters", cause: err}
		case errors.Is(err, fs.ErrPermission):
			return "", &SecretError{Path: path, Problem: SecretUnreadable, cause: err}
		default:
			return "", fmt.Errorf("reading secret file %s: %w", path, err)
		}
	}
	return strings.TrimSpace(string(raw)), nil
}

// loadMasterKey requires a usable key. A randomly regenerated key on every
// start would silently orphan every stored PowerDNS API key and TOTP secret,
// so refusing to start is the safe behaviour.
func loadMasterKey(path string) ([]byte, error) {
	value, err := readSecretFile(path)
	if err != nil {
		return nil, err
	}
	if value == "" {
		return nil, &SecretError{Path: path, Problem: SecretMalformed,
			Expected: "64 hex characters, file must not be empty"}
	}

	key, err := hex.DecodeString(value)
	if err != nil {
		return nil, &SecretError{Path: path, Problem: SecretMalformed,
			Expected: "hex encoded key material", cause: err}
	}
	if len(key) < 32 {
		return nil, &SecretError{Path: path, Problem: SecretMalformed,
			Expected: "at least 32 bytes (64 hex characters)"}
	}
	return key, nil
}
