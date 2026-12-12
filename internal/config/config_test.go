package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeSecret creates a secret file with the given content and mode.
func writeSecret(t *testing.T, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("preparing secret file: %v", err)
	}
	return path
}

const validKey = "8f14e45fceea167a5a36dedd4bea2543" +
	"8f14e45fceea167a5a36dedd4bea2543" // 64 hex characters = 32 bytes

func TestLoadMasterKeyAcceptsValidKey(t *testing.T) {
	path := writeSecret(t, "key", validKey, 0o400)

	key, err := loadMasterKey(path)
	if err != nil {
		t.Fatalf("expected key to load, got: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("expected 32 bytes, got %d", len(key))
	}
}

// The init script writes the file without a trailing newline, but an operator
// editing it by hand will add one. Both have to work.
func TestLoadMasterKeyToleratesSurroundingWhitespace(t *testing.T) {
	path := writeSecret(t, "key", "  "+validKey+"\n", 0o400)

	if _, err := loadMasterKey(path); err != nil {
		t.Fatalf("expected trailing newline to be tolerated, got: %v", err)
	}
}

func TestLoadMasterKeyReportsMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent")

	_, err := loadMasterKey(path)

	var se *SecretError
	if !errors.As(err, &se) || se.Problem != SecretMissing {
		t.Fatalf("expected SecretMissing, got: %v", err)
	}
	if !strings.Contains(se.Error(), path) {
		t.Error("error message should name the expected path")
	}
}

func TestLoadMasterKeyRejectsShortAndNonHexKeys(t *testing.T) {
	cases := map[string]string{
		"too short": "abcdef",
		"not hex":   strings.Repeat("z", 64),
		"empty":     "",
	}

	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := writeSecret(t, "key", content, 0o400)

			_, err := loadMasterKey(path)

			var se *SecretError
			if !errors.As(err, &se) || se.Problem != SecretMalformed {
				t.Fatalf("expected SecretMalformed, got: %v", err)
			}
		})
	}
}

// Distinguishing "unreadable" from "missing" is the whole point of the
// SecretError type - an operator must not have to guess which one it is.
func TestLoadMasterKeyReportsPermissionSeparately(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses file permissions; run as an unprivileged user")
	}
	path := writeSecret(t, "key", validKey, 0o000)

	_, err := loadMasterKey(path)

	var se *SecretError
	if !errors.As(err, &se) || se.Problem != SecretUnreadable {
		t.Fatalf("expected SecretUnreadable, got: %v", err)
	}
	if strings.Contains(se.Error(), validKey) {
		t.Fatal("error message must never contain the secret itself")
	}
}

func TestLoadRequiresPublicURL(t *testing.T) {
	t.Setenv("ZONEFORGE_PUBLIC_URL", "")
	t.Setenv("ZONEFORGE_MASTER_KEY_FILE", writeSecret(t, "key", validKey, 0o400))

	if _, err := Load(); err == nil {
		t.Fatal("expected Load to refuse starting without a public URL")
	}
}

func TestLoadParsesTrustedProxiesAndTrimsPublicURL(t *testing.T) {
	t.Setenv("ZONEFORGE_PUBLIC_URL", "https://dns.example.org/")
	t.Setenv("ZONEFORGE_TRUSTED_PROXIES", " 192.0.2.2 , 192.0.2.3 ,")
	t.Setenv("ZONEFORGE_MASTER_KEY_FILE", writeSecret(t, "key", validKey, 0o400))

	cfg, err := Load()
	if err != nil {
		t.Fatalf("expected configuration to load, got: %v", err)
	}
	if cfg.PublicURL != "https://dns.example.org" {
		t.Errorf("trailing slash should be stripped, got %q", cfg.PublicURL)
	}
	if len(cfg.TrustedProxies) != 2 {
		t.Errorf("expected 2 trusted proxies, got %d: %v", len(cfg.TrustedProxies), cfg.TrustedProxies)
	}
}
