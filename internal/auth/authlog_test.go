package auth

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zoneforge/internal/authlog"
	"zoneforge/internal/users"
)

func TestSignInOutcomesReachTheSignInLog(t *testing.T) {
	database := hardeningDB(t)
	service := NewService(database, users.NewStore(database), false)
	path := filepath.Join(t.TempDir(), "auth.log")
	log, err := authlog.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	service.SetAuthLog(log, nil)
	ctx := context.Background()

	if _, _, err := service.Login(ctx, LoginInput{Username: "nobody", Password: "guess", ClientIP: "203.0.113.9"}); err != ErrInvalidCredentials {
		t.Fatalf("unexpected result %v", err)
	}
	for i := 0; i <= maxFailures; i++ {
		_, _, _ = service.Login(ctx, LoginInput{Username: "target", Password: "guess", ClientIP: "198.51.100.4"})
	}

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(content)
	if !strings.Contains(text, ` auth_failed ip=203.0.113.9 user="nobody" reason=unknown_user`) {
		t.Fatalf("failed sign-in missing:\n%s", text)
	}
	if !strings.Contains(text, ` auth_locked ip=198.51.100.4 user="target" reason=rate_limited`) {
		t.Fatalf("rate-limited sign-in missing:\n%s", text)
	}
	if strings.Contains(text, "guess") {
		t.Fatal("the password reached the sign-in log")
	}
}

func TestAuthLogEntryWords(t *testing.T) {
	cases := []struct {
		result, reason, event, word string
	}{
		{"success", "", authlog.AuthSuccess, "password"},
		{"success", "passkey", authlog.AuthSuccess, "passkey"},
		{"success", "single sign-on", authlog.AuthSuccess, "sso"},
		{"failure", "wrong password", authlog.AuthFailed, "wrong_password"},
		{"failure", "wrong second factor", authlog.MFAFailed, "wrong_second_factor"},
		{"challenge", "second factor requested", authlog.MFARequired, "second_factor_missing"},
		{"failure", "locked out", authlog.AuthLocked, "rate_limited"},
	}
	for _, c := range cases {
		entry := authLogEntry("u", c.result, c.reason, LoginInput{ClientIP: "192.0.2.1"})
		got := entry.Reason
		if c.result == "success" {
			got = entry.Method
		}
		if entry.Event != c.event || got != c.word {
			t.Errorf("%s/%q: got %s %s", c.result, c.reason, entry.Event, got)
		}
	}
}
