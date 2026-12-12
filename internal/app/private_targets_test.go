package app

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"zoneforge/internal/auth"
	"zoneforge/internal/config"
	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/internal/netguard"
	"zoneforge/internal/nodes"
	"zoneforge/internal/notify"
	"zoneforge/internal/setup"
	"zoneforge/internal/users"
)

// targetsFixture is an instance with webhooks, signed in as administrator.
type targetsFixture struct {
	handler http.Handler
	server  *Server
	db      *db.DB
	cookie  *http.Cookie
	csrf    string
}

func newTargetsFixture(t *testing.T, cfg *config.Config) *targetsFixture {
	t.Helper()
	ctx := context.Background()
	database := newTestDB(t)
	keyring, err := crypto.NewKeyring(make([]byte, 32))
	if err != nil {
		t.Fatalf("building keyring: %v", err)
	}
	store := users.NewStore(database).WithCrypto(keyring)
	setupService := setup.NewService(database, store)
	if err := setupService.EnsureInstanceRow(ctx, "Zoneforge", cfg.PublicURL); err != nil {
		t.Fatalf("creating instance row: %v", err)
	}
	server := New(cfg, BuildInfo{Version: "0.0.0-test", BuildDate: "test"}, discardLogger(), Deps{
		DB: database, Setup: setupService, Keyring: keyring, Auth: auth.NewService(database, store, true),
		Users: store, Nodes: nodes.NewStore(database, keyring),
		Notify: notify.NewService(database, keyring, "Zoneforge", discardLogger()),
	})
	handler := server.http.Handler
	if rec := postJSON(t, handler, "/api/v1/setup", goodSetup); rec.Code != http.StatusCreated {
		t.Fatalf("setup failed: %d %s", rec.Code, rec.Body.String())
	}
	cookie, csrf := loginLocalUser(t, handler, "example-user", "a-long-test-password")
	return &targetsFixture{handler: handler, server: server, db: database, cookie: cookie, csrf: csrf}
}

func (f *targetsFixture) webhook(t *testing.T, url string) (int, string) {
	t.Helper()
	rec := authed(t, f.handler, http.MethodPost, "/api/v1/notifications",
		`{"name":"hook `+url+`","url":"`+url+`","events":[]}`, f.cookie, f.csrf)
	return rec.Code, rec.Body.String()
}

func (f *targetsFixture) setting(t *testing.T) string {
	t.Helper()
	var value string
	if err := f.db.QueryRowContext(context.Background(),
		"SELECT value FROM settings WHERE key = 'network.private_targets'").Scan(&value); err != nil {
		t.Fatalf("the list of allowed private targets is not stored: %v", err)
	}
	return value
}

// These tests change the list of the one guard of the process and therefore
// do not run in parallel.

func TestPrivateTargetsAreBlockedUntilAllowed(t *testing.T) {
	t.Cleanup(func() { _ = netguard.Default.SetAllowed(nil) })
	f := newTargetsFixture(t, &config.Config{DataDir: t.TempDir(), MasterKey: make([]byte, 32), PublicURL: "https://zoneforge.example.org"})

	if got := f.setting(t); got != "" {
		t.Fatalf("a new installation must start with an empty list, got %q", got)
	}
	if code, body := f.webhook(t, "http://10.20.30.40/hook"); code == http.StatusCreated || !strings.Contains(body, "private network") {
		t.Fatalf("a webhook in a private network must be refused with a hint: %d %s", code, body)
	}
	if code, body := f.webhook(t, "http://169.254.169.254/latest"); code == http.StatusCreated || !strings.Contains(body, "never contacted") {
		t.Fatalf("a link-local webhook must be refused: %d %s", code, body)
	}

	// An entry that is no target is rejected, the list stays as it was.
	rec := authed(t, f.handler, http.MethodPut, "/api/v1/settings", `{"network.private_targets":"https://example.org/x"}`, f.cookie, f.csrf)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("an invalid entry must be rejected: %d %s", rec.Code, rec.Body.String())
	}

	rec = authed(t, f.handler, http.MethodPut, "/api/v1/settings", `{"network.private_targets":"10.20.0.0/16\nHooks.Internal.Example"}`, f.cookie, f.csrf)
	if rec.Code != http.StatusOK {
		t.Fatalf("saving the list failed: %d %s", rec.Code, rec.Body.String())
	}
	if got := f.setting(t); got != "10.20.0.0/16\nhooks.internal.example" {
		t.Fatalf("the list is not stored in its normal form: %q", got)
	}
	if code, body := f.webhook(t, "http://10.20.30.40/hook"); code != http.StatusCreated {
		t.Fatalf("an allowed target is still refused: %d %s", code, body)
	}
	if code, _ := f.webhook(t, "http://10.21.0.1/hook"); code == http.StatusCreated {
		t.Fatal("a private target outside the list was accepted")
	}
	// Even on the list, the own machine stays out of reach in a released
	// build. The tests lift that ban for their own counterparts, so the rule
	// is checked on the guard directly.
	guard := netguard.New()
	_ = guard.SetAllowed([]string{"127.0.0.0/8"})
	if err := guard.Check("localhost", []byte{127, 0, 0, 1}); err == nil {
		t.Fatal("the own machine was allowed through the list")
	}
}

func TestEnvironmentAddsPrivateTargets(t *testing.T) {
	t.Cleanup(func() { _ = netguard.Default.SetAllowed(nil) })
	f := newTargetsFixture(t, &config.Config{
		DataDir: t.TempDir(), MasterKey: make([]byte, 32), PublicURL: "https://zoneforge.example.org",
		PrivateTargets: []string{"192.168.50.0/24"},
	})
	if code, body := f.webhook(t, "http://192.168.50.7/hook"); code != http.StatusCreated {
		t.Fatalf("a target allowed by the environment is refused: %d %s", code, body)
	}
	rec := authed(t, f.handler, http.MethodGet, "/api/v1/settings", "", f.cookie, f.csrf)
	if !strings.Contains(rec.Body.String(), `"private_targets":["192.168.50.0/24"]`) {
		t.Fatalf("the settings do not show what the environment allows: %s", rec.Body.String())
	}
}

// An installation that existed before the list keeps reaching what it had
// set up: those hosts are put on the list once.
func TestExistingInstallationKeepsItsPrivateTargets(t *testing.T) {
	t.Cleanup(func() { _ = netguard.Default.SetAllowed(nil) })
	ctx := context.Background()
	f := newTargetsFixture(t, &config.Config{DataDir: t.TempDir(), MasterKey: make([]byte, 32), PublicURL: "https://zoneforge.example.org"})

	// The state of an earlier version: targets exist, the list does not.
	_ = netguard.Default.SetAllowed([]string{"10.0.0.0/8"})
	if code, body := f.webhook(t, "http://10.1.2.3:9000/hook"); code != http.StatusCreated {
		t.Fatalf("preparing the webhook failed: %d %s", code, body)
	}
	_ = netguard.Default.SetAllowed(nil)
	if code, body := f.webhook(t, "https://192.0.2.10/hook"); code != http.StatusCreated {
		t.Fatalf("preparing the public webhook failed: %d %s", code, body)
	}
	if _, err := f.db.ExecContext(ctx, "DELETE FROM settings WHERE key = 'network.private_targets'"); err != nil {
		t.Fatal(err)
	}

	f.server.seedPrivateTargets(ctx)
	if got := f.setting(t); got != "10.1.2.3" {
		t.Fatalf("the list must hold exactly the private target that was set up, got %q", got)
	}
	f.server.applySettings(ctx)
	if err := netguard.Default.Check("10.1.2.3", []byte{10, 1, 2, 3}); err != nil {
		t.Fatalf("the target that was set up is no longer reachable: %v", err)
	}

	// The step runs once: what an administrator removes stays removed.
	if _, err := f.db.ExecContext(ctx, "UPDATE settings SET value = '' WHERE key = 'network.private_targets'"); err != nil {
		t.Fatal(err)
	}
	f.server.seedPrivateTargets(ctx)
	if got := f.setting(t); got != "" {
		t.Fatalf("the list was filled a second time: %q", got)
	}
}
