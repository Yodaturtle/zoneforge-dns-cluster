package app

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"zoneforge/internal/auth"
	"zoneforge/internal/config"
	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/internal/mail"
	"zoneforge/internal/nodes"
	"zoneforge/internal/notify"
	"zoneforge/internal/setup"
	"zoneforge/internal/ui"
	"zoneforge/internal/users"
	"zoneforge/migrations"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newTestDB gives every test its own migrated SQLite file. A file rather than
// :memory: because the connection pool may open more than one connection and
// each would get a separate in-memory database.
func newTestDB(t *testing.T) *db.DB {
	t.Helper()

	dsn := "file:" + filepath.Join(t.TempDir(), "test.db") +
		"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)"

	database, err := db.Open(context.Background(), "sqlite", dsn)
	if err != nil {
		t.Fatalf("opening test database: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })

	fsys, err := migrations.For("sqlite")
	if err != nil {
		t.Fatalf("loading migrations: %v", err)
	}
	if _, err := db.Migrate(context.Background(), database, fsys); err != nil {
		t.Fatalf("migrating test database: %v", err)
	}
	return database
}

// testServer builds a server with a real database unless withDB is false.
func testServer(t *testing.T, cfg *config.Config, withDB bool) http.Handler {
	t.Helper()

	if cfg.DataDir == "" {
		cfg.DataDir = t.TempDir()
	}
	if len(cfg.MasterKey) == 0 {
		cfg.MasterKey = make([]byte, 32)
	}
	if cfg.PublicURL == "" {
		cfg.PublicURL = "https://zoneforge.example.org"
	}

	deps := Deps{}
	if withDB {
		database := newTestDB(t)
		store := users.NewStore(database)
		service := setup.NewService(database, store)
		if err := service.EnsureInstanceRow(context.Background(), "Zoneforge", cfg.PublicURL); err != nil {
			t.Fatalf("creating instance row: %v", err)
		}

		keyring, err := crypto.NewKeyring(make([]byte, 32))
		if err != nil {
			t.Fatalf("building keyring: %v", err)
		}

		deps = Deps{
			DB:      database,
			Setup:   service,
			Keyring: keyring,
			Auth:    auth.NewService(database, store, false),
			Users:   store,
			Nodes:   nodes.NewStore(database, keyring),
		}
	}

	return New(cfg, BuildInfo{Version: "0.0.0-test", BuildDate: "test"}, discardLogger(), deps).http.Handler
}

func get(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func postJSON(t *testing.T, h http.Handler, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestLiveIsAlwaysOKWhenProcessRuns(t *testing.T) {
	rec := get(t, testServer(t, &config.Config{}, false), "/health/live")

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestReadyFailsWithoutDatabase(t *testing.T) {
	rec := get(t, testServer(t, &config.Config{}, false), "/health/ready")

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 without a database, got %d", rec.Code)
	}
}

func TestReadyFailsWithoutMasterKey(t *testing.T) {
	cfg := &config.Config{MasterKey: []byte("too short")}

	rec := get(t, testServer(t, cfg, true), "/health/ready")

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 without a usable key, got %d", rec.Code)
	}
}

func TestReadySucceedsWhenKeyDirAndDatabaseAreFine(t *testing.T) {
	rec := get(t, testServer(t, &config.Config{}, true), "/health/ready")

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestVersionEndpointReportsBuildInfo(t *testing.T) {
	rec := get(t, testServer(t, &config.Config{}, false), "/api/v1/version")

	var body BuildInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("expected JSON, got %q", rec.Body.String())
	}
	if body.Version != "0.0.0-test" {
		t.Errorf("expected the linked-in version, got %q", body.Version)
	}
}

func TestStatusReportsSetupRequiredOnFreshInstance(t *testing.T) {
	rec := get(t, testServer(t, &config.Config{}, true), "/api/v1/status")

	var body struct {
		SetupRequired bool `json:"setup_required"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("expected JSON, got %q", rec.Body.String())
	}
	if !body.SetupRequired {
		t.Error("a fresh instance must require setup")
	}
}

func TestSecurityHeadersAreSetAndScriptPolicyIsStrict(t *testing.T) {
	rec := get(t, testServer(t, &config.Config{}, false), "/health/live")

	csp := rec.Header().Get("Content-Security-Policy")
	if csp == "" {
		t.Fatal("missing Content-Security-Policy")
	}
	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Errorf("policy must not allow unsafe sources: %s", csp)
	}
	if !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("policy must deny framing: %s", csp)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("missing nosniff header")
	}
	if rec.Header().Get("X-Request-Id") == "" {
		t.Error("every response should carry a request id")
	}
}

func TestUnknownPathServesApplicationShell(t *testing.T) {
	// The interface is built from web/ and copied to internal/ui/dist. A
	// source tree without that step has nothing to serve.
	if !ui.Built() {
		t.Skip("the interface is not built: run `npm ci && npm run build` in web/, then copy web/dist to internal/ui/dist")
	}

	rec := get(t, testServer(t, &config.Config{}, false), "/zones/example.org")

	if rec.Code != http.StatusOK {
		t.Fatalf("client-side routes must survive a reload, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Zoneforge") {
		t.Error("expected the embedded index page")
	}
}

func TestPasswordResetAvailabilityFollowsTheMailModule(t *testing.T) {
	ctx := context.Background()
	database := newTestDB(t)
	keyring, err := crypto.NewKeyring(make([]byte, 32))
	if err != nil {
		t.Fatalf("building keyring: %v", err)
	}
	store := users.NewStore(database)
	setupService := setup.NewService(database, store)
	if err := setupService.EnsureInstanceRow(ctx, "Zoneforge", "https://zoneforge.example.org"); err != nil {
		t.Fatalf("creating instance row: %v", err)
	}
	notifyService := notify.NewService(database, keyring, "Zoneforge", discardLogger())
	mailService := mail.NewService(database, keyring, discardLogger(), mail.EnvSecrets{}, "https://zoneforge.example.org", nil)
	notifyService.SetMailer(mailService)
	cfg := &config.Config{
		DataDir:   t.TempDir(),
		MasterKey: make([]byte, 32),
		PublicURL: "https://zoneforge.example.org",
	}
	deps := Deps{
		DB:      database,
		Setup:   setupService,
		Keyring: keyring,
		Auth:    auth.NewService(database, store, false),
		Nodes:   nodes.NewStore(database, keyring),
		Notify:  notifyService,
		Mail:    mailService,
	}
	handler := New(cfg, BuildInfo{Version: "0.0.0-test", BuildDate: "test"}, discardLogger(), deps).http.Handler

	readAvailability := func() bool {
		rec := get(t, handler, "/api/v1/status")
		if rec.Code != http.StatusOK {
			t.Fatalf("status returned %d: %s", rec.Code, rec.Body.String())
		}
		var body struct {
			Available bool `json:"password_reset_available"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decoding status: %v", err)
		}
		return body.Available
	}

	if readAvailability() {
		t.Fatal("password reset should be hidden before mail is configured")
	}
	if _, err := mailService.Save(ctx, mail.Input{
		Transport: mail.TransportSMTP, SMTPHost: "smtp.example.org", SMTPPort: 587,
		SMTPSecurity: "starttls", FromEmail: "noreply@example.org", FromName: "Zoneforge",
	}, "test"); err != nil {
		t.Fatalf("saving mail settings: %v", err)
	}
	if readAvailability() {
		t.Fatal("password reset must stay hidden while mail is saved but not live")
	}
	// Switching to live needs a successful check against a real server; the
	// stored mode is what counts here.
	if _, err := database.ExecContext(ctx, "UPDATE mail_settings SET mode = 'live' WHERE id = 'default'"); err != nil {
		t.Fatal(err)
	}
	if !readAvailability() {
		t.Fatal("password reset should be advertised once mail is live")
	}

	rec := postJSON(t, handler, "/api/v1/auth/password-reset/request", `{"username":"unknown-user"}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("unknown accounts must receive the generic accepted response, got %d: %s", rec.Code, rec.Body.String())
	}
}
