package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zoneforge/internal/auth"
	"zoneforge/internal/config"
	"zoneforge/internal/db"
	"zoneforge/internal/users"
)

func passkeyPromptServer(t *testing.T, withPasskeys bool) (*Server, *db.DB) {
	t.Helper()
	database := newTestDB(t)
	server := &Server{
		cfg:  &config.Config{PublicURL: "https://zoneforge.example.org"},
		log:  discardLogger(),
		deps: Deps{DB: database},
	}
	if withPasskeys {
		passkeys, err := auth.NewPasskeys(database, users.NewStore(database), server.cfg.PublicURL, "Zoneforge")
		if err != nil {
			t.Fatalf("passkeys: %v", err)
		}
		server.deps.Passkeys = passkeys
	}
	return server, database
}

func putSettings(t *testing.T, server *Server, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/api/v1/settings", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.handleUpdateSettings(rec, req)
	return rec
}

func statusPasskeyPrompt(t *testing.T, server *Server) bool {
	t.Helper()
	rec := httptest.NewRecorder()
	server.handleStatus(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status: %d %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("status body: %v", err)
	}
	value, present := body["passkey_prompt"]
	if !present {
		t.Fatal("the status must always say whether the sign-in page asks for a passkey")
	}
	flag, ok := value.(bool)
	if !ok {
		t.Fatalf("passkey_prompt must be a boolean, got %T", value)
	}
	return flag
}

func TestPasskeyPromptIsOffUntilSwitchedOn(t *testing.T) {
	server, _ := passkeyPromptServer(t, true)
	if statusPasskeyPrompt(t, server) {
		t.Fatal("a fresh instance must not ask for a passkey on its own")
	}
}

func TestPasskeyPromptFollowsTheSetting(t *testing.T) {
	server, _ := passkeyPromptServer(t, true)

	if rec := putSettings(t, server, `{"auth.passkey_prompt":true}`); rec.Code != http.StatusOK {
		t.Fatalf("switching on: %d %s", rec.Code, rec.Body.String())
	}
	if !statusPasskeyPrompt(t, server) {
		t.Fatal("switched on, the status must report it")
	}

	if rec := putSettings(t, server, `{"auth.passkey_prompt":false}`); rec.Code != http.StatusOK {
		t.Fatalf("switching off: %d %s", rec.Code, rec.Body.String())
	}
	if statusPasskeyPrompt(t, server) {
		t.Fatal("switched off, the status must report it")
	}
}

func TestPasskeyPromptAcceptsTheWordsAsText(t *testing.T) {
	server, database := passkeyPromptServer(t, true)
	if rec := putSettings(t, server, `{"auth.passkey_prompt":"true"}`); rec.Code != http.StatusOK {
		t.Fatalf("text form: %d %s", rec.Code, rec.Body.String())
	}
	var stored string
	if err := database.QueryRowContext(context.Background(),
		"SELECT value FROM settings WHERE key = 'auth.passkey_prompt'").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "true" {
		t.Fatalf("stored %q", stored)
	}
}

func TestPasskeyPromptRejectsAnythingButOnAndOff(t *testing.T) {
	server, database := passkeyPromptServer(t, true)
	for _, value := range []string{`"ja"`, `1`, `"1"`, `""`, `null`, `[]`, `"TRUE"`} {
		rec := putSettings(t, server, `{"auth.passkey_prompt":`+value+`}`)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: expected 422, got %d", value, rec.Code)
		}
	}
	var count int
	if err := database.QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM settings WHERE key = 'auth.passkey_prompt'").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("a rejected value must not be stored")
	}
}

func TestBooleansStayInvalidForOtherSettings(t *testing.T) {
	server, _ := passkeyPromptServer(t, true)
	for _, body := range []string{`{"ui.default_ttl":true}`, `{"instance.name":true}`} {
		if rec := putSettings(t, server, body); rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: expected 422, got %d", body, rec.Code)
		}
	}
}

func TestPasskeyPromptNeedsPasskeySupport(t *testing.T) {
	server, _ := passkeyPromptServer(t, false)
	if rec := putSettings(t, server, `{"auth.passkey_prompt":true}`); rec.Code != http.StatusOK {
		t.Fatalf("switching on: %d %s", rec.Code, rec.Body.String())
	}
	if statusPasskeyPrompt(t, server) {
		t.Fatal("without passkey support there is nothing to ask for")
	}
}

func TestPasskeyPromptAppearsInTheSettingsList(t *testing.T) {
	server, _ := passkeyPromptServer(t, true)
	rec := httptest.NewRecorder()
	server.handleGetSettings(rec, httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil))

	var body struct {
		Settings []setting `json:"settings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, entry := range body.Settings {
		if entry.Key == "auth.passkey_prompt" {
			if entry.Kind != "bool" || entry.Value != "false" || entry.Default != "false" {
				t.Fatalf("unexpected definition: %+v", entry)
			}
			return
		}
	}
	t.Fatal("the setting is missing from the list")
}

func TestStatusSaysWhetherPasskeysAreAvailable(t *testing.T) {
	for _, withPasskeys := range []bool{true, false} {
		server, _ := passkeyPromptServer(t, withPasskeys)
		rec := httptest.NewRecorder()
		server.handleStatus(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))

		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if got, ok := body["passkeys_available"].(bool); !ok || got != withPasskeys {
			t.Errorf("passkeys_available = %v, want %v", body["passkeys_available"], withPasskeys)
		}
	}
}
