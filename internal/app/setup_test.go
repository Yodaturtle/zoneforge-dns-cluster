package app

import (
	"encoding/json"
	"net/http"
	"testing"

	"zoneforge/internal/config"
)

const goodSetup = `{
	"instance_name": "Example DNS",
	"username": "example-user",
	"display_name": "Example Admin",
	"password": "a-long-test-password"
}`

func setupServer(t *testing.T) http.Handler {
	t.Helper()
	return testServer(t, &config.Config{}, true)
}

func TestSetupCreatesFirstAdministrator(t *testing.T) {
	h := setupServer(t)

	rec := postJSON(t, h, "/api/v1/setup", goodSetup)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	var body struct {
		Username string `json:"username"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Username != "example-user" {
		t.Errorf("expected the created username in the response, got %q", body.Username)
	}
}

// The only thing protecting an unauthenticated setup endpoint: it works
// exactly once, so a configured instance cannot be claimed a second time.
func TestSetupCanOnlyRunOnce(t *testing.T) {
	h := setupServer(t)

	if rec := postJSON(t, h, "/api/v1/setup", goodSetup); rec.Code != http.StatusCreated {
		t.Fatalf("first setup should succeed, got %d: %s", rec.Code, rec.Body.String())
	}

	rec := postJSON(t, h, "/api/v1/setup", goodSetup)

	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on the second attempt, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestStatusFlipsAfterSetup(t *testing.T) {
	h := setupServer(t)
	postJSON(t, h, "/api/v1/setup", goodSetup)

	rec := get(t, h, "/api/v1/status")

	var body struct {
		SetupRequired bool   `json:"setup_required"`
		InstanceName  string `json:"instance_name"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.SetupRequired {
		t.Error("setup must no longer be required once completed")
	}
	if body.InstanceName != "Example DNS" {
		t.Errorf("expected the chosen instance name, got %q", body.InstanceName)
	}
}

func TestSetupRejectsShortPassword(t *testing.T) {
	h := setupServer(t)

	rec := postJSON(t, h, "/api/v1/setup", `{
		"instance_name": "x",
		"username": "example-user",
		"password": "short"
	}`)

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d: %s", rec.Code, rec.Body.String())
	}
}

// A rejected setup must leave nothing behind - otherwise a failed attempt
// would block the username for the real administrator.
func TestFailedSetupLeavesInstanceUntouched(t *testing.T) {
	h := setupServer(t)

	postJSON(t, h, "/api/v1/setup", `{
		"instance_name": "x",
		"username": "example-user",
		"password": "short"
	}`)

	rec := postJSON(t, h, "/api/v1/setup", goodSetup)

	if rec.Code != http.StatusCreated {
		t.Fatalf("setup should still be possible after a rejected attempt, got %d: %s",
			rec.Code, rec.Body.String())
	}
}

func TestSetupRejectsMalformedBody(t *testing.T) {
	h := setupServer(t)

	rec := postJSON(t, h, "/api/v1/setup", "{not json")

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}
