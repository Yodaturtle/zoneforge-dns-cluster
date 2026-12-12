package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zoneforge/internal/config"
)

func TestSettingJSONValueAcceptsString(t *testing.T) {
	got, err := settingJSONValue(json.RawMessage(`"600"`))
	if err != nil {
		t.Fatalf("expected string setting to be accepted: %v", err)
	}
	if got != "600" {
		t.Fatalf("expected 600, got %q", got)
	}
}

func TestSettingJSONValueAcceptsNumber(t *testing.T) {
	got, err := settingJSONValue(json.RawMessage(`600`))
	if err != nil {
		t.Fatalf("expected numeric setting to be accepted: %v", err)
	}
	if got != "600" {
		t.Fatalf("expected 600, got %q", got)
	}
}

func TestSettingJSONValueRejectsOtherJSONTypes(t *testing.T) {
	for _, input := range []string{`true`, `null`, `{}`, `[]`} {
		if _, err := settingJSONValue(json.RawMessage(input)); err == nil {
			t.Fatalf("expected %s to be rejected", input)
		}
	}
}

func TestUpdateSettingsAcceptsNumericDefaultTTL(t *testing.T) {
	database := newTestDB(t)
	server := &Server{
		cfg:  &config.Config{},
		log:  discardLogger(),
		deps: Deps{DB: database},
	}

	req := httptest.NewRequest(http.MethodPut, "/api/v1/settings", strings.NewReader(`{"ui.default_ttl":600}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.handleUpdateSettings(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected numeric TTL to be accepted, got %d: %s", rec.Code, rec.Body.String())
	}

	var stored string
	if err := database.QueryRowContext(req.Context(), "SELECT value FROM settings WHERE key = ?", "ui.default_ttl").Scan(&stored); err != nil {
		t.Fatalf("reading stored TTL: %v", err)
	}
	if stored != "600" {
		t.Fatalf("expected normalized TTL 600, got %q", stored)
	}
}

func TestUpdateSettingsAcceptsSOADefaults(t *testing.T) {
	database := newTestDB(t)
	server := &Server{cfg: &config.Config{}, log: discardLogger(), deps: Deps{DB: database}}

	req := httptest.NewRequest(http.MethodPut, "/api/v1/settings", strings.NewReader(`{
		"soa.ttl":3600,"soa.refresh":3600,"soa.retry":900,"soa.expire":1209600,"soa.negative_ttl":600
	}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.handleUpdateSettings(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected SOA defaults to be accepted, got %d: %s", rec.Code, rec.Body.String())
	}

	for key, want := range map[string]string{
		"soa.ttl": "3600", "soa.refresh": "3600", "soa.retry": "900",
		"soa.expire": "1209600", "soa.negative_ttl": "600",
	} {
		var got string
		if err := database.QueryRowContext(req.Context(), "SELECT value FROM settings WHERE key = ?", key).Scan(&got); err != nil {
			t.Fatalf("reading %s: %v", key, err)
		}
		if got != want {
			t.Fatalf("%s = %q, want %q", key, got, want)
		}
	}
}

func TestUpdateSettingsRejectsZeroSOATimer(t *testing.T) {
	database := newTestDB(t)
	server := &Server{cfg: &config.Config{}, log: discardLogger(), deps: Deps{DB: database}}

	req := httptest.NewRequest(http.MethodPut, "/api/v1/settings", strings.NewReader(`{"soa.retry":0}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.handleUpdateSettings(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected zero SOA timer to be rejected, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestUpdateSettingsAcceptsMaintenanceConfiguration(t *testing.T) {
	database := newTestDB(t)
	server := &Server{cfg: &config.Config{}, log: discardLogger(), deps: Deps{DB: database}}

	body := `{
		"maintenance.timezone":"Europe/Berlin",
		"maintenance.windows":"[{\"id\":\"backup\",\"name\":\"Nightly backup\",\"days\":[0,1,2,3,4,5,6],\"start\":\"03:00\",\"duration_minutes\":60,\"enabled\":true}]",
		"maintenance.manual_until":"2026-10-06T15:00:00Z"
	}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/settings", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.handleUpdateSettings(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected maintenance settings to be accepted, got %d: %s", rec.Code, rec.Body.String())
	}

	for key := range map[string]bool{
		"maintenance.timezone":     true,
		"maintenance.windows":      true,
		"maintenance.manual_until": true,
	} {
		var stored string
		if err := database.QueryRowContext(req.Context(), "SELECT value FROM settings WHERE key = ?", key).Scan(&stored); err != nil {
			t.Fatalf("reading %s: %v", key, err)
		}
		if stored == "" && key != "maintenance.manual_until" {
			t.Fatalf("expected %s to be stored", key)
		}
	}
}

func TestUpdateSettingsRejectsInvalidMaintenanceWindow(t *testing.T) {
	database := newTestDB(t)
	server := &Server{cfg: &config.Config{}, log: discardLogger(), deps: Deps{DB: database}}

	body := `{"maintenance.windows":"[{\"id\":\"backup\",\"name\":\"Nightly backup\",\"days\":[],\"start\":\"03:00\",\"duration_minutes\":60,\"enabled\":true}]"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/settings", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.handleUpdateSettings(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected invalid maintenance window to be rejected, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestUpdateSettingsAcceptsNodeFailureThreshold(t *testing.T) {
	database := newTestDB(t)
	server := &Server{cfg: &config.Config{}, log: discardLogger(), deps: Deps{DB: database}}

	req := httptest.NewRequest(http.MethodPut, "/api/v1/settings", strings.NewReader(`{"health.node_failure_threshold":3}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.handleUpdateSettings(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected node failure threshold to be accepted, got %d: %s", rec.Code, rec.Body.String())
	}

	var stored string
	if err := database.QueryRowContext(req.Context(), "SELECT value FROM settings WHERE key = ?", "health.node_failure_threshold").Scan(&stored); err != nil {
		t.Fatalf("reading stored node failure threshold: %v", err)
	}
	if stored != "3" {
		t.Fatalf("expected normalized threshold 3, got %q", stored)
	}
}

func TestUpdateSettingsRejectsInvalidNodeFailureThreshold(t *testing.T) {
	for _, value := range []string{"0", "101"} {
		database := newTestDB(t)
		server := &Server{cfg: &config.Config{}, log: discardLogger(), deps: Deps{DB: database}}

		req := httptest.NewRequest(http.MethodPut, "/api/v1/settings", strings.NewReader(`{"health.node_failure_threshold":`+value+`}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		server.handleUpdateSettings(rec, req)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("threshold %s: expected 422, got %d: %s", value, rec.Code, rec.Body.String())
		}
	}
}
