package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"zoneforge/internal/config"
	"zoneforge/internal/integrations"
	"zoneforge/internal/permissions"
)

func TestGenericAPIKeyAuthenticatesExplicitScope(t *testing.T) {
	database := newTestDB(t)
	store := integrations.NewAPIKeyStore(database)
	_, secret, err := store.Create(context.Background(), "reader", "admin", []string{permissions.ZoneRead})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{cfg: &config.Config{}, deps: Deps{APIKeys: store}}
	handler := server.requirePermission(permissions.ZoneRead, func(w http.ResponseWriter, r *http.Request) {
		if APIKeyFrom(r.Context()) == nil {
			t.Fatal("API key context missing")
		}
		w.WriteHeader(http.StatusNoContent)
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestGenericAPIKeyCannotUseMissingScope(t *testing.T) {
	database := newTestDB(t)
	store := integrations.NewAPIKeyStore(database)
	_, secret, err := store.Create(context.Background(), "reader", "admin", []string{permissions.ZoneRead})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{cfg: &config.Config{}, deps: Deps{APIKeys: store}}
	handler := server.requirePermission(permissions.ClusterManage, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/clusters", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestGenericAPIKeyCannotUseInteractiveSessionEndpoint(t *testing.T) {
	database := newTestDB(t)
	store := integrations.NewAPIKeyStore(database)
	_, secret, err := store.Create(context.Background(), "reader", "admin", []string{permissions.ZoneRead})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{cfg: &config.Config{}, deps: Deps{APIKeys: store}}
	handler := server.requireInteractiveSession(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestGenericAPIKeyCrossZoneReadNeedsExplicitScope(t *testing.T) {
	database := newTestDB(t)
	store := integrations.NewAPIKeyStore(database)
	_, secret, err := store.Create(context.Background(), "operations", "admin", []string{permissions.OperationRead})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{cfg: &config.Config{}, deps: Deps{APIKeys: store}}
	handler := server.requireSessionOrAPIKeyPermission(permissions.ZoneRead, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
}
