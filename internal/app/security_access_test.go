package app

import (
	"encoding/json"
	"net/http"
	"testing"

	"zoneforge/internal/auth"
)

func loginLocalUser(t *testing.T, h http.Handler, username, password string) (*http.Cookie, string) {
	t.Helper()
	rec := postJSON(t, h, "/api/v1/auth/login", `{"username":"`+username+`","password":"`+password+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("login for %s failed: %d %s", username, rec.Code, rec.Body.String())
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.CSRFToken == "" {
		t.Fatalf("login for %s did not return a CSRF token: %s", username, rec.Body.String())
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == auth.SessionCookie {
			return cookie, body.CSRFToken
		}
	}
	t.Fatalf("login for %s did not set a session cookie", username)
	return nil, ""
}

func TestNonAdminCannotReachAdministrativeAPIsByDirectURL(t *testing.T) {
	h, adminCookie, adminCSRF := loggedIn(t)
	const password = "another-long-password"
	created := authed(t, h, http.MethodPost, "/api/v1/users",
		`{"username":"zone-user","display_name":"Zone User","email":"zone-user@example.org","password":"`+password+`"}`,
		adminCookie, adminCSRF)
	if created.Code != http.StatusCreated {
		t.Fatalf("creating non-admin user failed: %d %s", created.Code, created.Body.String())
	}

	cookie, csrf := loginLocalUser(t, h, "zone-user", password)
	paths := []string{
		"/api/v1/users",
		"/api/v1/groups",
		"/api/v1/settings",
		"/api/v1/logs",
		"/api/v1/diagnostics",
		"/api/v1/nodes",
		"/api/v1/clusters",
		"/api/v1/templates",
		"/api/v1/notifications",
		"/api/v1/mail/settings",
		"/api/v1/mail/log",
		"/api/v1/mail/mode",
		"/api/v1/privacy/report",
		"/api/v1/privacy/report.md",
		"/api/v1/operations",
		"/api/v1/audit",
		"/api/v1/login-events",
		"/api/v1/federation/connections",
		"/api/v1/api-keys",
	}
	for _, path := range paths {
		rec := authed(t, h, http.MethodGet, path, "", cookie, csrf)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s must reject a non-admin with 403, got %d: %s", path, rec.Code, rec.Body.String())
		}
	}

	deleteRec := authed(t, h, http.MethodDelete, "/api/v1/users/not-a-real-user", "", cookie, csrf)
	if deleteRec.Code != http.StatusForbidden {
		t.Errorf("user deletion must reject a non-admin with 403, got %d: %s", deleteRec.Code, deleteRec.Body.String())
	}
}
