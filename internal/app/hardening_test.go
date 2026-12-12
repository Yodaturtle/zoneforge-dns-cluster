package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zoneforge/internal/db"
	"zoneforge/internal/totp"
)

// Tests for the hardening of proxy headers, second factor, sessions and zone
// placement rights.

func TestClientIPIgnoresEntriesTheCallerInvented(t *testing.T) {
	proxies := []string{"192.0.2.10", "198.51.100.0/24"}

	cases := []struct {
		name      string
		remote    string
		forwarded []string
		want      string
	}{
		{"direct caller, header ignored", "203.0.113.7:4711", []string{"192.0.2.99"}, "203.0.113.7"},
		{"one proxy", "192.0.2.10:443", []string{"203.0.113.7"}, "203.0.113.7"},
		// The client sent its own header; the proxy appended the real address.
		{"forged leftmost entry", "192.0.2.10:443", []string{"203.0.113.99, 203.0.113.7"}, "203.0.113.7"},
		{"two own proxies", "192.0.2.10:443", []string{"203.0.113.99, 203.0.113.7, 198.51.100.4"}, "203.0.113.7"},
		{"header split over two lines", "192.0.2.10:443", []string{"203.0.113.99", "203.0.113.7"}, "203.0.113.7"},
		{"not an address", "192.0.2.10:443", []string{"<script>"}, "192.0.2.10"},
		{"only own proxies", "192.0.2.10:443", []string{"198.51.100.4"}, "192.0.2.10"},
		{"no header", "192.0.2.10:443", nil, "192.0.2.10"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = tc.remote
		for _, value := range tc.forwarded {
			req.Header.Add("X-Forwarded-For", value)
		}
		if got := clientIP(req, proxies); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// totpSetup enables the authenticator factor for the fixture's administrator
// and returns the secret.
func totpSetup(t *testing.T, f *ssoFixture) string {
	t.Helper()
	rec := authed(t, f.handler, http.MethodPost, "/api/v1/account/totp", "{}", f.adminCookie, f.adminCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("starting TOTP setup failed: %d %s", rec.Code, rec.Body.String())
	}
	var begin struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &begin)

	code, _ := totp.Code(begin.Secret, time.Now())
	rec = authed(t, f.handler, http.MethodPost, "/api/v1/account/totp/confirm",
		`{"code":"`+code+`"}`, f.adminCookie, f.adminCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("confirming TOTP failed: %d %s", rec.Code, rec.Body.String())
	}
	return begin.Secret
}

func TestActiveSecondFactorCannotBeReplacedWithoutACode(t *testing.T) {
	f := newSSOFixture(t)
	totpSetup(t, f)

	// Before the fix this call silently switched the factor off.
	rec := authed(t, f.handler, http.MethodPost, "/api/v1/account/totp", "{}", f.adminCookie, f.adminCSRF)
	if rec.Code != http.StatusConflict {
		t.Fatalf("starting a new setup over an active factor must be refused, got %d", rec.Code)
	}

	account, _ := f.users.ByUsername(context.Background(), "example-user")
	if !account.TOTPEnabled {
		t.Fatal("the active second factor was switched off by starting a new setup")
	}
}

func TestSecondFactorCodeWorksOnlyOnce(t *testing.T) {
	f := newSSOFixture(t)
	secret := totpSetup(t, f)
	code, _ := totp.Code(secret, time.Now())
	login := `{"username":"example-user","password":"a-long-test-password","code":"` + code + `"}`

	if rec := postJSON(t, f.handler, "/api/v1/auth/login", login); rec.Code != http.StatusOK {
		t.Fatalf("login with a fresh code failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, f.handler, "/api/v1/auth/login", login); rec.Code != http.StatusUnauthorized {
		t.Fatalf("the same code was accepted a second time: %d", rec.Code)
	}
}

func TestSwitchingTheSecondFactorOffIsThrottled(t *testing.T) {
	f := newSSOFixture(t)
	totpSetup(t, f)

	last := 0
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/account/totp", strings.NewReader(`{"code":"000000"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", f.adminCSRF)
		req.AddCookie(f.adminCookie)
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		last = rec.Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("guessing the code must be stopped after a few attempts, last answer %d", last)
	}
}

func TestStepUpIsThrottled(t *testing.T) {
	f := newSSOFixture(t)
	cookie, csrf := loginLocalUser(t, f.handler, "example-user", "a-long-test-password")

	last := 0
	for i := 0; i < 6; i++ {
		rec := authed(t, f.handler, http.MethodPost, "/api/v1/auth/step-up",
			`{"password":"wrong-but-long-enough"}`, cookie, csrf)
		last = rec.Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("guessing the password inside a session must be stopped, last answer %d", last)
	}
}

func TestPasswordChangeEndsOtherSessions(t *testing.T) {
	f := newSSOFixture(t)
	other, _ := loginLocalUser(t, f.handler, "example-user", "a-long-test-password")

	rec := authed(t, f.handler, http.MethodPost, "/api/v1/account/password",
		`{"current_password":"a-long-test-password","new_password":"a-new-long-password"}`,
		f.adminCookie, f.adminCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("changing the password failed: %d %s", rec.Code, rec.Body.String())
	}

	if rec := authed(t, f.handler, http.MethodGet, "/api/v1/auth/me", "", other, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("another session survived the password change: %d", rec.Code)
	}
	if rec := authed(t, f.handler, http.MethodGet, "/api/v1/auth/me", "", f.adminCookie, ""); rec.Code != http.StatusOK {
		t.Errorf("the session that changed the password must stay: %d", rec.Code)
	}
}

func TestZonePlacementIsReservedForSystemAdministrators(t *testing.T) {
	f := newSSOFixture(t)
	ctx := context.Background()

	const zoneID = "01HZZZZZZZZZZZZZZZZZZZZZZZ"
	if _, err := f.db.ExecContext(ctx,
		"INSERT INTO zones (id, name, created_at, updated_at) VALUES (?, 'example.org.', ?, ?)",
		zoneID, db.Now(), db.Now()); err != nil {
		t.Fatalf("creating zone: %v", err)
	}

	const password = "another-long-password"
	created := authed(t, f.handler, http.MethodPost, "/api/v1/users",
		`{"username":"zone-manager","display_name":"Zone Manager","email":"","password":"`+password+`"}`,
		f.adminCookie, f.adminCSRF)
	if created.Code != http.StatusCreated {
		t.Fatalf("creating user failed: %d", created.Code)
	}
	manager, _ := f.users.ByUsername(ctx, "zone-manager")
	if err := f.users.GrantZoneAccess(ctx, zoneID, "user", manager.ID, "manage"); err != nil {
		t.Fatalf("granting zone access: %v", err)
	}
	cookie, csrf := loginLocalUser(t, f.handler, "zone-manager", password)

	// Somebody who manages one zone could move it between name servers.
	for _, call := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/v1/zones/" + zoneID + "/secondaries", `{"node_id":"x"}`},
		{http.MethodDelete, "/api/v1/zones/" + zoneID + "/secondaries/x", ""},
		{http.MethodPost, "/api/v1/zones/" + zoneID + "/promote", `{"node_id":"x"}`},
		{http.MethodPost, "/api/v1/zones/" + zoneID + "/mode", `{"management_mode":"observed"}`},
		{http.MethodPost, "/api/v1/zones/" + zoneID + "/tsig", `{"key_id":"x"}`},
	} {
		rec := authed(t, f.handler, call.method, call.path, call.body, cookie, csrf)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"forbidden"`) {
			t.Errorf("%s %s: a zone manager reached a placement operation (%d %s)",
				call.method, call.path, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	}
}
