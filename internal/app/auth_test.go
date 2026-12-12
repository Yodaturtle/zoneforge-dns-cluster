package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zoneforge/internal/auth"
	"zoneforge/internal/config"
)

// loggedIn sets up an instance with one administrator and returns the handler
// plus the cookie and CSRF token a browser would be holding.
func loggedIn(t *testing.T) (http.Handler, *http.Cookie, string) {
	t.Helper()

	h := testServer(t, &config.Config{}, true)

	if rec := postJSON(t, h, "/api/v1/setup", goodSetup); rec.Code != http.StatusCreated {
		t.Fatalf("setup failed: %d %s", rec.Code, rec.Body.String())
	}

	rec := postJSON(t, h, "/api/v1/auth/login",
		`{"username":"example-user","password":"a-long-test-password"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}

	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.CSRFToken == "" {
		t.Fatal("login did not return a CSRF token")
	}

	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("login did not set a session cookie")
	}

	return h, cookie, body.CSRFToken
}

func authed(t *testing.T, h http.Handler, method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
	t.Helper()

	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}

	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if csrf != "" {
		req.Header.Set(auth.CSRFHeader, csrf)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestLoginSetsHttpOnlyCookieAndReturnsCSRFToken(t *testing.T) {
	_, cookie, csrf := loggedIn(t)

	if !cookie.HttpOnly {
		t.Error("the session cookie must be HttpOnly")
	}
	if cookie.SameSite != http.SameSiteLaxMode {
		t.Error("the session cookie should be SameSite=Lax")
	}
	if cookie.Value == csrf {
		t.Error("session token and CSRF token must not be the same value")
	}
}

func TestLoginRejectsWrongPasswordWithoutRevealingTheUser(t *testing.T) {
	h, _, _ := loggedIn(t)

	wrongPassword := postJSON(t, h, "/api/v1/auth/login",
		`{"username":"example-user","password":"wrong-but-long-enough"}`)
	unknownUser := postJSON(t, h, "/api/v1/auth/login",
		`{"username":"doesnotexist","password":"wrong-but-long-enough"}`)

	if wrongPassword.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for a wrong password, got %d", wrongPassword.Code)
	}
	if unknownUser.Code != wrongPassword.Code {
		t.Error("an unknown user must not be distinguishable from a wrong password")
	}
	type errorEnvelope struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	var wrongBody, unknownBody errorEnvelope
	if err := json.Unmarshal(wrongPassword.Body.Bytes(), &wrongBody); err != nil {
		t.Fatalf("decoding wrong-password response: %v", err)
	}
	if err := json.Unmarshal(unknownUser.Body.Bytes(), &unknownBody); err != nil {
		t.Fatalf("decoding unknown-user response: %v", err)
	}
	if wrongBody.Error.Code != unknownBody.Error.Code || wrongBody.Error.Message != unknownBody.Error.Message {
		t.Error("the stable failure fields must be identical")
	}
}

func TestProtectedEndpointsRejectAnonymousRequests(t *testing.T) {
	h, _, _ := loggedIn(t)

	for _, path := range []string{"/api/v1/auth/me", "/api/v1/nodes"} {
		rec := get(t, h, path)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s should require authentication, got %d", path, rec.Code)
		}
	}
}

func TestMeReturnsTheLoggedInUser(t *testing.T) {
	h, cookie, csrf := loggedIn(t)

	rec := authed(t, h, http.MethodGet, "/api/v1/auth/me", "", cookie, csrf)

	var body struct {
		Username      string `json:"username"`
		IsGlobalAdmin bool   `json:"is_global_admin"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Username != "example-user" || !body.IsGlobalAdmin {
		t.Fatalf("unexpected user payload: %s", rec.Body.String())
	}
}

// The cookie alone must not be enough for a write. This is what stops a form
// on another site from creating a node in the background.
func TestWritesRequireTheCSRFHeader(t *testing.T) {
	h, cookie, csrf := loggedIn(t)
	const payload = `{"name":"ns1","api_url":"http://192.0.2.100:8081","api_key":"k"}`

	without := authed(t, h, http.MethodPost, "/api/v1/nodes", payload, cookie, "")
	if without.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without a CSRF token, got %d", without.Code)
	}

	wrong := authed(t, h, http.MethodPost, "/api/v1/nodes", payload, cookie, "not-the-token")
	if wrong.Code != http.StatusForbidden {
		t.Fatalf("expected 403 with a wrong CSRF token, got %d", wrong.Code)
	}

	// With the real token the request gets as far as the node itself, which
	// does not exist in a test - anything but 403 proves the check passed.
	with := authed(t, h, http.MethodPost, "/api/v1/nodes", payload, cookie, csrf)
	if with.Code == http.StatusForbidden {
		t.Fatalf("a valid CSRF token was rejected: %s", with.Body.String())
	}
}

func TestReadsDoNotRequireTheCSRFHeader(t *testing.T) {
	h, cookie, _ := loggedIn(t)

	rec := authed(t, h, http.MethodGet, "/api/v1/nodes", "", cookie, "")

	if rec.Code != http.StatusOK {
		t.Fatalf("a GET should not need a CSRF token, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestLogoutInvalidatesTheSession(t *testing.T) {
	h, cookie, csrf := loggedIn(t)

	if rec := authed(t, h, http.MethodPost, "/api/v1/auth/logout", "", cookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("logout failed: %d %s", rec.Code, rec.Body.String())
	}

	rec := authed(t, h, http.MethodGet, "/api/v1/auth/me", "", cookie, csrf)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("the session should be gone after logout, got %d", rec.Code)
	}
}

func TestNodeCreationStoresNoPlaintextKeyInTheResponse(t *testing.T) {
	h, cookie, csrf := loggedIn(t)

	rec := authed(t, h, http.MethodPost, "/api/v1/nodes",
		`{"name":"ns1","api_url":"http://192.0.2.100:8081","api_key":"super-secret-key"}`,
		cookie, csrf)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "super-secret-key") {
		t.Fatal("the API key must never appear in a response")
	}
}

func TestNodeListNeverExposesTheAPIKey(t *testing.T) {
	h, cookie, csrf := loggedIn(t)
	authed(t, h, http.MethodPost, "/api/v1/nodes",
		`{"name":"ns1","api_url":"http://192.0.2.100:8081","api_key":"super-secret-key"}`,
		cookie, csrf)

	rec := authed(t, h, http.MethodGet, "/api/v1/nodes", "", cookie, "")

	if strings.Contains(rec.Body.String(), "super-secret-key") {
		t.Fatal("the API key must never appear in the node list")
	}
	if !strings.Contains(rec.Body.String(), "ns1") {
		t.Fatalf("the node itself should be listed: %s", rec.Body.String())
	}
}

func TestNodeURLsMustUseHTTP(t *testing.T) {
	h, cookie, csrf := loggedIn(t)

	rec := authed(t, h, http.MethodPost, "/api/v1/nodes",
		`{"name":"bad","api_url":"file:///etc/passwd","api_key":"k"}`, cookie, csrf)

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for a non-http URL, got %d: %s", rec.Code, rec.Body.String())
	}
}
