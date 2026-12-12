package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"zoneforge/internal/sso"
	"zoneforge/internal/sso/ssotest"
	"zoneforge/internal/users"
)

// Tests for the behaviour of the sign-in through a provider: saving is not
// activating, the addresses have a fixed form (and the previous ones keep
// working), accounts without access are marked, rights come from
// assignments.

func (f *ssoFixture) admin(t *testing.T, method, path string, body any) (int, map[string]any) {
	t.Helper()
	raw := ""
	if body != nil {
		encoded, _ := json.Marshal(body)
		raw = string(encoded)
	}
	rec := authed(t, f.handler, method, path, raw, f.adminCookie, f.adminCSRF)
	decoded := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &decoded)
	return rec.Code, decoded
}

func (f *ssoFixture) configView(t *testing.T) map[string]any {
	t.Helper()
	status, body := f.admin(t, http.MethodGet, "/api/v1/sso/config", nil)
	if status != http.StatusOK {
		t.Fatalf("reading configuration failed: %d", status)
	}
	return body["config"].(map[string]any)
}

func errorCode(body map[string]any) string {
	failure, _ := body["error"].(map[string]any)
	code, _ := failure["code"].(string)
	return code
}

// --- Save, check, activate ----------------------------------------------------

func TestSSOSavingStoresIncompleteDataWithoutSwitchingOn(t *testing.T) {
	f := newSSOFixture(t)
	if status, _ := f.admin(t, http.MethodPost, "/api/v1/sso/active", map[string]any{"active": false}); status != http.StatusOK {
		t.Fatalf("switching off failed: %d", status)
	}

	// Incomplete and wrong: it is saved anyway, without a connection test.
	status, body := f.admin(t, http.MethodPut, "/api/v1/sso/config", map[string]any{
		"provider": "keycloak", "server_url": "http://127.0.0.1:1", "realm": "does-not-exist", "client_id": "",
	})
	if status != http.StatusOK {
		t.Fatalf("incomplete settings must be storable: %d %v", status, body)
	}
	view := f.configView(t)
	if view["status"] != "saved" || view["mode"] != "disabled" {
		t.Fatalf("saving must not switch the sign-in on: status=%v mode=%v", view["status"], view["mode"])
	}
	if view["issuer"] != "http://127.0.0.1:1/realms/does-not-exist" || view["realm"] != "does-not-exist" {
		t.Fatalf("the issuer must be built from server and realm: %v", view["issuer"])
	}

	// Activating checks first and refuses.
	status, body = f.admin(t, http.MethodPost, "/api/v1/sso/active", map[string]any{"active": true})
	if status != http.StatusUnprocessableEntity || errorCode(body) != "sso_not_activated" {
		t.Fatalf("activation with a broken connection must be refused: %d %v", status, body)
	}
	if f.configView(t)["mode"] != "disabled" {
		t.Fatal("a refused activation must leave the sign-in switched off")
	}
	if f.sso.Public(context.Background()).Enabled {
		t.Fatal("the login page must not offer the provider")
	}
}

func TestSSOCheckReportsEachPartOnItsOwn(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.EditDirectory(func(d *ssotest.Directory) {
		fullDirectory(d)
		d.Rights = map[string]bool{"view-users": true}
	})
	f.saveConfig(t, map[string]any{"directory_enabled": true})

	status, body := f.admin(t, http.MethodPost, "/api/v1/sso/check", map[string]any{})
	if status != http.StatusOK {
		t.Fatalf("check failed: %d %v", status, body)
	}
	check := body["check"].(map[string]any)
	if check["ok"] != true || check["discovery"].(map[string]any)["ok"] != true || check["client"].(map[string]any)["ok"] != true {
		t.Fatalf("discovery and client must be reported as fine: %v", check)
	}
	directory := check["directory"].(map[string]any)
	if directory["groups"].(map[string]any)["read"] != true || directory["groups"].(map[string]any)["count"].(float64) == 0 {
		t.Errorf("readable groups must be counted: %v", directory["groups"])
	}
	// A missing right does not make the check an error; it is named.
	if directory["client_roles"].(map[string]any)["read"] != false {
		t.Errorf("unreadable client roles must be reported: %v", directory["client_roles"])
	}
	view := f.configView(t)
	if view["check_ok"] != true || view["check_current"] != true {
		t.Errorf("the outcome must be remembered for the stored data: %v %v", view["check_ok"], view["check_current"])
	}

	// Changed connection data: the check no longer applies to it.
	f.admin(t, http.MethodPost, "/api/v1/sso/active", map[string]any{"active": false})
	f.admin(t, http.MethodPut, "/api/v1/sso/config", map[string]any{"client_secret": "another-secret"})
	if f.configView(t)["check_current"] != false {
		t.Error("a check must not count for connection data it was not run for")
	}
}

func TestSSOWrongSecretIsFoundByTheCheck(t *testing.T) {
	f := newSSOFixture(t)
	f.admin(t, http.MethodPost, "/api/v1/sso/active", map[string]any{"active": false})
	f.admin(t, http.MethodPut, "/api/v1/sso/config", map[string]any{"client_secret": "wrong"})

	status, body := f.admin(t, http.MethodPost, "/api/v1/sso/active", map[string]any{"active": true})
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("a wrong secret must keep the sign-in off: %d %v", status, body)
	}
	if body["needs_login_test"] == true {
		t.Error("a refused secret is a failure, not something a trial sign-in could settle")
	}
}

func TestSSOChangedConnectionOfAnActiveSignInIsCheckedAfterSaving(t *testing.T) {
	f := newSSOFixture(t)
	status, body := f.admin(t, http.MethodPut, "/api/v1/sso/config", map[string]any{"client_secret": "wrong"})
	if status != http.StatusOK {
		t.Fatalf("saving must succeed: %d %v", status, body)
	}
	if body["check_failed"] != true {
		t.Fatalf("the failed check must be reported so the administrator can decide: %v", body["check_failed"])
	}
	view := body["config"].(map[string]any)
	if view["mode"] != "optional" || view["status"] != "active_check_failed" {
		t.Fatalf("the sign-in stays on until somebody decides otherwise: mode=%v status=%v", view["mode"], view["status"])
	}
}

// Without a service account the client cannot prove its secret itself. Then
// a test sign-in counts - and it creates neither a session nor an account.
func TestSSOTrialSignInOpensNoSessionAndAllowsActivation(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.EditDirectory(func(d *ssotest.Directory) { d.ServiceAccount = false })
	f.admin(t, http.MethodPost, "/api/v1/sso/active", map[string]any{"active": false})

	status, body := f.admin(t, http.MethodPost, "/api/v1/sso/active", map[string]any{"active": true})
	if status != http.StatusUnprocessableEntity || body["needs_login_test"] != true {
		t.Fatalf("activation must ask for a trial sign-in: %d %v", status, body)
	}

	// Somebody who is not an administrator cannot start a test.
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, sso.LoginPath+"?purpose=test", nil))
	if !strings.Contains(rec.Header().Get("Location"), "sso_error=") {
		t.Fatalf("a trial without an administrator session must be refused: %s", rec.Header().Get("Location"))
	}

	f.provider.SetCurrent(&ssotest.Person{
		Subject: "sub-probe", Username: "probe", Name: "Probe Person", Email: "probe@example.org",
		EmailVerified: true, Groups: []string{editorPath},
	})
	b := &browser{session: f.adminCookie}
	target := f.signIn(t, b, sso.LoginPath+"?purpose=test")
	if !strings.HasPrefix(target, sso.ConfirmedPath) || strings.Contains(target, "sso_error") {
		t.Fatalf("the trial must end on the confirmation page: %s", target)
	}
	if b.session != f.adminCookie {
		t.Fatal("a trial sign-in must not hand out a session")
	}
	if _, err := f.users.ByUsername(context.Background(), "probe"); err == nil {
		t.Fatal("a trial sign-in must not create an account")
	}

	status, body = f.admin(t, http.MethodGet, "/api/v1/sso/login-test", nil)
	result, _ := body["result"].(map[string]any)
	if status != http.StatusOK || result == nil || result["ok"] != true {
		t.Fatalf("the outcome of the trial must be available: %d %v", status, body)
	}
	if result["outcome"] != "create" || result["account"] != "probe" || result["username"] != "probe" {
		t.Errorf("the trial must say what a sign-in would do: %v %v", result["outcome"], result["account"])
	}
	if memberships, _ := result["memberships"].([]any); len(memberships) != 1 {
		t.Errorf("the resulting rights must be listed: %v", result["memberships"])
	}
	claims, _ := result["claims"].(map[string]any)
	if claims["sub"] != "sub-probe" {
		t.Errorf("the received claims must be shown: %v", claims)
	}
	if _, leaked := claims["nonce"]; leaked {
		t.Error("values that belong to the token itself must not be shown")
	}
	if strings.Contains(strings.ToLower(string(mustJSON(result))), "eyj") {
		t.Error("no token may be part of the outcome")
	}

	if status, body := f.admin(t, http.MethodPost, "/api/v1/sso/active", map[string]any{"active": true}); status != http.StatusOK {
		t.Fatalf("after a successful trial the sign-in can be switched on: %d %v", status, body)
	}
}

func mustJSON(value any) []byte {
	raw, _ := json.Marshal(value)
	return raw
}

// --- Addresses --------------------------------------------------------------

func redirectURIOf(t *testing.T, f *ssoFixture, startPath string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, startPath, nil))
	target, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || rec.Code != http.StatusFound {
		t.Fatalf("start did not redirect: %d", rec.Code)
	}
	return target.Query().Get("redirect_uri")
}

// An instance set up before this version has the previous addresses
// registered at the provider. They keep being sent until an administrator
// switches - otherwise nobody could sign in after the update.
func TestSSORegisteredAddressesOfEarlierVersionsStayInUse(t *testing.T) {
	f := newSSOFixture(t)
	if got := redirectURIOf(t, f, sso.LoginPath); !strings.HasSuffix(got, sso.CallbackPath) {
		t.Fatalf("a fresh instance uses the new callback: %s", got)
	}

	f.admin(t, http.MethodPut, "/api/v1/sso/config", map[string]any{"legacy_paths": true})
	for _, start := range []string{sso.LoginPath, sso.LegacyLoginPath} {
		if got := redirectURIOf(t, f, start); !strings.HasSuffix(got, sso.LegacyCallbackPath) {
			t.Fatalf("%s: the registered address of the earlier version must be sent: %s", start, got)
		}
	}
	view := f.configView(t)
	if !strings.HasSuffix(view["redirect_url"].(string), sso.LegacyCallbackPath) {
		t.Errorf("clients of an earlier version must be told the address in use: %v", view["redirect_url"])
	}
	if !strings.HasSuffix(view["addresses"].(map[string]any)["redirect"].(string), sso.CallbackPath) {
		t.Errorf("the panel always shows the new address: %v", view["addresses"])
	}

	// Both callback addresses accept a sign-in.
	f.provider.SetCurrent(anna())
	b := &browser{}
	callback := legacyCallbackAfter(t, f, b)
	if target := f.callback(t, b, callback); strings.Contains(target, "sso_error") {
		t.Fatalf("sign-in over the earlier callback failed: %s", target)
	}
	if status, _ := f.me(t, b); status != http.StatusOK {
		t.Fatal("the earlier callback must open a session")
	}

	f.admin(t, http.MethodPut, "/api/v1/sso/config", map[string]any{"legacy_paths": false})
	b = &browser{}
	if target := f.signIn(t, b, sso.LoginPath); strings.Contains(target, "sso_error") {
		t.Fatalf("sign-in over the new addresses failed: %s", target)
	}
}

// legacyCallbackAfter starts a sign-in and returns the callback of the earlier
// version the provider sends the browser to.
func legacyCallbackAfter(t *testing.T, f *ssoFixture, b *browser) string {
	t.Helper()
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, sso.LegacyLoginPath, nil))
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == ssoBindingCookie {
			b.binding = cookie
		}
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("visiting the provider: %v", err)
	}
	defer resp.Body.Close()
	back, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || back.Path != sso.LegacyCallbackPath {
		t.Fatalf("the provider must send the browser to the earlier callback: %q", resp.Header.Get("Location"))
	}
	return back.RequestURI()
}

// --- Token ------------------------------------------------------------------

func TestSSOTokenIssuedToAnotherClientIsRejected(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.IDParty = "another-client"
	f.provider.SetCurrent(anna())
	if target := f.signIn(t, &browser{}, sso.LoginPath); !strings.Contains(target, sso.CodeTokenInvalid) {
		t.Fatalf("an identity token issued to another client must be rejected: %s", target)
	}
}

// With Keycloak, roles are in the access token. One issued for another client
// says nothing about the roles for this one.
func TestSSOAccessTokenOfAnotherClientGrantsNoRoles(t *testing.T) {
	f := newSSOFixture(t)
	f.linkedGroup(t, "Role Administrators", true, true, link("client_role", "SystemAdministrator"))
	f.provider.AccessParty = "another-client"
	f.provider.SetCurrent(bruno(nil, []string{"SystemAdministrator"}))
	if target := f.signIn(t, &browser{}, sso.LoginPath); !strings.Contains(target, sso.CodeNotPermitted) {
		t.Fatalf("roles from a token of another client must not count: %s", target)
	}
}

func TestSSOLogoutTokenIsGoodForOneUse(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())
	b := &browser{}
	f.signIn(t, b, sso.LoginPath)

	token := f.provider.LogoutToken("sub-anna", f.provider.LastSessionID("sub-anna"), map[string]any{"jti": "once"})
	if status := f.backchannel(t, token); status != http.StatusOK {
		t.Fatalf("the first use must be accepted: %d", status)
	}
	if status := f.backchannel(t, token); status != http.StatusBadRequest {
		t.Fatalf("the same logout token must not be accepted twice: %d", status)
	}
}

func TestSSOFrontchannelLogoutEndsTheNamedSessionOnly(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())
	first, second := &browser{}, &browser{}
	f.signIn(t, first, sso.LoginPath)
	firstSID := f.provider.LastSessionID("sub-anna")
	f.signIn(t, second, sso.LoginPath)

	call := func(query string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, sso.FrontchannelLogoutPath+"?"+query, nil))
		return rec
	}

	// A foreign issuer ends nothing.
	call("sid=" + url.QueryEscape(firstSID) + "&iss=" + url.QueryEscape("https://id.example.org/realms/other"))
	if status, _ := f.me(t, first); status != http.StatusOK {
		t.Fatal("a call that names another issuer must end nothing")
	}

	rec := call("sid=" + url.QueryEscape(firstSID) + "&iss=" + url.QueryEscape(f.provider.Issuer()))
	if rec.Code != http.StatusOK {
		t.Fatalf("front-channel logout answered %d", rec.Code)
	}
	if status, _ := f.me(t, first); status != http.StatusUnauthorized {
		t.Fatal("the named session must be ended")
	}
	if status, _ := f.me(t, second); status != http.StatusOK {
		t.Fatal("another session of the same person must stay")
	}
	// The provider loads the address in a frame; only it may do so.
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors "+f.provider.Server.URL) {
		t.Errorf("framing must be allowed for the provider and nobody else: %q", csp)
	}
	if again := call("sid=" + url.QueryEscape(firstSID)); again.Code != http.StatusOK {
		t.Errorf("calling it again must change nothing: %d", again.Code)
	}
}

func TestSSOSessionEndsAfterTheConfiguredLifetime(t *testing.T) {
	f := newSSOFixture(t)
	f.saveConfig(t, map[string]any{"max_session_hours": 2})
	f.provider.SetCurrent(anna())
	b := &browser{}
	f.signIn(t, b, sso.LoginPath)

	var expires string
	if err := f.db.QueryRow("SELECT expires_at FROM sessions WHERE auth_method = 'sso'").Scan(&expires); err != nil {
		t.Fatal(err)
	}
	end, err := time.Parse("2006-01-02T15:04:05.000Z", expires)
	if err != nil {
		t.Fatalf("unexpected time %q", expires)
	}
	if left := time.Until(end); left < 110*time.Minute || left > 121*time.Minute {
		t.Fatalf("the session must end after two hours, not after %s", left)
	}
}

// --- Accounts ---------------------------------------------------------------

// The local administrator account is the emergency access for the day the
// provider is down. It is never linked to it - not even with the same name
// and the same verified address.
func TestSSOLocalAdministratorIsNeverLinked(t *testing.T) {
	f := newSSOFixture(t)
	admin, err := f.users.ByUsername(context.Background(), "example-user")
	if err != nil {
		t.Fatal(err)
	}
	f.provider.SetCurrent(&ssotest.Person{
		Subject: "sub-admin", Username: "example-user", Name: "Example", Email: admin.Email,
		EmailVerified: true, Groups: []string{editorPath},
	})
	b := &browser{}
	if target := f.signIn(t, b, sso.LoginPath); strings.Contains(target, "sso_error") {
		t.Fatalf("the person must get an account of their own: %s", target)
	}

	after, _ := f.users.ByID(context.Background(), admin.ID)
	if after.External() || after.PasswordHash == "" {
		t.Fatal("the local administrator must stay local and keep its password")
	}
	twin, err := f.users.ByExternalIdentity(context.Background(), f.provider.Issuer(), "sub-admin")
	if err != nil || twin.ID == admin.ID || twin.Username != "example-user2" {
		t.Fatalf("expected a separate account with a derived name: %+v %v", twin, err)
	}
	if _, me := f.me(t, b); me.SystemAdmin {
		t.Fatal("the new account must not inherit the administrator's rights")
	}
}

func TestSSOWithoutAutomaticCreationOnlyKnownAccountsGetIn(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())
	known := &browser{}
	f.signIn(t, known, sso.LoginPath)

	f.saveConfig(t, map[string]any{"auto_create": false})
	f.provider.SetCurrent(&ssotest.Person{Subject: "sub-new", Username: "newcomer", Groups: []string{editorPath}})
	if target := f.signIn(t, &browser{}, sso.LoginPath); !strings.Contains(target, sso.CodeNotPermitted) {
		t.Fatalf("an unknown person must be turned away: %s", target)
	}
	if _, err := f.users.ByUsername(context.Background(), "newcomer"); err == nil {
		t.Fatal("no account may be created")
	}

	f.provider.SetCurrent(anna())
	if target := f.signIn(t, &browser{}, sso.LoginPath); strings.Contains(target, "sso_error") {
		t.Fatalf("an existing account must still get in: %s", target)
	}
}

func TestSSOTwoLocalAccountsWithTheSameAddressAreNeverGuessed(t *testing.T) {
	f := newSSOFixture(t)
	f.saveConfig(t, map[string]any{"link_policy": "email"})
	for _, name := range []string{"first", "second"} {
		rec := authed(t, f.handler, http.MethodPost, "/api/v1/users",
			`{"username":"`+name+`","display_name":"`+name+`","email":"duplicate@example.org","password":"an-old-long-password"}`,
			f.adminCookie, f.adminCSRF)
		if rec.Code != http.StatusCreated {
			t.Skipf("the instance does not allow two accounts with one address: %d", rec.Code)
		}
	}
	f.provider.SetCurrent(&ssotest.Person{
		Subject: "sub-duplicate", Username: "duplicate", Email: "duplicate@example.org", EmailVerified: true,
		Groups: []string{editorPath},
	})
	if target := f.signIn(t, &browser{}, sso.LoginPath); !strings.Contains(target, sso.CodeAccountConflict) {
		t.Fatalf("with more than one match the sign-in must be turned away: %s", target)
	}
}

func (f *ssoFixture) orphans(t *testing.T, refresh bool) []map[string]any {
	t.Helper()
	path := "/api/v1/sso/orphans"
	if refresh {
		path += "?refresh=1"
	}
	status, body := f.admin(t, http.MethodGet, path, nil)
	if status != http.StatusOK {
		t.Fatalf("listing accounts without access failed: %d %v", status, body)
	}
	result := []map[string]any{}
	for _, entry := range body["accounts"].([]any) {
		result = append(result, entry.(map[string]any))
	}
	return result
}

func TestSSOAccountWithoutAssignmentIsMarkedAndCanBeRemoved(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())
	f.signIn(t, &browser{}, sso.LoginPath)
	if len(f.orphans(t, false)) != 0 {
		t.Fatal("an account with access is not listed")
	}

	f.provider.Update("sub-anna", func(p *ssotest.Person) { p.Groups = nil })
	if target := f.signIn(t, &browser{}, sso.LoginPath); !strings.Contains(target, sso.CodeNotPermitted) {
		t.Fatalf("without an assignment there is no access: %s", target)
	}
	lost := f.orphans(t, false)
	if len(lost) != 1 || lost[0]["username"] != "anna.admin" || lost[0]["access_lost_reason"] != users.AccessLostAssignment {
		t.Fatalf("the account must be listed with its reason: %v", lost)
	}
	since := lost[0]["access_lost_at"]

	// A second rejected attempt does not restart the period.
	f.signIn(t, &browser{}, sso.LoginPath)
	if again := f.orphans(t, false); again[0]["access_lost_at"] != since {
		t.Fatal("the moment access was lost must be kept")
	}

	// When the person comes back, the period ends.
	f.provider.Update("sub-anna", func(p *ssotest.Person) { p.Groups = []string{adminPath} })
	f.signIn(t, &browser{}, sso.LoginPath)
	if len(f.orphans(t, false)) != 0 {
		t.Fatal("an account that is back has access again")
	}

	// Deleting affects only accounts without access.
	anna, _ := f.users.ByUsername(context.Background(), "anna.admin")
	f.stepUp(t)
	status, body := f.admin(t, http.MethodPost, "/api/v1/sso/orphans/delete", map[string]any{"ids": []string{anna.ID}})
	if status != http.StatusOK || body["removed"].(float64) != 0 {
		t.Fatalf("an account with access must not be removable this way: %d %v", status, body)
	}
	f.provider.Update("sub-anna", func(p *ssotest.Person) { p.Groups = nil })
	f.signIn(t, &browser{}, sso.LoginPath)
	status, body = f.admin(t, http.MethodPost, "/api/v1/sso/orphans/delete", map[string]any{"ids": []string{anna.ID}})
	if status != http.StatusOK || body["removed"].(float64) != 1 {
		t.Fatalf("removing the account failed: %d %v", status, body)
	}
	if _, err := f.users.ByID(context.Background(), anna.ID); err == nil {
		t.Fatal("the account must be gone")
	}
}

func TestSSOAccountGoneAtTheProviderLosesAccessAtTheNextPass(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.EditDirectory(fullDirectory)
	f.saveConfig(t, map[string]any{"directory_enabled": true})

	f.provider.SetCurrent(anna())
	gone := &browser{}
	f.signIn(t, gone, sso.LoginPath)
	stays := &browser{}
	f.provider.SetCurrent(bruno(nil, nil))
	f.provider.Update("sub-bruno", func(p *ssotest.Person) { p.Groups = []string{editorPath} })
	f.signIn(t, stays, sso.LoginPath)

	f.provider.RemovePerson("sub-anna")
	result := f.sso.Sync(context.Background(), true)
	if result.Checked != 2 || result.Lost != 1 {
		t.Fatalf("exactly the deleted person must be found: %+v", result)
	}
	lost := f.orphans(t, false)
	if len(lost) != 1 || lost[0]["username"] != "anna.admin" || lost[0]["access_lost_reason"] != users.AccessLostDirectory {
		t.Fatalf("the account must be marked as gone at the provider: %v", lost)
	}
	if status, _ := f.me(t, gone); status != http.StatusUnauthorized {
		t.Fatal("its session must be ended at once")
	}
	if status, _ := f.me(t, stays); status != http.StatusOK {
		t.Fatal("other accounts are untouched")
	}
	account, _ := f.users.ByUsername(context.Background(), "anna.admin")
	if scope, _ := f.users.EffectiveScope(context.Background(), account.ID); scope.SystemAdmin || scope.GlobalZoneAccess {
		t.Fatal("the account must have lost its rights")
	}
}

// A service account that suddenly lacks rights reports nothing specific. No
// account may be marked because of that.
func TestSSOUnansweredDirectoryMarksNobody(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.EditDirectory(fullDirectory)
	f.saveConfig(t, map[string]any{"directory_enabled": true})
	f.provider.SetCurrent(anna())
	f.signIn(t, &browser{}, sso.LoginPath)

	f.provider.EditDirectory(func(d *ssotest.Directory) { d.Rights = map[string]bool{} })
	if result := f.sso.Sync(context.Background(), true); result.Lost != 0 {
		t.Fatalf("a refusal is not an answer: %+v", result)
	}
	if len(f.orphans(t, false)) != 0 {
		t.Fatal("nobody may be marked")
	}
}

func TestSSOAccountsPastTheirPeriodAreRemovedOnlyWhenSwitchedOn(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())
	f.signIn(t, &browser{}, sso.LoginPath)
	f.provider.Update("sub-anna", func(p *ssotest.Person) { p.Groups = nil })
	f.signIn(t, &browser{}, sso.LoginPath)

	long := time.Now().UTC().Add(-40 * 24 * time.Hour).Format("2006-01-02T15:04:05.000Z")
	if _, err := f.db.Exec("UPDATE users SET access_lost_at = ? WHERE username = 'anna.admin'", long); err != nil {
		t.Fatal(err)
	}

	if result := f.sso.Sync(context.Background(), false); result.Removed != 0 {
		t.Fatal("nothing is removed while the switch is off")
	}
	f.saveConfig(t, map[string]any{"orphan_auto_delete": true, "orphan_days": 60})
	if result := f.sso.Sync(context.Background(), false); result.Removed != 0 {
		t.Fatal("the period has not run out yet")
	}
	f.saveConfig(t, map[string]any{"orphan_days": 30})
	if result := f.sso.Sync(context.Background(), false); result.Removed != 1 {
		t.Fatalf("the account past its period must be removed: %+v", result)
	}
	if _, err := f.users.ByUsername(context.Background(), "anna.admin"); err == nil {
		t.Fatal("the account must be gone")
	}
}

// --- Rights only from assignments --------------------------------------------

func TestSSORightsOfProviderAccountsComeFromAssignmentsOnly(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(&ssotest.Person{Subject: "sub-zoe", Username: "zoe", Groups: []string{editorPath}})
	b := &browser{}
	f.signIn(t, b, sso.LoginPath)
	zoe, _ := f.users.ByUsername(context.Background(), "zoe")

	status, body := f.admin(t, http.MethodPut, "/api/v1/users/"+zoe.ID+"/access",
		map[string]any{"system_admin": true, "global_zone_access": false, "zone_ids": []string{}})
	if status != http.StatusConflict || errorCode(body) != "rights_managed" {
		t.Fatalf("rights must not be given by hand: %d %v", status, body)
	}

	// What comes from an earlier version is removed at sign-in.
	if _, err := f.db.Exec("UPDATE users SET system_admin = 1 WHERE id = ?", zoe.ID); err != nil {
		t.Fatal(err)
	}
	f.signIn(t, &browser{}, sso.LoginPath)
	if after, _ := f.users.ByID(context.Background(), zoe.ID); after.SystemAdmin {
		t.Fatal("rights that do not come from an assignment must be overwritten at sign-in")
	}
}

// An instance that was set up before keeps rights granted by hand: nobody
// loses anything through the update.
func TestSSOManualRightsOfEarlierVersionsAreKept(t *testing.T) {
	f := newSSOFixture(t)
	f.saveConfig(t, map[string]any{"keep_manual_rights": true})
	f.provider.SetCurrent(&ssotest.Person{Subject: "sub-zoe", Username: "zoe", Groups: []string{editorPath}})
	f.signIn(t, &browser{}, sso.LoginPath)
	zoe, _ := f.users.ByUsername(context.Background(), "zoe")

	status, body := f.admin(t, http.MethodPut, "/api/v1/users/"+zoe.ID+"/access",
		map[string]any{"system_admin": true, "global_zone_access": false, "zone_ids": []string{}})
	if status != http.StatusOK {
		t.Fatalf("giving rights by hand must still work here: %d %v", status, body)
	}
	b := &browser{}
	f.signIn(t, b, sso.LoginPath)
	if _, me := f.me(t, b); !me.SystemAdmin {
		t.Fatal("the right given by hand must survive the sign-in")
	}
}

// --- Accounts ahead of the first sign-in ------------------------------------

func TestSSOAccountsCanBeCreatedAheadOfTheFirstSignIn(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.EditDirectory(fullDirectory)
	f.saveConfig(t, map[string]any{"directory_enabled": true, "link_policy": "email"})
	if status, _ := f.admin(t, http.MethodGet, "/api/v1/sso/directory?refresh=1", nil); status != http.StatusOK {
		t.Fatal("reading the directory failed")
	}

	// A person who already has an account, a new one, one with a local
	// account with the same verified address, and a disabled one.
	f.provider.SetCurrent(anna())
	f.signIn(t, &browser{}, sso.LoginPath)
	f.provider.AddPerson(&ssotest.Person{Subject: "sub-new", Username: "newcomer", Name: "New Person", Email: "newcomer@example.org", EmailVerified: true, Groups: []string{editorPath}})
	f.provider.AddPerson(&ssotest.Person{Subject: "sub-local", Username: "different", Name: "Local Person", Email: "localuser@example.org", EmailVerified: true, Groups: []string{editorPath}})
	f.provider.AddPerson(&ssotest.Person{Subject: "sub-blocked", Username: "blocked", Groups: []string{editorPath}, Blocked: true})
	rec := authed(t, f.handler, http.MethodPost, "/api/v1/users",
		`{"username":"localuser","display_name":"Local","email":"localuser@example.org","password":"an-old-long-password"}`,
		f.adminCookie, f.adminCSRF)
	if rec.Code != http.StatusCreated {
		t.Fatalf("creating the local account failed: %d", rec.Code)
	}

	status, body := f.admin(t, http.MethodPost, "/api/v1/sso/provision/preview", map[string]any{})
	if status != http.StatusOK {
		t.Fatalf("preview failed: %d %v", status, body)
	}
	states := map[string]string{}
	for _, entry := range body["people"].([]any) {
		person := entry.(map[string]any)
		states[person["subject"].(string)] = person["status"].(string)
	}
	if states["sub-anna"] != "exists" || states["sub-new"] != "new" || states["sub-local"] != "link" {
		t.Fatalf("unexpected preview: %v", states)
	}
	if _, listed := states["sub-blocked"]; listed {
		t.Error("a person who is blocked at the provider is not offered")
	}
	if _, err := f.users.ByUsername(context.Background(), "newcomer"); err == nil {
		t.Fatal("the preview must not create anything")
	}

	f.stepUp(t)
	// Somebody not found in the directory cannot be smuggled in.
	status, body = f.admin(t, http.MethodPost, "/api/v1/sso/provision",
		map[string]any{"subjects": []string{"sub-new", "sub-local", "sub-invented"}})
	if status != http.StatusOK {
		t.Fatalf("creating accounts failed: %d %v", status, body)
	}
	result := body["result"].(map[string]any)
	if len(result["created"].([]any)) != 1 || len(result["linked"].([]any)) != 1 {
		t.Fatalf("one account created, one linked: %v", result)
	}

	created, err := f.users.ByExternalIdentity(context.Background(), f.provider.Issuer(), "sub-new")
	if err != nil || created.Username != "newcomer" {
		t.Fatalf("the account must carry the provider's identifier from the start: %v", err)
	}
	if scope, _ := f.users.EffectiveScope(context.Background(), created.ID); !scope.GlobalZoneAccess {
		t.Error("the account must already belong to the group it was found through")
	}
	linked, _ := f.users.ByUsername(context.Background(), "localuser")
	if !linked.External() || linked.ExternalSubject != "sub-local" || linked.PasswordHash != "" {
		t.Fatalf("the local account must be handed over and lose its password: %+v", linked)
	}

	// The first sign-in hits the prepared account.
	f.provider.Update("sub-new", func(p *ssotest.Person) {})
	person := &ssotest.Person{Subject: "sub-new", Username: "newcomer", Name: "New Person", Email: "newcomer@example.org", EmailVerified: true, Groups: []string{editorPath}}
	f.provider.SetCurrent(person)
	b := &browser{}
	f.signIn(t, b, sso.LoginPath)
	if _, me := f.me(t, b); me.Username != "newcomer" {
		t.Fatalf("the first sign-in must use the prepared account, got %q", me.Username)
	}
}

// --- Assignments ------------------------------------------------------------

func TestSSOAssignmentsAreListedByEntryWithTheirGroups(t *testing.T) {
	f := newSSOFixture(t)
	groupsStatus, groupsBody := f.admin(t, http.MethodGet, "/api/v1/groups", nil)
	if groupsStatus != http.StatusOK {
		t.Fatal("listing groups failed")
	}
	ids := map[string]string{}
	for _, entry := range groupsBody["groups"].([]any) {
		group := entry.(map[string]any)
		ids[group["name"].(string)] = group["id"].(string)
	}

	// One role leads to two groups.
	status, body := f.admin(t, http.MethodPut, "/api/v1/sso/assignments", map[string]any{
		"kind": "client_role", "value": "ZoneEditors",
		"group_ids": []string{ids["Administrators"], ids["Editors"]},
	})
	if status != http.StatusOK {
		t.Fatalf("saving the assignment failed: %d %v", status, body)
	}

	find := func() map[string]any {
		_, list := f.admin(t, http.MethodGet, "/api/v1/sso/assignments", nil)
		for _, entry := range list["assignments"].([]any) {
			row := entry.(map[string]any)
			if row["kind"] == "client_role" && row["value"] == "ZoneEditors" {
				return row
			}
		}
		return nil
	}
	row := find()
	if row == nil || len(row["group_ids"].([]any)) != 2 || row["status"] != "name" || row["client_id"] != "zoneforge" {
		t.Fatalf("unexpected assignment: %v", row)
	}

	// The existing assignments of the groups stay next to it.
	if links := f.linksOf(t, ids["Editors"]); len(links) != 2 {
		t.Fatalf("the group's other assignment must stay: %+v", links)
	}

	// One group less, then none.
	f.admin(t, http.MethodPut, "/api/v1/sso/assignments", map[string]any{
		"kind": "client_role", "value": "ZoneEditors", "group_ids": []string{ids["Editors"]},
	})
	if row = find(); row == nil || len(row["group_ids"].([]any)) != 1 {
		t.Fatalf("the assignment must now lead to one group: %v", row)
	}
	f.admin(t, http.MethodPut, "/api/v1/sso/assignments", map[string]any{
		"kind": "client_role", "value": "ZoneEditors", "group_ids": []string{},
	})
	if find() != nil {
		t.Fatal("an assignment without a group is removed")
	}
	if links := f.linksOf(t, ids["Editors"]); len(links) != 1 {
		t.Fatalf("only the removed assignment may be gone: %+v", links)
	}
}

// --- Values from the environment ----------------------------------------------

func TestSSOValuesFromTheEnvironmentTakePrecedenceAndAreNotStored(t *testing.T) {
	f := newSSOFixture(t)
	// A wrong secret is stored; the right one comes from the environment.
	f.admin(t, http.MethodPost, "/api/v1/sso/active", map[string]any{"active": false})
	f.admin(t, http.MethodPut, "/api/v1/sso/config", map[string]any{"client_secret": "wrong", "client_id": "stored"})
	f.sso.SetEnvironment(sso.Environment{ClientID: f.provider.ClientID, ClientSecret: f.provider.Secret})

	view := f.configView(t)
	managed, _ := json.Marshal(view["managed"])
	if view["client_id"] != f.provider.ClientID || !strings.Contains(string(managed), "client_secret") || !strings.Contains(string(managed), "client_id") {
		t.Fatalf("the values of the environment must be in effect and marked: %v %s", view["client_id"], managed)
	}
	if strings.Contains(string(mustJSON(view)), f.provider.Secret) {
		t.Fatal("the secret must never be returned")
	}

	// The interface cannot change values set by the environment.
	f.admin(t, http.MethodPut, "/api/v1/sso/config", map[string]any{"client_id": "by-hand"})
	if f.configView(t)["client_id"] != f.provider.ClientID {
		t.Fatal("a value given by the environment cannot be changed in the interface")
	}
	var stored string
	if err := f.db.QueryRow("SELECT client_id FROM sso_config WHERE id = 'default'").Scan(&stored); err != nil || stored != "stored" {
		t.Fatalf("what is stored stays untouched, so removing the environment value brings it back: %q %v", stored, err)
	}

	// With the secret from the environment, check and sign-in succeed.
	if status, body := f.admin(t, http.MethodPost, "/api/v1/sso/active", map[string]any{"active": true}); status != http.StatusOK {
		t.Fatalf("activation with the environment's secret failed: %d %v", status, body)
	}
	f.provider.SetCurrent(anna())
	if target := f.signIn(t, &browser{}, sso.LoginPath); strings.Contains(target, "sso_error") {
		t.Fatalf("sign-in failed: %s", target)
	}
}
