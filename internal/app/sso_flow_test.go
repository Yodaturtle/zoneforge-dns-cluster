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

	"zoneforge/internal/auth"
	"zoneforge/internal/config"
	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/internal/nodes"
	"zoneforge/internal/setup"
	"zoneforge/internal/sso"
	"zoneforge/internal/sso/ssotest"
	"zoneforge/internal/users"
)

// ssoFixture is an instance with single sign-on switched on against a test
// provider, one local administrator and two groups tied to provider groups.
type ssoFixture struct {
	handler  http.Handler
	provider *ssotest.Provider
	db       *db.DB
	users    *users.Store
	sso      *sso.Service

	adminCookie *http.Cookie
	adminCSRF   string
}

const (
	adminPath  = "/Apps/DNS/Administrators"
	editorPath = "/Apps/DNS/Editors"
)

func newSSOFixture(t *testing.T) *ssoFixture {
	t.Helper()
	// Every fixture has its own database and its own provider, so these tests
	// can run side by side. Password hashing dominates their run time.
	t.Parallel()

	database := newTestDB(t)
	keyring, err := crypto.NewKeyring(make([]byte, 32))
	if err != nil {
		t.Fatalf("building keyring: %v", err)
	}
	store := users.NewStore(database).WithCrypto(keyring)
	setupService := setup.NewService(database, store)
	cfg := &config.Config{
		DataDir: t.TempDir(), MasterKey: make([]byte, 32),
		PublicURL: "https://zoneforge.example.org",
	}
	if err := setupService.EnsureInstanceRow(context.Background(), "Zoneforge", cfg.PublicURL); err != nil {
		t.Fatalf("creating instance row: %v", err)
	}

	authService := auth.NewService(database, store, true)
	ssoService := sso.NewService(database, keyring, store, authService, cfg.PublicURL, discardLogger(), nil)
	authService.SetLocalLoginPolicy(ssoService.LocalLoginAllowed)

	handler := New(cfg, BuildInfo{Version: "0.0.0-test", BuildDate: "test"}, discardLogger(), Deps{
		DB: database, Setup: setupService, Keyring: keyring, Auth: authService,
		Users: store, Nodes: nodes.NewStore(database, keyring), SSO: ssoService,
	}).http.Handler

	if rec := postJSON(t, handler, "/api/v1/setup", goodSetup); rec.Code != http.StatusCreated {
		t.Fatalf("setup failed: %d %s", rec.Code, rec.Body.String())
	}
	cookie, csrf := loginLocalUser(t, handler, "example-user", "a-long-test-password")

	provider := ssotest.Start(t)
	f := &ssoFixture{
		handler: handler, provider: provider, db: database, users: store, sso: ssoService,
		adminCookie: cookie, adminCSRF: csrf,
	}

	f.stepUp(t)
	f.saveConfig(t, map[string]any{})

	f.group(t, "Administrators", adminPath, false, true, true)
	f.group(t, "Editors", editorPath, true, false, true)
	return f
}

func (f *ssoFixture) stepUp(t *testing.T) {
	t.Helper()
	rec := authed(t, f.handler, http.MethodPost, "/api/v1/auth/step-up",
		`{"password":"a-long-test-password"}`, f.adminCookie, f.adminCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("step-up failed: %d %s", rec.Code, rec.Body.String())
	}
}

// saveConfig stores a working configuration, with the given fields replaced.
func (f *ssoFixture) saveConfig(t *testing.T, override map[string]any) {
	t.Helper()
	body := map[string]any{
		"mode": "optional", "provider_name": "Example Login",
		"issuer": f.provider.Issuer(), "client_id": f.provider.ClientID,
		"client_secret": f.provider.Secret, "scopes": "openid profile email",
		"groups_claim": "groups", "groups_base": "/Apps/DNS",
		"access_policy": "mapped_groups", "link_policy": "username_or_email",
		"recheck_minutes": 1, "provider_logout": true,
	}
	for key, value := range override {
		body[key] = value
	}
	raw, _ := json.Marshal(body)
	rec := authed(t, f.handler, http.MethodPut, "/api/v1/sso/config", string(raw), f.adminCookie, f.adminCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("saving configuration failed: %d %s", rec.Code, rec.Body.String())
	}
}

func (f *ssoFixture) group(t *testing.T, name, path string, children, systemAdmin, allZones bool) string {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{
		"name": name, "external_links": []map[string]any{
			{"kind": "group", "value": path, "include_children": children},
		},
	})
	rec := authed(t, f.handler, http.MethodPost, "/api/v1/groups", string(raw), f.adminCookie, f.adminCSRF)
	if rec.Code != http.StatusCreated {
		t.Fatalf("creating group failed: %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Group struct {
			ID string `json:"id"`
		} `json:"group"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if err := f.users.SetGroupScope(context.Background(), created.Group.ID, systemAdmin, allZones); err != nil {
		t.Fatalf("setting group rights: %v", err)
	}
	return created.Group.ID
}

// browser is the part of a browser the flow depends on: it keeps the binding
// cookie and follows the redirect to the provider and back.
type browser struct {
	binding *http.Cookie
	session *http.Cookie
}

// signIn runs a complete sign-in and returns the final redirect target.
func (f *ssoFixture) signIn(t *testing.T, b *browser, startPath string) string {
	t.Helper()
	callback := f.toProvider(t, b, startPath)
	return f.callback(t, b, callback)
}

// toProvider starts a sign-in, visits the provider and returns the callback
// address the provider sends the browser to.
func (f *ssoFixture) toProvider(t *testing.T, b *browser, startPath string) string {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, startPath, nil)
	if b.session != nil {
		req.AddCookie(b.session)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("start did not redirect: %d %s", rec.Code, rec.Body.String())
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == ssoBindingCookie {
			b.binding = cookie
		}
	}
	location := rec.Header().Get("Location")
	if !strings.HasPrefix(location, f.provider.Issuer()) {
		t.Fatalf("start did not lead to the provider: %s", location)
	}

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Get(location)
	if err != nil {
		t.Fatalf("visiting the provider: %v", err)
	}
	defer resp.Body.Close()
	back, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || back.Path != sso.CallbackPath {
		t.Fatalf("provider did not send the browser back to the callback: %q", resp.Header.Get("Location"))
	}
	return back.RequestURI()
}

func (f *ssoFixture) callback(t *testing.T, b *browser, callback string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, callback, nil)
	if b.binding != nil {
		req.AddCookie(b.binding)
	}
	if b.session != nil {
		req.AddCookie(b.session)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("callback did not redirect: %d %s", rec.Code, rec.Body.String())
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == auth.SessionCookie && cookie.Value != "" {
			b.session = cookie
		}
	}
	return rec.Header().Get("Location")
}

type meView struct {
	Username         string `json:"username"`
	DisplayName      string `json:"display_name"`
	SystemAdmin      bool   `json:"system_admin"`
	GlobalZoneAccess bool   `json:"global_zone_access"`
	AuthSource       string `json:"auth_source"`
	AuthMethod       string `json:"auth_method"`
	ProfileManaged   bool   `json:"profile_managed"`
	LocalCredentials bool   `json:"local_credentials"`
	CSRFToken        string `json:"csrf_token"`
}

func (f *ssoFixture) me(t *testing.T, b *browser) (int, meView) {
	t.Helper()
	rec := authed(t, f.handler, http.MethodGet, "/api/v1/auth/me", "", b.session, "")
	var view meView
	_ = json.Unmarshal(rec.Body.Bytes(), &view)
	return rec.Code, view
}

func anna() *ssotest.Person {
	return &ssotest.Person{
		Subject: "sub-anna", Username: "anna.admin", Name: "Anna Admin",
		Email: "anna@example.org", EmailVerified: true,
		Groups: []string{adminPath, "/Departments/Chess"},
	}
}

func TestSSOSignInCreatesAccountWithGroupRights(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())

	b := &browser{}
	target := f.signIn(t, b, "/api/v1/auth/sso/start?return=/zones")
	if target != "/zones" {
		t.Fatalf("expected to return to the requested page, got %q", target)
	}

	status, me := f.me(t, b)
	if status != http.StatusOK {
		t.Fatalf("no session after sign-in: %d", status)
	}
	if me.Username != "anna.admin" || me.DisplayName != "Anna Admin" {
		t.Errorf("profile was not taken from the provider: %+v", me)
	}
	if me.AuthSource != users.SourceSSO || me.AuthMethod != auth.MethodSSO {
		t.Errorf("account and session must be marked as provider-owned: %+v", me)
	}
	if !me.SystemAdmin || !me.GlobalZoneAccess {
		t.Errorf("rights of the linked group were not applied: %+v", me)
	}
	if !me.ProfileManaged || me.LocalCredentials {
		t.Errorf("a provider account must not have editable identity or local credentials: %+v", me)
	}

	// The request to the provider must carry PKCE and a nonce.
	request := f.provider.AuthRequests[len(f.provider.AuthRequests)-1]
	if request.Get("code_challenge_method") != "S256" || request.Get("nonce") == "" || request.Get("state") == "" {
		t.Errorf("authorization request lacks PKCE, nonce or state: %v", request)
	}
}

func TestSSORejectsPersonWithoutLinkedGroupAndCreatesNoAccount(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(&ssotest.Person{
		Subject: "sub-otto", Username: "otto", Name: "Otto", Email: "otto@example.org",
		EmailVerified: true, Groups: []string{"/Departments/Chess", "/Apps/DNS-Other/Administrators"},
	})

	b := &browser{}
	target := f.signIn(t, b, "/api/v1/auth/sso/start")
	if !strings.Contains(target, "sso_error="+sso.CodeNotPermitted) {
		t.Fatalf("expected the sign-in to be refused, got %q", target)
	}
	if b.session != nil {
		t.Fatal("a refused sign-in must not create a session")
	}
	if _, err := f.users.ByUsername(context.Background(), "otto"); err == nil {
		t.Fatal("a refused sign-in must not leave an account behind")
	}
}

func TestSSOChildGroupsOnlyCountWhereAllowed(t *testing.T) {
	f := newSSOFixture(t)

	// Editors includes child groups, Administrators does not.
	f.provider.SetCurrent(&ssotest.Person{
		Subject: "sub-erik", Username: "erik", Name: "Erik", Email: "erik@example.org",
		Groups: []string{editorPath + "/External", adminPath + "/Trainees"},
	})
	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")

	status, me := f.me(t, b)
	if status != http.StatusOK {
		t.Fatalf("member of a child group should be let in: %d", status)
	}
	if !me.GlobalZoneAccess {
		t.Error("child group of a group that includes children must count")
	}
	if me.SystemAdmin {
		t.Error("child group of a group without that option must not count")
	}
}

func TestSSOLinksExistingAccountAndClosesItsLocalPassword(t *testing.T) {
	f := newSSOFixture(t)
	const password = "an-old-long-password"
	created := authed(t, f.handler, http.MethodPost, "/api/v1/users",
		`{"username":"zoe","display_name":"Old Name","email":"","password":"`+password+`"}`,
		f.adminCookie, f.adminCSRF)
	if created.Code != http.StatusCreated {
		t.Fatalf("creating local user failed: %d %s", created.Code, created.Body.String())
	}
	loginLocalUser(t, f.handler, "zoe", password) // works while the account is local

	f.provider.SetCurrent(&ssotest.Person{
		Subject: "sub-zoe", Username: "Zoe", Name: "Zoe Zone", Email: "zoe@example.org",
		EmailVerified: true, Groups: []string{editorPath},
	})
	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")

	status, me := f.me(t, b)
	if status != http.StatusOK || me.AuthSource != users.SourceSSO || me.DisplayName != "Zoe Zone" {
		t.Fatalf("existing account was not linked: %d %+v", status, me)
	}
	list, _ := f.users.List(context.Background())
	if len(list) != 2 {
		t.Fatalf("linking must not create a second account, have %d", len(list))
	}

	rec := postJSON(t, f.handler, "/api/v1/auth/login", `{"username":"zoe","password":"`+password+`"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("the old local password must no longer open the account, got %d", rec.Code)
	}
}

// If the name is taken and must not be linked, the new account gets a
// derived name. The local account stays as it is.
func TestSSOLinkPolicyNoneGivesTakenUsernameANumber(t *testing.T) {
	f := newSSOFixture(t)
	f.saveConfig(t, map[string]any{"link_policy": "none"})
	created := authed(t, f.handler, http.MethodPost, "/api/v1/users",
		`{"username":"zoe","display_name":"Local Zoe","email":"","password":"an-old-long-password"}`,
		f.adminCookie, f.adminCSRF)
	if created.Code != http.StatusCreated {
		t.Fatalf("creating local user failed: %d", created.Code)
	}

	f.provider.SetCurrent(&ssotest.Person{Subject: "sub-zoe", Username: "zoe", Groups: []string{editorPath}})
	b := &browser{}
	target := f.signIn(t, b, "/api/v1/auth/sso/start")
	if strings.Contains(target, "sso_error") {
		t.Fatalf("the sign-in must succeed under a derived name, got %q", target)
	}
	local, err := f.users.ByUsername(context.Background(), "zoe")
	if err != nil || local.External() {
		t.Fatal("the local account must stay untouched")
	}
	derived, err := f.users.ByUsername(context.Background(), "zoe2")
	if err != nil || !derived.External() || derived.ExternalSubject != "sub-zoe" {
		t.Fatalf("expected a new account named zoe2 for the provider identity: %v", err)
	}
}

func TestSSOUnverifiedEmailDoesNotLinkAnAccount(t *testing.T) {
	f := newSSOFixture(t)
	f.saveConfig(t, map[string]any{"link_policy": "email"})
	created := authed(t, f.handler, http.MethodPost, "/api/v1/users",
		`{"username":"local-boss","display_name":"Boss","email":"boss@example.org","password":"an-old-long-password"}`,
		f.adminCookie, f.adminCSRF)
	if created.Code != http.StatusCreated {
		t.Fatalf("creating local user failed: %d", created.Code)
	}

	// Somebody claims the address at the provider without it being verified.
	f.provider.SetCurrent(&ssotest.Person{
		Subject: "sub-mallory", Username: "mallory", Email: "boss@example.org",
		EmailVerified: false, Groups: []string{editorPath},
	})
	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")

	_, me := f.me(t, b)
	if me.Username != "mallory" {
		t.Fatalf("an unverified address must not take over an account, signed in as %q", me.Username)
	}
	boss, _ := f.users.ByUsername(context.Background(), "local-boss")
	if boss.External() {
		t.Fatal("the local account was linked through an unverified address")
	}
}

func TestSSOCallbackBelongsToTheBrowserThatStartedIt(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())

	victim := &browser{}
	callback := f.toProvider(t, victim, "/api/v1/auth/sso/start")

	// Another browser presents the same callback address without the binding.
	stranger := &browser{}
	target := f.callback(t, stranger, callback)
	if !strings.Contains(target, sso.CodeStateInvalid) || stranger.session != nil {
		t.Fatalf("a foreign browser must not finish the sign-in: %q", target)
	}

	// The attempt must not have used the state up.
	if target := f.callback(t, victim, callback); strings.Contains(target, "sso_error") {
		t.Fatalf("the rightful browser was locked out by the foreign attempt: %q", target)
	}

	// And it is good for exactly one use.
	replay := &browser{binding: victim.binding}
	if target := f.callback(t, replay, callback); !strings.Contains(target, sso.CodeStateInvalid) {
		t.Fatalf("a callback must not be usable twice: %q", target)
	}
}

func TestSSOTokenMustBelongToThisSignIn(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())
	f.provider.ForeignNonce = true

	b := &browser{}
	target := f.signIn(t, b, "/api/v1/auth/sso/start")
	if !strings.Contains(target, sso.CodeTokenInvalid) || b.session != nil {
		t.Fatalf("a token issued for another sign-in was accepted: %q", target)
	}
}

func TestSSOProviderRefusalIsReportedNotLooped(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())
	f.provider.DenyNext = "access_denied"

	b := &browser{}
	target := f.signIn(t, b, "/api/v1/auth/sso/start")
	if !strings.Contains(target, sso.CodeProviderDenied) || b.session != nil {
		t.Fatalf("a refusal by the provider must end on the login page with a reason: %q", target)
	}
}

func TestSSOReturnAddressStaysOnThisInstance(t *testing.T) {
	for raw, want := range map[string]string{
		"/zones/abc?tab=records":   "/zones/abc?tab=records",
		"https://evil.example.org": "/",
		"//evil.example.org/path":  "/",
		"/\\evil.example.org":      "/",
		"zones":                    "/",
		"/api/v1/export":           "/",
		"":                         "/",
	} {
		if got := sso.SafeReturnPath(raw); got != want {
			t.Errorf("SafeReturnPath(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestSSOStepUpNeedsAFreshAuthenticationOfTheSamePerson(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())
	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")

	status := func() bool {
		rec := authed(t, f.handler, http.MethodGet, "/api/v1/auth/step-up/status", "", b.session, "")
		var body struct {
			SteppedUp bool `json:"stepped_up"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return body.SteppedUp
	}
	if status() {
		t.Fatal("a new session must not count as confirmed")
	}

	// The provider answers from an old session instead of asking again.
	f.provider.AuthTime = time.Now().Add(-30 * time.Minute)
	if target := f.signIn(t, b, "/api/v1/auth/sso/start?purpose=step_up"); !strings.Contains(target, sso.CodeStepUpStale) {
		t.Fatalf("an old authentication must not confirm anything: %q", target)
	}
	if status() {
		t.Fatal("session was confirmed without a fresh authentication")
	}

	// Somebody else authenticates in the confirmation window.
	f.provider.AuthTime = time.Time{}
	f.provider.SetCurrent(&ssotest.Person{Subject: "sub-other", Username: "other", Groups: []string{adminPath}})
	if target := f.signIn(t, b, "/api/v1/auth/sso/start?purpose=step_up"); !strings.Contains(target, sso.CodeStepUpMismatch) {
		t.Fatalf("another person must not confirm this session: %q", target)
	}
	if status() {
		t.Fatal("session was confirmed by a different person")
	}

	f.provider.SetCurrent(anna())
	target := f.signIn(t, b, "/api/v1/auth/sso/start?purpose=step_up")
	if target != sso.ConfirmedPath {
		t.Fatalf("confirmation should end on the confirmation page, got %q", target)
	}
	if !status() {
		t.Fatal("a fresh authentication of the same person must confirm the session")
	}
	request := f.provider.AuthRequests[len(f.provider.AuthRequests)-1]
	if request.Get("prompt") != "login" || request.Get("max_age") != "0" {
		t.Errorf("the provider was not asked to authenticate again: %v", request)
	}
}

func (f *ssoFixture) backchannel(t *testing.T, token string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, sso.BackchannelLogoutPath,
		strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec.Code
}

func TestSSOBackchannelLogoutEndsExactlyTheNamedSession(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())
	first, second := &browser{}, &browser{}
	f.signIn(t, first, "/api/v1/auth/sso/start")
	sid := f.provider.LastSessionID("sub-anna")
	f.signIn(t, second, "/api/v1/auth/sso/start")

	// What is not a logout token must not end anything.
	idToken, _ := f.provider.Sign(map[string]any{
		"iss": f.provider.Issuer(), "aud": f.provider.ClientID, "sub": "sub-anna",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "sid": sid,
	})
	for name, token := range map[string]string{
		"identity token":       idToken,
		"token with a nonce":   f.provider.LogoutToken("sub-anna", sid, map[string]any{"nonce": "n"}),
		"stale token":          f.provider.LogoutToken("sub-anna", sid, map[string]any{"iat": time.Now().Add(-time.Hour).Unix(), "exp": nil}),
		"other audience":       f.provider.LogoutToken("sub-anna", sid, map[string]any{"aud": "another-client"}),
		"unsigned alterations": f.provider.LogoutToken("sub-anna", sid, nil) + "x",
	} {
		if code := f.backchannel(t, token); code != http.StatusBadRequest {
			t.Errorf("%s was accepted as a logout token (%d)", name, code)
		}
	}
	if status, _ := f.me(t, first); status != http.StatusOK {
		t.Fatal("a rejected logout token ended a session")
	}

	if code := f.backchannel(t, f.provider.LogoutToken("sub-anna", sid, nil)); code != http.StatusOK {
		t.Fatalf("valid logout token was refused: %d", code)
	}
	if status, _ := f.me(t, first); status != http.StatusUnauthorized {
		t.Error("the named session must be ended")
	}
	if status, _ := f.me(t, second); status != http.StatusOK {
		t.Error("another session of the same person must stay")
	}

	// Without a session id the whole person is signed out.
	if code := f.backchannel(t, f.provider.LogoutToken("sub-anna", "", nil)); code != http.StatusOK {
		t.Fatalf("logout token for a person was refused: %d", code)
	}
	if status, _ := f.me(t, second); status != http.StatusUnauthorized {
		t.Error("all sessions of the person must be ended")
	}
}

func TestSSOLogoutOfOneSessionChecksTheOthersOfThatPersonAtOnce(t *testing.T) {
	f := newSSOFixture(t)
	f.saveConfig(t, map[string]any{"recheck_minutes": 0}) // no regular check to rely on
	f.provider.SetCurrent(anna())
	first, second := &browser{}, &browser{}
	f.signIn(t, first, "/api/v1/auth/sso/start")
	sid := f.provider.LastSessionID("sub-anna")
	f.signIn(t, second, "/api/v1/auth/sso/start")

	// The provider ends everything for this person but names one session
	// only, as Keycloak does when an administrator signs a user out.
	f.provider.Update("sub-anna", func(p *ssotest.Person) { p.Blocked = true })
	if code := f.backchannel(t, f.provider.LogoutToken("sub-anna", sid, nil)); code != http.StatusOK {
		t.Fatalf("logout token refused: %d", code)
	}
	f.sso.RecheckNow(context.Background()) // what the running loop does when kicked

	if status, _ := f.me(t, first); status != http.StatusUnauthorized {
		t.Error("the named session must end")
	}
	if status, _ := f.me(t, second); status != http.StatusUnauthorized {
		t.Error("the other session, which the provider no longer renews, must end as well")
	}
}

func TestSSOLogoutOfOneSessionLeavesAStillValidOtherSessionAlone(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())
	first, second := &browser{}, &browser{}
	f.signIn(t, first, "/api/v1/auth/sso/start")
	sid := f.provider.LastSessionID("sub-anna")
	f.signIn(t, second, "/api/v1/auth/sso/start")

	// A logout on one device: the provider still stands behind the other.
	if code := f.backchannel(t, f.provider.LogoutToken("sub-anna", sid, nil)); code != http.StatusOK {
		t.Fatalf("logout token refused: %d", code)
	}
	f.sso.RecheckNow(context.Background())

	if status, _ := f.me(t, first); status != http.StatusUnauthorized {
		t.Error("the named session must end")
	}
	if status, _ := f.me(t, second); status != http.StatusOK {
		t.Error("a session the provider still renews must stay")
	}
}

// due makes every provider session look as if its last check was long ago.
func (f *ssoFixture) due(t *testing.T) {
	t.Helper()
	if _, err := f.db.ExecContext(context.Background(),
		"UPDATE sessions SET sso_checked_at = '2000-01-01T00:00:00.000Z' WHERE auth_method = 'sso'"); err != nil {
		t.Fatalf("ageing sessions: %v", err)
	}
}

func TestSSORunningSessionFollowsTheProvider(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())
	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")

	// Name and groups change at the provider while the session runs.
	f.provider.Update("sub-anna", func(p *ssotest.Person) {
		p.Name = "Anna Renamed"
		p.Groups = []string{editorPath}
	})
	f.due(t)
	f.sso.RecheckNow(context.Background())

	status, me := f.me(t, b)
	if status != http.StatusOK {
		t.Fatalf("session should survive a change of groups: %d", status)
	}
	if me.DisplayName != "Anna Renamed" {
		t.Errorf("profile change did not arrive: %q", me.DisplayName)
	}
	if me.SystemAdmin || !me.GlobalZoneAccess {
		t.Errorf("rights did not follow the new groups: %+v", me)
	}

	// The last linked group is taken away.
	f.provider.Update("sub-anna", func(p *ssotest.Person) { p.Groups = []string{"/Departments/Chess"} })
	f.due(t)
	f.sso.RecheckNow(context.Background())
	if status, _ := f.me(t, b); status != http.StatusUnauthorized {
		t.Fatal("without a linked group the session must end")
	}
}

func TestSSOSessionEndsWhenTheProviderStopsRenewingIt(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())
	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")

	f.provider.Update("sub-anna", func(p *ssotest.Person) { p.Blocked = true })
	f.due(t)
	f.sso.RecheckNow(context.Background())
	if status, _ := f.me(t, b); status != http.StatusUnauthorized {
		t.Fatal("a session the provider no longer renews must end")
	}
}

func TestSSOProviderOutageDoesNotSignAnybodyOut(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())
	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")

	f.provider.Server.Close()
	f.due(t)
	f.sso.RecheckNow(context.Background())
	if status, _ := f.me(t, b); status != http.StatusOK {
		t.Fatal("an unreachable provider must not end running sessions")
	}
}

func TestSSOGroupsFromUserinfoWhenNotInTheToken(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.OmitGroupsFromIDToken = true
	f.provider.SetCurrent(anna())

	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")
	status, me := f.me(t, b)
	if status != http.StatusOK || !me.SystemAdmin {
		t.Fatalf("groups from the userinfo endpoint were not used: %d %+v", status, me)
	}
}

func TestSSOStatusRevealsNothingBeyondTheButton(t *testing.T) {
	f := newSSOFixture(t)
	rec := get(t, f.handler, "/api/v1/status")
	body := rec.Body.String()
	for _, secret := range []string{f.provider.Secret, f.provider.Issuer(), "client_id", "groups_base"} {
		if strings.Contains(body, secret) {
			t.Errorf("the public status exposes %q", secret)
		}
	}
	if !strings.Contains(body, `"mode":"optional"`) || !strings.Contains(body, "Example Login") {
		t.Errorf("the login page does not learn what it needs: %s", body)
	}
}

func TestSSOConfigurationIsProtectedAndNeverReturnsTheSecret(t *testing.T) {
	f := newSSOFixture(t)

	rec := authed(t, f.handler, http.MethodGet, "/api/v1/sso/config", "", f.adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("reading the configuration failed: %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), f.provider.Secret) {
		t.Fatal("the client secret was returned")
	}
	if !strings.Contains(rec.Body.String(), `"client_secret_set":true`) {
		t.Error("the form cannot tell that a secret is stored")
	}

	// Saving without the secret field keeps the stored one.
	f.saveConfig(t, map[string]any{"client_secret": nil, "provider_name": "Renamed"})
	f.provider.SetCurrent(anna())
	b := &browser{}
	if target := f.signIn(t, b, "/api/v1/auth/sso/start"); strings.Contains(target, "sso_error") {
		t.Fatalf("sign-in broke after saving without the secret: %q", target)
	}

	// A provider account that is not an administrator may not read it.
	f.provider.SetCurrent(&ssotest.Person{Subject: "sub-ed", Username: "ed", Groups: []string{editorPath}})
	editor := &browser{}
	f.signIn(t, editor, "/api/v1/auth/sso/start")
	if rec := authed(t, f.handler, http.MethodGet, "/api/v1/sso/config", "", editor.session, ""); rec.Code != http.StatusForbidden {
		t.Errorf("a non-administrator read the configuration: %d", rec.Code)
	}

	// A fresh administrator session without confirmation may not change it.
	cookie, csrf := loginLocalUser(t, f.handler, "example-user", "a-long-test-password")
	rec = authed(t, f.handler, http.MethodPut, "/api/v1/sso/config", `{"mode":"disabled"}`, cookie, csrf)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Errorf("changing the configuration must require a fresh confirmation: %d %s", rec.Code, rec.Body.String())
	}
}

func TestSSOManagedValuesCannotBeChangedByHand(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())
	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")
	account, _ := f.users.ByUsername(context.Background(), "anna.admin")

	rec := authed(t, f.handler, http.MethodPatch, "/api/v1/users/"+account.ID,
		`{"display_name":"Forged"}`, f.adminCookie, f.adminCSRF)
	if rec.Code != http.StatusConflict {
		t.Errorf("profile of a provider account was changed by hand: %d", rec.Code)
	}
	rec = authed(t, f.handler, http.MethodPost, "/api/v1/users/"+account.ID+"/password",
		`{"password":"a-new-long-password"}`, f.adminCookie, f.adminCSRF)
	if rec.Code != http.StatusConflict {
		t.Errorf("a provider account was given a local password: %d", rec.Code)
	}

	links, _ := f.users.ExternalLinks(context.Background())
	rec = authed(t, f.handler, http.MethodDelete, "/api/v1/groups/"+links[0].GroupID+"/members/"+account.ID,
		"", f.adminCookie, f.adminCSRF)
	if rec.Code != http.StatusConflict {
		t.Errorf("a provider membership was removed by hand: %d", rec.Code)
	}
}

func TestSSOSwitchedOffLeavesTheInstanceUsable(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.SetCurrent(anna())
	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")

	f.saveConfig(t, map[string]any{"mode": "disabled"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/sso/start", nil)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if !strings.Contains(rec.Header().Get("Location"), sso.CodeDisabled) {
		t.Errorf("a switched-off provider must not be reachable: %q", rec.Header().Get("Location"))
	}

	// Local sign-in of the administrator still works.
	loginLocalUser(t, f.handler, "example-user", "a-long-test-password")

	// With the feature off an administrator may give the account a password.
	account, _ := f.users.ByUsername(context.Background(), "anna.admin")
	rec = authed(t, f.handler, http.MethodPost, "/api/v1/users/"+account.ID+"/password",
		`{"password":"a-new-long-password"}`, f.adminCookie, f.adminCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("setting a password with the feature off failed: %d %s", rec.Code, rec.Body.String())
	}
	loginLocalUser(t, f.handler, "anna.admin", "a-new-long-password")
}
