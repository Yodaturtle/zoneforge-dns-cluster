// Package ssotest is a small OpenID Connect provider for tests.
//
// It answers the way a real provider does on the paths Zoneforge uses -
// discovery, keys, authorization, token, userinfo - with tokens that are
// really signed. It also offers the part of an administration interface that
// lists groups and roles, laid out the way Keycloak does it. Nothing in the
// production binary imports it.
package ssotest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Person is an account at the test provider.
type Person struct {
	Subject       string
	Username      string
	Name          string
	Email         string
	EmailVerified bool
	Groups        []string
	// Roles are roles of the person as a whole, ClientRoles those of the
	// client under test.
	Roles       []string
	ClientRoles []string
	// Blocked makes the provider refuse to renew this person's sessions.
	Blocked bool
}

// DirGroup is a group in the provider's directory.
type DirGroup struct {
	ID   string
	Path string
}

// DirRole is a role in the provider's directory.
type DirRole struct {
	ID   string
	Name string
}

// Directory is what the administration interface lists. Rights says what the
// client's service account may read: "view-users" for groups, "view-realm"
// for roles, "view-clients" for the client's roles.
type Directory struct {
	// ServiceAccount switches the client's service account on.
	ServiceAccount bool
	Rights         map[string]bool
	Groups         []*DirGroup
	Roles          []*DirRole
	ClientRoles    []*DirRole
	// Requests counts the calls to the administration interface.
	Requests int
}

// Provider is a running test provider.
type Provider struct {
	Server   *httptest.Server
	ClientID string
	Secret   string

	mu sync.Mutex
	// Current is who "signs in" at the next authorization request. A real
	// provider shows a login form here; the test sets the outcome directly.
	Current *Person
	// AuthTime overrides when the person authenticated. Zero means now.
	AuthTime time.Time
	// OmitGroupsFromIDToken moves the group list to the userinfo endpoint.
	OmitGroupsFromIDToken bool
	// DenyNext makes the next authorization answer with an error.
	DenyNext string
	// AccessParty, if set, is named as the party the access token was issued
	// to instead of the client; IDParty is added to identity tokens as "azp".
	AccessParty string
	IDParty     string
	// ForeignNonce makes identity tokens carry a nonce from somewhere else,
	// as a token replayed from another sign-in would.
	ForeignNonce bool
	// RolesInIDToken puts the roles into the identity token as well. Without
	// it they are only in the access token, which is what Keycloak does.
	RolesInIDToken bool
	// OpaqueAccessToken hands out access tokens that cannot be read. The
	// roles are then only available from the userinfo endpoint.
	OpaqueAccessToken bool
	// AccessTokenSubject makes access tokens name somebody else, as a token
	// mixed up with another person's would.
	AccessTokenSubject string
	// Directory is the provider's administration interface.
	Directory Directory

	key     *rsa.PrivateKey
	signer  jose.Signer
	codes   map[string]*grant
	refresh map[string]*grant
	access  map[string]*grant
	service map[string]bool
	people  map[string]*Person
	// AuthRequests records the query of every authorization request.
	AuthRequests []url.Values
}

type grant struct {
	person    *Person
	nonce     string
	challenge string
	sid       string
	authTime  time.Time
}

// Start runs a provider for the duration of the test.
func Start(t *testing.T) *Provider {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating provider key: %v", err)
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "test-key"))
	if err != nil {
		t.Fatalf("building signer: %v", err)
	}

	p := &Provider{
		ClientID: "zoneforge", Secret: "test-secret",
		key: key, signer: signer,
		codes: map[string]*grant{}, refresh: map[string]*grant{},
		access: map[string]*grant{}, people: map[string]*Person{},
		service: map[string]bool{},
	}
	p.Directory.Rights = map[string]bool{}
	// The client can sign in by itself, as a client set up for reading the
	// directory can. It holds no right until a test gives it one.
	p.Directory.ServiceAccount = true

	// The addresses follow Keycloak's layout: the issuer is …/realms/<realm>
	// and the administration interface lives under …/admin/realms/<realm>.
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+realmPath+"/.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET "+realmPath+"/keys", p.keys)
	mux.HandleFunc("GET "+realmPath+"/auth", p.authorize)
	mux.HandleFunc("POST "+realmPath+"/token", p.token)
	mux.HandleFunc("GET "+realmPath+"/userinfo", p.userinfo)
	mux.HandleFunc("GET /admin"+realmPath+"/groups", p.adminGroups)
	mux.HandleFunc("GET /admin"+realmPath+"/groups/{id}", p.adminGroup)
	mux.HandleFunc("GET /admin"+realmPath+"/groups/{id}/children", p.adminGroupChildren)
	mux.HandleFunc("GET /admin"+realmPath+"/roles", p.adminRoles)
	mux.HandleFunc("GET /admin"+realmPath+"/clients", p.adminClients)
	mux.HandleFunc("GET /admin"+realmPath+"/clients/{id}/roles", p.adminClientRoles)
	mux.HandleFunc("GET /admin"+realmPath+"/users/{id}", p.adminUser)
	mux.HandleFunc("GET /admin"+realmPath+"/groups/{id}/members", p.adminGroupMembers)
	mux.HandleFunc("GET /admin"+realmPath+"/roles/{name}/users", p.adminRoleUsers)
	mux.HandleFunc("GET /admin"+realmPath+"/roles/{name}/groups", p.adminNoGroups)
	mux.HandleFunc("GET /admin"+realmPath+"/clients/{id}/roles/{name}/users", p.adminClientRoleUsers)
	mux.HandleFunc("GET /admin"+realmPath+"/clients/{id}/roles/{name}/groups", p.adminNoGroups)
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Server.Close)
	return p
}

const realmPath = "/realms/test"

// Issuer is the provider's address.
func (p *Provider) Issuer() string { return p.Server.URL + realmPath }

func (p *Provider) discovery(w http.ResponseWriter, r *http.Request) {
	base := p.Issuer()
	writeJSON(w, map[string]any{
		"issuer":                                base,
		"authorization_endpoint":                base + "/auth",
		"token_endpoint":                        base + "/token",
		"userinfo_endpoint":                     base + "/userinfo",
		"jwks_uri":                              base + "/keys",
		"end_session_endpoint":                  base + "/logout",
		"backchannel_logout_supported":          true,
		"scopes_supported":                      []string{"openid", "profile", "email"},
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (p *Provider) keys(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: &p.key.PublicKey, KeyID: "test-key", Algorithm: "RS256", Use: "sig",
	}}})
}

func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()

	query := r.URL.Query()
	p.AuthRequests = append(p.AuthRequests, query)

	target, err := url.Parse(query.Get("redirect_uri"))
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	answer := url.Values{"state": {query.Get("state")}}

	if p.DenyNext != "" {
		answer.Set("error", p.DenyNext)
		p.DenyNext = ""
	} else if p.Current == nil {
		answer.Set("error", "login_required")
	} else {
		authTime := p.AuthTime
		if authTime.IsZero() {
			authTime = time.Now()
		}
		code := randomID()
		person := *p.Current
		p.people[person.Subject] = p.Current
		p.codes[code] = &grant{
			person: &person, nonce: query.Get("nonce"),
			challenge: query.Get("code_challenge"), sid: "sid-" + randomID(),
			authTime: authTime,
		}
		answer.Set("code", code)
	}

	target.RawQuery = answer.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	// Client authentication, either way the library may send it.
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if unescaped, err := url.QueryUnescape(id); err == nil {
		id = unescaped
	}
	if unescaped, err := url.QueryUnescape(secret); err == nil {
		secret = unescaped
	}
	if id != p.ClientID || secret != p.Secret {
		tokenError(w, http.StatusUnauthorized, "invalid_client")
		return
	}

	var g *grant
	switch r.PostForm.Get("grant_type") {
	case "client_credentials":
		if !p.Directory.ServiceAccount {
			tokenError(w, http.StatusUnauthorized, "unauthorized_client")
			return
		}
		serviceToken := "service-" + randomID()
		p.service[serviceToken] = true
		writeJSON(w, map[string]any{
			"access_token": serviceToken, "token_type": "Bearer", "expires_in": 300,
		})
		return
	case "authorization_code":
		g = p.codes[r.PostForm.Get("code")]
		delete(p.codes, r.PostForm.Get("code"))
		if g == nil {
			tokenError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		// PKCE: the verifier must hash to the challenge of the request.
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if g.challenge == "" || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
			tokenError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
	case "refresh_token":
		g = p.refresh[r.PostForm.Get("refresh_token")]
		delete(p.refresh, r.PostForm.Get("refresh_token"))
		if g == nil {
			tokenError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		// The provider's current knowledge of the person counts.
		if current := p.people[g.person.Subject]; current != nil {
			if current.Blocked {
				tokenError(w, http.StatusBadRequest, "invalid_grant")
				return
			}
			copyOf := *current
			g = &grant{person: &copyOf, sid: g.sid, authTime: g.authTime}
		}
	default:
		tokenError(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}

	idToken, err := p.idToken(g)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	accessToken, refreshToken := randomID(), randomID()
	if !p.OpaqueAccessToken {
		accessToken, err = p.accessToken(g)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	p.access[accessToken] = g
	p.refresh[refreshToken] = g

	writeJSON(w, map[string]any{
		"access_token": accessToken, "token_type": "Bearer", "expires_in": 300,
		"refresh_token": refreshToken, "id_token": idToken,
	})
}

func (p *Provider) userinfo(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()

	g := p.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	if g == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	claims := map[string]any{
		"sub": g.person.Subject, "preferred_username": g.person.Username,
		"name": g.person.Name, "email": g.person.Email,
		"email_verified": g.person.EmailVerified, "groups": g.person.Groups,
	}
	if p.OpaqueAccessToken {
		p.addRoles(claims, g.person)
	}
	writeJSON(w, claims)
}

// addRoles writes the roles where Keycloak puts them.
func (p *Provider) addRoles(claims map[string]any, person *Person) {
	claims["realm_access"] = map[string]any{"roles": append([]string{}, person.Roles...)}
	if len(person.ClientRoles) > 0 {
		claims["resource_access"] = map[string]any{
			p.ClientID: map[string]any{"roles": append([]string{}, person.ClientRoles...)},
		}
	}
}

// accessToken builds a signed access token. Like Keycloak's it is addressed
// to another audience than the client and carries the roles.
func (p *Provider) accessToken(g *grant) (string, error) {
	now := time.Now()
	claims := map[string]any{
		"iss": p.Issuer(), "aud": "account", "azp": p.accessParty(), "sub": g.person.Subject,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "sid": g.sid,
		"jti": randomID(), "typ": "Bearer",
	}
	if p.AccessTokenSubject != "" {
		claims["sub"] = p.AccessTokenSubject
	}
	p.addRoles(claims, g.person)
	return p.Sign(claims)
}

func (p *Provider) idToken(g *grant) (string, error) {
	now := time.Now()
	claims := map[string]any{
		"iss": p.Issuer(), "aud": p.ClientID, "sub": g.person.Subject,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"auth_time": g.authTime.Unix(), "sid": g.sid,
		"preferred_username": g.person.Username, "name": g.person.Name,
		"email": g.person.Email, "email_verified": g.person.EmailVerified,
	}
	if p.IDParty != "" {
		claims["azp"] = p.IDParty
	}
	if g.nonce != "" {
		claims["nonce"] = g.nonce
		if p.ForeignNonce {
			claims["nonce"] = "nonce-of-another-sign-in"
		}
	}
	if !p.OmitGroupsFromIDToken {
		claims["groups"] = g.person.Groups
	}
	if p.RolesInIDToken {
		p.addRoles(claims, g.person)
	}
	return p.Sign(claims)
}

// Sign returns a token with the given claims, signed by the provider.
func (p *Provider) Sign(claims map[string]any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signed, err := p.signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return signed.CompactSerialize()
}

// LogoutToken builds the token a provider sends to end a session.
func (p *Provider) LogoutToken(subject, sid string, extra map[string]any) string {
	now := time.Now()
	claims := map[string]any{
		"iss": p.Issuer(), "aud": p.ClientID, "iat": now.Unix(),
		"exp": now.Add(2 * time.Minute).Unix(), "jti": randomID(),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}
	if subject != "" {
		claims["sub"] = subject
	}
	if sid != "" {
		claims["sid"] = sid
	}
	for key, value := range extra {
		if value == nil {
			delete(claims, key)
		} else {
			claims[key] = value
		}
	}
	token, err := p.Sign(claims)
	if err != nil {
		panic(fmt.Sprintf("signing logout token: %v", err))
	}
	return token
}

// LastSessionID returns the provider session id of the most recent sign-in of
// a person.
func (p *Provider) LastSessionID(subject string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, g := range p.refresh {
		if g.person.Subject == subject {
			return g.sid
		}
	}
	return ""
}

// SetCurrent chooses who signs in next.
func (p *Provider) SetCurrent(person *Person) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Current = person
	if person != nil {
		p.people[person.Subject] = person
	}
}

// Update changes what the provider knows about a person, as an administrator
// of the provider would.
func (p *Provider) Update(subject string, change func(*Person)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if person := p.people[subject]; person != nil {
		change(person)
	}
}

// --- Administration interface ----------------------------------------------

// EditDirectory changes the directory, as an administrator of the provider
// would.
func (p *Provider) EditDirectory(change func(*Directory)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change(&p.Directory)
}

// DirectoryRequests returns how often the administration interface was asked.
func (p *Provider) DirectoryRequests() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.Directory.Requests
}

// admin checks the caller and the right. It answers itself when the request
// is refused. The caller must hold p.mu.
func (p *Provider) admin(w http.ResponseWriter, r *http.Request, right string) bool {
	p.Directory.Requests++
	if !p.service[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] {
		http.Error(w, `{"error":"HTTP 401 Unauthorized"}`, http.StatusUnauthorized)
		return false
	}
	if right != "" && !p.Directory.Rights[right] {
		http.Error(w, `{"error":"HTTP 403 Forbidden"}`, http.StatusForbidden)
		return false
	}
	return true
}

func page[T any](r *http.Request, items []T) []T {
	first, max := 0, 100
	fmt.Sscan(r.URL.Query().Get("first"), &first)
	fmt.Sscan(r.URL.Query().Get("max"), &max)
	if first > len(items) {
		first = len(items)
	}
	end := first + max
	if end > len(items) {
		end = len(items)
	}
	return items[first:end]
}

func parentPath(path string) string {
	index := strings.LastIndex(path, "/")
	if index <= 0 {
		return ""
	}
	return path[:index]
}

func (p *Provider) groupView(group *DirGroup) map[string]any {
	children := 0
	for _, other := range p.Directory.Groups {
		if parentPath(other.Path) == group.Path {
			children++
		}
	}
	return map[string]any{
		"id": group.ID, "name": group.Path[strings.LastIndex(group.Path, "/")+1:],
		"path": group.Path, "subGroupCount": children,
	}
}

func (p *Provider) groupsBelow(parent string) []map[string]any {
	result := []map[string]any{}
	for _, group := range p.Directory.Groups {
		if parentPath(group.Path) == parent {
			result = append(result, p.groupView(group))
		}
	}
	return result
}

func (p *Provider) adminGroups(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.admin(w, r, "") {
		return
	}
	// Without the right to see groups Keycloak answers with an empty list,
	// not with a refusal.
	if !p.Directory.Rights["view-users"] {
		writeJSON(w, []any{})
		return
	}
	writeJSON(w, page(r, p.groupsBelow("")))
}

func (p *Provider) adminGroup(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.admin(w, r, "view-users") {
		return
	}
	for _, group := range p.Directory.Groups {
		if group.ID == r.PathValue("id") {
			writeJSON(w, p.groupView(group))
			return
		}
	}
	http.Error(w, `{"error":"Could not find group by id"}`, http.StatusNotFound)
}

func (p *Provider) adminGroupChildren(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.admin(w, r, "view-users") {
		return
	}
	for _, group := range p.Directory.Groups {
		if group.ID == r.PathValue("id") {
			writeJSON(w, page(r, p.groupsBelow(group.Path)))
			return
		}
	}
	http.Error(w, `{"error":"Could not find group by id"}`, http.StatusNotFound)
}

func roleViews(roles []*DirRole) []map[string]any {
	result := []map[string]any{}
	for _, role := range roles {
		result = append(result, map[string]any{"id": role.ID, "name": role.Name})
	}
	return result
}

func (p *Provider) adminRoles(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.admin(w, r, "view-realm") {
		return
	}
	writeJSON(w, page(r, roleViews(p.Directory.Roles)))
}

func (p *Provider) adminClients(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.admin(w, r, "view-clients") {
		return
	}
	if r.URL.Query().Get("clientId") != p.ClientID {
		writeJSON(w, []any{})
		return
	}
	writeJSON(w, []any{map[string]any{"id": "client-uuid", "clientId": p.ClientID}})
}

func (p *Provider) adminClientRoles(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.admin(w, r, "view-clients") {
		return
	}
	if r.PathValue("id") != "client-uuid" {
		http.Error(w, `{"error":"Could not find client"}`, http.StatusNotFound)
		return
	}
	writeJSON(w, page(r, roleViews(p.Directory.ClientRoles)))
}

func tokenError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func randomID() string {
	raw := make([]byte, 12)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// --- People in the directory -------------------------------------------------

// AddPerson makes a person known to the provider without signing them in.
func (p *Provider) AddPerson(person *Person) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.people[person.Subject] = person
}

// RemovePerson deletes a person at the provider.
func (p *Provider) RemovePerson(subject string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.people, subject)
}

func personView(person *Person) map[string]any {
	return map[string]any{
		"id": person.Subject, "username": person.Username, "email": person.Email,
		"emailVerified": person.EmailVerified, "firstName": person.Name, "lastName": "",
		"enabled": !person.Blocked,
	}
}

func (p *Provider) peopleWhere(match func(*Person) bool) []map[string]any {
	result := []map[string]any{}
	for _, person := range p.people {
		if match(person) {
			result = append(result, personView(person))
		}
	}
	return result
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func (p *Provider) adminUser(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.admin(w, r, "view-users") {
		return
	}
	person, ok := p.people[r.PathValue("id")]
	if !ok {
		http.Error(w, `{"error":"User not found"}`, http.StatusNotFound)
		return
	}
	writeJSON(w, personView(person))
}

func (p *Provider) adminGroupMembers(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.admin(w, r, "view-users") {
		return
	}
	for _, group := range p.Directory.Groups {
		if group.ID == r.PathValue("id") {
			writeJSON(w, page(r, p.peopleWhere(func(person *Person) bool { return contains(person.Groups, group.Path) })))
			return
		}
	}
	http.Error(w, `{"error":"Could not find group by id"}`, http.StatusNotFound)
}

func (p *Provider) adminRoleUsers(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.admin(w, r, "view-users") {
		return
	}
	name := r.PathValue("name")
	writeJSON(w, page(r, p.peopleWhere(func(person *Person) bool { return contains(person.Roles, name) })))
}

func (p *Provider) adminClientRoleUsers(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.admin(w, r, "view-users") {
		return
	}
	name := r.PathValue("name")
	writeJSON(w, page(r, p.peopleWhere(func(person *Person) bool { return contains(person.ClientRoles, name) })))
}

func (p *Provider) adminNoGroups(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.admin(w, r, "view-users") {
		return
	}
	writeJSON(w, []any{})
}

func (p *Provider) accessParty() string {
	if p.AccessParty != "" {
		return p.AccessParty
	}
	return p.ClientID
}
