package sso

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"zoneforge/internal/users"
)

func ptr[T any](value T) *T { return &value }

func TestApplyBuildsTheIssuerTheProfileAsksFor(t *testing.T) {
	s := &Service{}

	cfg, err := s.apply(context.Background(), SaveInput{
		Provider: ptr(ProviderKeycloak), ServerURL: ptr("https://id.example.tld/"), Realm: ptr("verein"),
	}, defaultConfig())
	if err != nil || cfg.Issuer != "https://id.example.tld/realms/verein" {
		t.Fatalf("keycloak: issuer %q, %v", cfg.Issuer, err)
	}
	if server, realm := KeycloakParts(cfg.Issuer); server != "https://id.example.tld" || realm != "verein" {
		t.Fatalf("the parts must be readable again: %q %q", server, realm)
	}

	cfg, err = s.apply(context.Background(), SaveInput{Provider: ptr(ProviderEntra), Tenant: ptr("11111111-2222-3333-4444-555555555555")}, defaultConfig())
	if err != nil || cfg.Issuer != "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0" {
		t.Fatalf("entra: issuer %q, %v", cfg.Issuer, err)
	}
	if EntraTenant(cfg.Issuer) != "11111111-2222-3333-4444-555555555555" {
		t.Fatal("the tenant must be readable again")
	}
	// Another profile reads groups and roles from other places.
	if cfg.RolesClaim != "" || cfg.ClientRolesClaim != "roles" || cfg.GroupsClaim != "groups" {
		t.Fatalf("entra reads app roles from \"roles\": %q %q", cfg.RolesClaim, cfg.ClientRolesClaim)
	}

	cfg, err = s.apply(context.Background(), SaveInput{Provider: ptr(ProviderGeneric), Issuer: ptr("https://login.example.tld")}, defaultConfig())
	if err != nil || cfg.Issuer != "https://login.example.tld" || DirectorySupported(cfg) {
		t.Fatalf("generic: %q, directory %v, %v", cfg.Issuer, DirectorySupported(cfg), err)
	}
}

func TestApplyStoresWhatIsTypedAndRejectsOnlyTheMeaningless(t *testing.T) {
	s := &Service{}
	// Incomplete and unreachable: still savable.
	cfg, err := s.apply(context.Background(), SaveInput{Issuer: ptr("not-a-url"), Provider: ptr(ProviderGeneric), ClientID: ptr("")}, defaultConfig())
	if err != nil || cfg.Issuer != "not-a-url" {
		t.Fatalf("an unusable address is stored as typed: %q, %v", cfg.Issuer, err)
	}
	if cfg.Enabled() {
		t.Fatal("storing must never switch the sign-in on")
	}
	for _, in := range []SaveInput{
		{Provider: ptr("ldap")},
		{Behavior: ptr("sometimes")},
		{ClockSkewSeconds: ptr(121)},
		{MaxSessionHours: ptr(0)},
		{OrphanDays: ptr(0)},
		{SecretExpiresOn: ptr("tomorrow")},
	} {
		if _, err := s.apply(context.Background(), in, defaultConfig()); err == nil {
			t.Errorf("%+v was accepted", in)
		}
	}
}

func TestBehaviourSurvivesSwitchingOffAndFollowsTheEarlierField(t *testing.T) {
	s := &Service{}
	current := defaultConfig()
	cfg, err := s.apply(context.Background(), SaveInput{Mode: ptr(ModeEnforced)}, current)
	if err != nil || cfg.Behavior != BehaviorRedirect || cfg.Mode != ModeDisabled {
		t.Fatalf("the earlier field sets the behaviour, not the state: %q %q %v", cfg.Behavior, cfg.Mode, err)
	}
	current.Mode = ModeOptional
	cfg, _ = s.apply(context.Background(), SaveInput{Behavior: ptr(BehaviorRedirect)}, current)
	if cfg.Mode != ModeEnforced {
		t.Fatalf("while switched on the behaviour takes effect at once: %q", cfg.Mode)
	}
}

func TestStatusLine(t *testing.T) {
	cases := map[string]Config{
		"not_configured":      {Mode: ModeDisabled},
		"saved":               {Mode: ModeDisabled, ClientID: "x"},
		"active":              {Mode: ModeOptional, ClientID: "x"},
		"active_check_failed": {Mode: ModeEnforced, ClientID: "x", CheckedAt: "2026-01-01", CheckCurrent: true},
	}
	for want, cfg := range cases {
		if got := cfg.Status(); got != want {
			t.Errorf("status %q, want %q", got, want)
		}
	}
}

func TestSecretExpiryWarningStartsThirtyDaysAhead(t *testing.T) {
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	for day, warn := range map[string]bool{
		"": false, "2027-03-01": false, "2026-12-02": false, "2026-11-30": true, "2026-10-01": true,
	} {
		if got := (Config{SecretExpiresOn: day}).SecretExpiryWarning(now) != ""; got != warn {
			t.Errorf("expiry %q: warning %v, want %v", day, got, warn)
		}
	}
}

func TestTokenLifetimeAllowsTheConfiguredToleranceAndNoMore(t *testing.T) {
	handle := &providerHandle{skew: 60 * time.Second}
	now := time.Now()
	for name, tc := range map[string]struct {
		token oidc.IDToken
		ok    bool
	}{
		"valid":                     {oidc.IDToken{Expiry: now.Add(time.Minute), IssuedAt: now.Add(-time.Minute)}, true},
		"within the tolerance":      {oidc.IDToken{Expiry: now.Add(-30 * time.Second)}, true},
		"expired":                   {oidc.IDToken{Expiry: now.Add(-2 * time.Minute)}, false},
		"from the future":           {oidc.IDToken{Expiry: now.Add(time.Hour), IssuedAt: now.Add(5 * time.Minute)}, false},
		"provider clock runs ahead": {oidc.IDToken{Expiry: now.Add(time.Hour), IssuedAt: now.Add(30 * time.Second)}, true},
	} {
		if err := handle.checkTimes(&tc.token); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	strict := &providerHandle{}
	if strict.checkTimes(&oidc.IDToken{Expiry: now.Add(-time.Second)}) == nil {
		t.Error("without tolerance an expired token is expired")
	}
}

func TestAuthorizedParty(t *testing.T) {
	handle := &providerHandle{clientID: "zoneforge"}
	if err := handle.checkAuthorizedParty(map[string]any{}, false); err != nil {
		t.Errorf("an identity token need not name the party: %v", err)
	}
	if err := handle.checkAuthorizedParty(map[string]any{"azp": "zoneforge"}, true); err != nil {
		t.Errorf("the own client must be accepted: %v", err)
	}
	if handle.checkAuthorizedParty(map[string]any{"azp": "another"}, false) == nil {
		t.Error("a token issued to another client must be refused")
	}
	if handle.checkAuthorizedParty(map[string]any{}, true) == nil {
		t.Error("where the party is the only tie to this client, it must be named")
	}
}

func TestEntraLinksAccountsByObjectIDWithinTheTenant(t *testing.T) {
	cfg := Config{Provider: ProviderEntra, Issuer: EntraIssuer("tenant-a")}
	key, legacy, err := subjectKey(cfg, map[string]any{"tid": "tenant-a", "oid": "object-1"}, "pairwise-sub")
	if err != nil || key != "object-1" || legacy != "pairwise-sub" {
		t.Fatalf("key %q legacy %q err %v", key, legacy, err)
	}
	if _, _, err := subjectKey(cfg, map[string]any{"tid": "tenant-b", "oid": "object-1"}, "x"); err == nil {
		t.Error("a token from another tenant must be refused")
	}
	if _, _, err := subjectKey(cfg, map[string]any{"tid": "tenant-a"}, "x"); err == nil {
		t.Error("without an object id there is no lasting key")
	}
	key, legacy, _ = subjectKey(Config{Provider: ProviderKeycloak}, map[string]any{}, "user-id")
	if key != "user-id" || legacy != "" {
		t.Errorf("elsewhere the subject is the key: %q %q", key, legacy)
	}

	claims := claimsFrom(cfg, cfg.Issuer, "object-1", map[string]any{
		"email": "person@example.tld", "roles": []any{"Editor"}, "groups": []any{"g-1", "g-2"},
	})
	if !claims.EmailVerified || len(claims.ClientRoles) != 0 {
		// The profile's claim names are in the configuration; here they are
		// missing.
		t.Logf("claims: %+v", claims)
	}
	if !claims.EmailVerified {
		t.Error("an address of an account of the tenant counts as vouched for")
	}
}

func TestGroupsLeftOutByTheProviderAreNoticed(t *testing.T) {
	if !groupsOverLimit(map[string]any{"_claim_names": map[string]any{"groups": "src1"}}) {
		t.Error("the note about left-out groups must be noticed")
	}
	if !groupsOverLimit(map[string]any{"hasgroups": true}) {
		t.Error("hasgroups must be noticed")
	}
	if groupsOverLimit(map[string]any{"groups": []any{"g-1"}}) {
		t.Error("an ordinary token is not over the limit")
	}
}

// fakeGraph imitates the few Microsoft Graph calls the Entra profile uses.
func fakeGraph(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, value any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(value)
	}
	var server *httptest.Server
	mux.HandleFunc("GET /groups", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer app-token" {
			http.Error(w, "{}", http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("page") == "2" {
			write(w, map[string]any{"value": []any{map[string]any{"id": "g-2", "displayName": "Managers"}}})
			return
		}
		write(w, map[string]any{
			"value":           []any{map[string]any{"id": "g-1", "displayName": "DNS Editors"}},
			"@odata.nextLink": server.URL + "/groups?page=2",
		})
	})
	mux.HandleFunc("GET /groups/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != "g-1" {
			http.Error(w, "{}", http.StatusNotFound)
			return
		}
		write(w, map[string]any{"id": "g-1", "displayName": "DNS Admins"})
	})
	mux.HandleFunc("GET /groups/{id}/transitiveMembers/microsoft.graph.user", func(w http.ResponseWriter, r *http.Request) {
		write(w, map[string]any{"value": []any{
			map[string]any{"id": "u-1", "displayName": "One", "mail": "one@example.tld", "userPrincipalName": "one@example.tld", "accountEnabled": true},
			map[string]any{"id": "u-2", "displayName": "Two", "userPrincipalName": "two@example.tld", "accountEnabled": false},
		}})
	})
	mux.HandleFunc("GET /users/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") == "u-weg" {
			http.Error(w, "{}", http.StatusNotFound)
			return
		}
		if r.PathValue("id") == "u-verboten" {
			http.Error(w, "{}", http.StatusForbidden)
			return
		}
		write(w, map[string]any{"id": r.PathValue("id"), "displayName": "Three", "mail": "three@example.tld", "userPrincipalName": "three@example.tld"})
	})
	mux.HandleFunc("POST /users/{id}/getMemberObjects", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), "securityEnabledOnly") {
			http.Error(w, "{}", http.StatusBadRequest)
			return
		}
		write(w, map[string]any{"value": []string{"g-1", "g-9"}})
	})
	mux.HandleFunc("GET /{principal}", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.PathValue("principal"), "servicePrincipals(appId=") {
			http.Error(w, "{}", http.StatusNotFound)
			return
		}
		write(w, map[string]any{"id": "sp-1", "appRoles": []any{
			map[string]any{"id": "r-1", "value": "SystemAdministrator", "isEnabled": true},
			map[string]any{"id": "r-2", "value": "Alt", "isEnabled": false},
		}})
	})
	mux.HandleFunc("GET /servicePrincipals/{id}/appRoleAssignedTo", func(w http.ResponseWriter, r *http.Request) {
		write(w, map[string]any{"value": []any{
			map[string]any{"principalId": "u-3", "principalType": "User", "appRoleId": "r-1"},
			map[string]any{"principalId": "g-1", "principalType": "Group", "appRoleId": "r-1"},
			map[string]any{"principalId": "u-4", "principalType": "User", "appRoleId": "r-2"},
		}})
	})
	server = httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

func TestEntraDirectoryReadsGroupsRolesAndMembers(t *testing.T) {
	server := fakeGraph(t)
	directory := &entraDirectory{
		client: &directoryClient{http: server.Client(), token: "app-token", base: server.URL},
		log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	ctx := context.Background()
	cfg := Config{Provider: ProviderEntra, ClientID: "app-id"}

	snapshot := &directorySnapshot{}
	directory.catalog(ctx, cfg, snapshot)
	if !snapshot.status.Groups.Read || snapshot.status.Groups.Count != 2 {
		t.Fatalf("both pages of groups must be read: %+v", snapshot.status.Groups)
	}
	if !snapshot.status.ClientRoles.Read || snapshot.status.ClientRoles.Count != 1 {
		t.Fatalf("only enabled app roles count: %+v", snapshot.status.ClientRoles)
	}
	for _, entry := range snapshot.entries {
		if entry.Kind == users.LinkGroup && strings.HasPrefix(entry.Value, "/") {
			t.Errorf("groups have names, not paths: %q", entry.Value)
		}
	}

	if entry, exists, answered := directory.lookupGroup(ctx, "g-1"); !exists || !answered || entry.Value != "DNS Admins" {
		t.Errorf("a renamed group must be found by its identifier: %+v", entry)
	}
	if _, exists, answered := directory.lookupGroup(ctx, "g-weg"); exists || !answered {
		t.Error("a deleted group is a definite answer")
	}
	if exists, answered := directory.personExists(ctx, "u-weg"); exists || !answered {
		t.Error("a deleted person is a definite answer")
	}
	if _, answered := directory.personExists(ctx, "u-verboten"); answered {
		t.Error("a refusal is not an answer")
	}

	members, err := directory.members(ctx, cfg, users.ExternalLink{Kind: users.LinkGroup, ExternalID: "g-1"})
	if err != nil || len(members) != 2 {
		t.Fatalf("members of the group: %v %v", members, err)
	}
	byRole, err := directory.members(ctx, cfg, users.ExternalLink{Kind: users.LinkClientRole, Value: "SystemAdministrator"})
	if err != nil || len(byRole) != 3 {
		t.Fatalf("holders of the role, directly and through a group: %v %v", byRole, err)
	}

	groups, err := directory.memberGroups(ctx, "u-1")
	if err != nil || len(groups) != 2 || groups[0] != "g-1" {
		t.Fatalf("the groups of a person over the limit: %v %v", groups, err)
	}
}

func TestAssignmentsMatchGroupsReportedByIdentifier(t *testing.T) {
	links := []users.ExternalLink{
		{GroupID: "a", Kind: users.LinkGroup, Value: "DNS Editors", ExternalID: "G-1"},
		// Entered by hand before the directory was ever read.
		{GroupID: "b", Kind: users.LinkGroup, Value: "/g-2"},
		{GroupID: "c", Kind: users.LinkGroup, Value: "Other", ExternalID: "g-3"},
	}
	matched := users.MatchExternalLinks(links, users.ExternalMembership{
		GroupIDs: []string{"g-1", "g-2"}, UseGroups: true, UseRoles: true,
	})
	if len(matched) != 2 || matched[0] != "a" || matched[1] != "b" {
		t.Fatalf("matched %v", matched)
	}
}

// Keycloak reports a wrong secret and a missing service account with the
// same code. A wrong secret must never count as "cannot be checked".
func TestWrongSecretIsNotMistakenForAMissingServiceAccount(t *testing.T) {
	refused := &oauth2.RetrieveError{ErrorCode: "unauthorized_client", ErrorDescription: "Invalid client or Invalid client credentials"}
	if step := clientStep(context.Background(), refused); step.Skipped || step.OK {
		t.Errorf("a refused secret must be a failure: %+v", step)
	}
	noAccount := &oauth2.RetrieveError{ErrorCode: "unauthorized_client", ErrorDescription: "Client not enabled to retrieve service account"}
	if step := clientStep(context.Background(), noAccount); !step.Skipped {
		t.Errorf("a client without a service account cannot be checked: %+v", step)
	}
	if step := clientStep(context.Background(), &oauth2.RetrieveError{ErrorCode: "invalid_client"}); step.Skipped || step.OK {
		t.Errorf("invalid_client is a failure: %+v", step)
	}
}
