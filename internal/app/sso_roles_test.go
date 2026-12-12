package app

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"zoneforge/internal/sso"
	"zoneforge/internal/sso/ssotest"
	"zoneforge/internal/users"
)

// --- Helpers ----------------------------------------------------------------

type linkView struct {
	ID              string `json:"id"`
	Kind            string `json:"kind"`
	Value           string `json:"value"`
	IncludeChildren bool   `json:"include_children"`
	ExternalID      string `json:"external_id"`
	Missing         bool   `json:"missing"`
}

func link(kind, value string) map[string]any {
	return map[string]any{"kind": kind, "value": value}
}

// linkedGroup creates a group with any number of assignments.
func (f *ssoFixture) linkedGroup(t *testing.T, name string, systemAdmin, allZones bool, links ...map[string]any) string {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"name": name, "external_links": links})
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

func (f *ssoFixture) setLinks(t *testing.T, groupID string, links ...map[string]any) (int, string) {
	t.Helper()
	if links == nil {
		links = []map[string]any{}
	}
	raw, _ := json.Marshal(map[string]any{"links": links})
	rec := authed(t, f.handler, http.MethodPut, "/api/v1/groups/"+groupID+"/external", string(raw), f.adminCookie, f.adminCSRF)
	return rec.Code, rec.Body.String()
}

func (f *ssoFixture) linksOf(t *testing.T, groupID string) []linkView {
	t.Helper()
	rec := authed(t, f.handler, http.MethodGet, "/api/v1/groups", "", f.adminCookie, "")
	var list struct {
		Groups []struct {
			ID    string     `json:"id"`
			Links []linkView `json:"external_links"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("reading groups: %v", err)
	}
	for _, group := range list.Groups {
		if group.ID == groupID {
			return group.Links
		}
	}
	t.Fatalf("group %s not listed", groupID)
	return nil
}

type directoryView struct {
	Entries []struct {
		Kind   string `json:"kind"`
		Value  string `json:"value"`
		ID     string `json:"id"`
		Source string `json:"source"`
	} `json:"entries"`
	Status struct {
		Enabled   bool   `json:"enabled"`
		Supported bool   `json:"supported"`
		Error     string `json:"error"`
		Groups    struct {
			Read  bool   `json:"read"`
			Count int    `json:"count"`
			Error string `json:"error"`
		} `json:"groups"`
		Roles struct {
			Read  bool   `json:"read"`
			Count int    `json:"count"`
			Error string `json:"error"`
		} `json:"roles"`
		ClientRoles struct {
			Read  bool   `json:"read"`
			Count int    `json:"count"`
			Error string `json:"error"`
		} `json:"client_roles"`
	} `json:"status"`
}

func (d directoryView) has(kind, value, source string) bool {
	for _, entry := range d.Entries {
		if entry.Kind == kind && entry.Value == value && (source == "" || entry.Source == source) {
			return true
		}
	}
	return false
}

func (f *ssoFixture) directory(t *testing.T, refresh bool) directoryView {
	t.Helper()
	path := "/api/v1/sso/directory"
	if refresh {
		path += "?refresh=1"
	}
	rec := authed(t, f.handler, http.MethodGet, path, "", f.adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("directory: %d %s", rec.Code, rec.Body.String())
	}
	var view directoryView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("reading directory: %v", err)
	}
	return view
}

// bruno holds no assigned group; what he may do comes from his roles.
func bruno(roles, clientRoles []string) *ssotest.Person {
	return &ssotest.Person{
		Subject: "sub-bruno", Username: "bruno", Name: "Bruno", Email: "bruno@example.org",
		EmailVerified: true, Groups: []string{"/Departments/Chess"},
		Roles: roles, ClientRoles: clientRoles,
	}
}

// fullDirectory sets up the provider directory to match the groups of the
// fixture and gives the service account all read rights.
func fullDirectory(d *ssotest.Directory) {
	d.ServiceAccount = true
	d.Rights = map[string]bool{"view-users": true, "view-realm": true, "view-clients": true}
	d.Groups = []*ssotest.DirGroup{
		{ID: "g-apps", Path: "/Apps"},
		{ID: "g-dns", Path: "/Apps/DNS"},
		{ID: "g-admins", Path: adminPath},
		{ID: "g-editors", Path: editorPath},
		{ID: "g-external", Path: editorPath + "/External"},
		{ID: "g-wiki", Path: "/Apps/Wiki"},
		{ID: "g-wiki-admins", Path: "/Apps/Wiki/Administrators"},
		{ID: "g-departments", Path: "/Departments"},
		{ID: "g-chess", Path: "/Departments/Chess"},
	}
	d.Roles = []*ssotest.DirRole{
		{ID: "r-default", Name: "default-roles-test"},
		{ID: "r-board", Name: "Managers"},
	}
	d.ClientRoles = []*ssotest.DirRole{
		{ID: "c-admin", Name: "SystemAdministrator"},
		{ID: "c-editor", Name: "ZoneEditors"},
	}
}

// --- Roles ------------------------------------------------------------------

// The core of the extension: a role at the provider grants the same rights as
// a group did before. The role is only in the access token - that is where
// Keycloak puts it unless configured otherwise.
func TestSSOClientRoleGrantsTheRightsOfItsGroup(t *testing.T) {
	f := newSSOFixture(t)
	f.linkedGroup(t, "Role Administrators", true, true, link("client_role", "SystemAdministrator"))
	f.provider.SetCurrent(bruno(nil, []string{"SystemAdministrator"}))

	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")
	status, me := f.me(t, b)
	if status != http.StatusOK || !me.SystemAdmin || !me.GlobalZoneAccess {
		t.Fatalf("the client role did not grant the rights of the group: %d %+v", status, me)
	}
}

// A group follows several things at once. Each one is enough on its own.
func TestSSOGroupFollowsPathAndRoleSideBySide(t *testing.T) {
	f := newSSOFixture(t)
	f.linkedGroup(t, "Board", false, true,
		link("group", "/Apps/DNS/Board"), link("role", "Managers"))

	byRole := &browser{}
	f.provider.SetCurrent(bruno([]string{"default-roles-test", "Managers"}, nil))
	f.signIn(t, byRole, "/api/v1/auth/sso/start")
	if status, me := f.me(t, byRole); status != http.StatusOK || me.SystemAdmin || !me.GlobalZoneAccess {
		t.Fatalf("through the role: %d %+v", status, me)
	}

	byGroup := &browser{}
	f.provider.SetCurrent(&ssotest.Person{
		Subject: "sub-carla", Username: "carla", Name: "Carla", Email: "carla@example.org",
		EmailVerified: true, Groups: []string{"/Apps/DNS/Board"},
	})
	f.signIn(t, byGroup, "/api/v1/auth/sso/start")
	if status, me := f.me(t, byGroup); status != http.StatusOK || !me.GlobalZoneAccess {
		t.Fatalf("through the group path: %d %+v", status, me)
	}

	neither := &browser{}
	f.provider.SetCurrent(&ssotest.Person{
		Subject: "sub-dora", Username: "dora", Name: "Dora", Email: "dora@example.org",
		EmailVerified: true, Groups: []string{"/Departments/Chess"},
		// A client role with the same name is not the role "board".
		Roles: []string{"default-roles-test"}, ClientRoles: []string{"Managers"},
	})
	if target := f.signIn(t, neither, "/api/v1/auth/sso/start"); !strings.Contains(target, "sso_error="+sso.CodeNotPermitted) {
		t.Fatalf("without group and without role the sign-in should have failed: %q", target)
	}
}

// The provider's administrator decides where roles are. They are read from
// the ID token, the access token and the userinfo endpoint.
func TestSSORolesAreFoundWhereverTheProviderPutsThem(t *testing.T) {
	cases := map[string]func(*ssotest.Provider){
		"access token":   func(p *ssotest.Provider) {},
		"identity token": func(p *ssotest.Provider) { p.RolesInIDToken, p.OpaqueAccessToken = true, true },
		"userinfo":       func(p *ssotest.Provider) { p.OpaqueAccessToken = true },
	}
	for name, configure := range cases {
		t.Run(name, func(t *testing.T) {
			f := newSSOFixture(t)
			configure(f.provider)
			f.linkedGroup(t, "Role Administrators", true, true, link("client_role", "SystemAdministrator"))
			f.provider.SetCurrent(bruno([]string{"default-roles-test"}, []string{"SystemAdministrator"}))

			b := &browser{}
			f.signIn(t, b, "/api/v1/auth/sso/start")
			if status, me := f.me(t, b); status != http.StatusOK || !me.SystemAdmin {
				t.Fatalf("roles not found: %d %+v", status, me)
			}
		})
	}
}

// An access token naming another person than the ID token is no source of
// roles. Otherwise somebody would get another person's rights.
func TestSSORolesOfAnotherPersonsAccessTokenAreIgnored(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.AccessTokenSubject = "sub-somebody-else"
	f.linkedGroup(t, "Role Administrators", true, true, link("client_role", "SystemAdministrator"))
	f.provider.SetCurrent(bruno(nil, []string{"SystemAdministrator"}))

	b := &browser{}
	if target := f.signIn(t, b, "/api/v1/auth/sso/start"); !strings.Contains(target, "sso_error="+sso.CodeNotPermitted) {
		t.Fatalf("roles from a foreign access token granted access: %q", target)
	}
}

// The claim names are configurable, for providers that store roles
// differently from Keycloak.
func TestSSORoleClaimIsConfigurable(t *testing.T) {
	f := newSSOFixture(t)
	f.saveConfig(t, map[string]any{"roles_claim": "resource_access.{client}.roles", "client_roles_claim": ""})
	f.linkedGroup(t, "Role Administrators", true, true, link("role", "SystemAdministrator"))
	f.provider.SetCurrent(bruno(nil, []string{"SystemAdministrator"}))

	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")
	if status, me := f.me(t, b); status != http.StatusOK || !me.SystemAdmin {
		t.Fatalf("the changed claim was not read: %d %+v", status, me)
	}
}

// "Exclusively": evaluation can count only roles or only groups without
// deleting the other assignments.
func TestSSOSourcesSwitchGroupsOrRolesOffAsAWhole(t *testing.T) {
	f := newSSOFixture(t)
	f.linkedGroup(t, "Role Administrators", true, true, link("client_role", "SystemAdministrator"))

	// Roles only: Anna's group no longer counts.
	f.saveConfig(t, map[string]any{"membership_sources": "roles"})
	f.provider.SetCurrent(anna())
	if target := f.signIn(t, &browser{}, "/api/v1/auth/sso/start"); !strings.Contains(target, "sso_error="+sso.CodeNotPermitted) {
		t.Fatalf("with 'roles only' a group granted access: %q", target)
	}
	f.provider.SetCurrent(bruno(nil, []string{"SystemAdministrator"}))
	withRole := &browser{}
	f.signIn(t, withRole, "/api/v1/auth/sso/start")
	if status, me := f.me(t, withRole); status != http.StatusOK || !me.SystemAdmin {
		t.Fatalf("with 'roles only' the role was not enough: %d %+v", status, me)
	}

	// Groups only: Bruno's role no longer counts, not even for the running
	// session.
	f.saveConfig(t, map[string]any{"membership_sources": "groups"})
	f.due(t)
	f.sso.RecheckNow(context.Background())
	if status, _ := f.me(t, withRole); status != http.StatusUnauthorized {
		t.Fatal("with 'groups only' a session that rests on a role alone keeps running")
	}
	f.provider.SetCurrent(anna())
	withGroup := &browser{}
	f.signIn(t, withGroup, "/api/v1/auth/sso/start")
	if status, me := f.me(t, withGroup); status != http.StatusOK || !me.SystemAdmin {
		t.Fatalf("with 'groups only' the group was not enough: %d %+v", status, me)
	}
}

// When the provider withdraws a role, the running session follows.
func TestSSORunningSessionFollowsTheRoles(t *testing.T) {
	f := newSSOFixture(t)
	f.linkedGroup(t, "Role Administrators", true, false, link("client_role", "SystemAdministrator"))
	f.linkedGroup(t, "Role Editors", false, true, link("role", "Managers"))
	f.provider.SetCurrent(bruno([]string{"Managers"}, []string{"SystemAdministrator"}))

	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")
	if _, me := f.me(t, b); !me.SystemAdmin || !me.GlobalZoneAccess {
		t.Fatalf("starting point is wrong: %+v", me)
	}

	f.provider.Update("sub-bruno", func(p *ssotest.Person) { p.ClientRoles = nil })
	f.due(t)
	f.sso.RecheckNow(context.Background())
	if status, me := f.me(t, b); status != http.StatusOK || me.SystemAdmin || !me.GlobalZoneAccess {
		t.Fatalf("after withdrawal of the client role: %d %+v", status, me)
	}

	f.provider.Update("sub-bruno", func(p *ssotest.Person) { p.Roles = nil })
	f.due(t)
	f.sso.RecheckNow(context.Background())
	if status, _ := f.me(t, b); status != http.StatusUnauthorized {
		t.Fatal("without any assigned role the session must end")
	}
}

// When an administrator changes the assignments, running sessions are
// rechecked immediately rather than after their interval.
func TestSSOChangingAssignmentsChecksRunningSessionsAtOnce(t *testing.T) {
	f := newSSOFixture(t)
	groupID := f.linkedGroup(t, "Role Administrators", true, true, link("client_role", "SystemAdministrator"))
	f.provider.SetCurrent(bruno(nil, []string{"SystemAdministrator"}))
	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")

	if code, body := f.setLinks(t, groupID, link("client_role", "ZoneEditors")); code != http.StatusOK {
		t.Fatalf("change assignment: %d %s", code, body)
	}
	// The loop that picks up the trigger does not run in the test; the test
	// checks that the session is marked as due.
	f.sso.RecheckNow(context.Background())
	if status, _ := f.me(t, b); status != http.StatusUnauthorized {
		t.Fatal("the session kept what the old assignment gave it")
	}
}

// --- Interface --------------------------------------------------------------

func TestSSOAssignmentsCanBeReplacedAsAWhole(t *testing.T) {
	f := newSSOFixture(t)
	groupID := f.linkedGroup(t, "Mixed", false, false)

	code, body := f.setLinks(t, groupID,
		map[string]any{"kind": "group", "value": "Apps/DNS/Mixed/", "include_children": true},
		link("role", " Managers "),
		link("client_role", "SystemAdministrator"),
		link("role", "Managers"))
	if code != http.StatusOK {
		t.Fatalf("save: %d %s", code, body)
	}
	links := f.linksOf(t, groupID)
	if len(links) != 3 {
		t.Fatalf("want three assignments (one was a duplicate): %+v", links)
	}
	byKind := map[string]linkView{}
	for _, entry := range links {
		byKind[entry.Kind] = entry
	}
	if byKind["group"].Value != "/Apps/DNS/Mixed" || !byKind["group"].IncludeChildren {
		t.Errorf("group path: %+v", byKind["group"])
	}
	if byKind["role"].Value != "Managers" || byKind["client_role"].Value != "SystemAdministrator" {
		t.Errorf("roles: %+v", links)
	}

	if code, _ := f.setLinks(t, groupID, link("user", "anna")); code != http.StatusUnprocessableEntity {
		t.Errorf("an unknown kind was accepted: %d", code)
	}
	if len(f.linksOf(t, groupID)) != 3 {
		t.Error("a rejected change altered the assignments")
	}

	if code, _ := f.setLinks(t, groupID); code != http.StatusOK {
		t.Fatalf("unlink: %d", code)
	}
	if len(f.linksOf(t, groupID)) != 0 {
		t.Error("the group still follows something after unlinking")
	}

	// None of it works without signing in.
	rec := authed(t, f.handler, http.MethodPut, "/api/v1/groups/"+groupID+"/external", `{"links":[]}`, nil, "")
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("assignment changed without sign-in: %d", rec.Code)
	}
}

// A client from before roles does not send the new fields. They then stay as
// they are.
func TestSSOConfigKeepsRoleSettingsAnOlderClientDoesNotSend(t *testing.T) {
	f := newSSOFixture(t)
	f.saveConfig(t, map[string]any{
		"roles_claim": "roles", "membership_sources": "roles", "directory_enabled": true,
	})
	f.saveConfig(t, map[string]any{"provider_name": "Renamed"})

	cfg, err := f.sso.Config(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RolesClaim != "roles" || cfg.MembershipSources != sso.SourcesRoles || !cfg.DirectoryEnabled {
		t.Errorf("settings that were not sent were reset: %+v", cfg)
	}
	if cfg.ClientRolesClaim != "resource_access.{client}.roles" {
		t.Errorf("default of the client roles: %q", cfg.ClientRolesClaim)
	}

	raw, _ := json.Marshal(map[string]any{
		"mode": "optional", "issuer": f.provider.Issuer(), "client_id": f.provider.ClientID,
		"membership_sources": "everything",
	})
	rec := authed(t, f.handler, http.MethodPut, "/api/v1/sso/config", string(raw), f.adminCookie, f.adminCSRF)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("an unknown evaluation was accepted: %d", rec.Code)
	}
}

// --- Directory --------------------------------------------------------------

func TestSSODirectoryListsGroupsBelowTheStemAndAllRoles(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.EditDirectory(fullDirectory)
	f.saveConfig(t, map[string]any{"directory_enabled": true})

	directory := f.directory(t, true)
	if !directory.Status.Enabled || !directory.Status.Supported || directory.Status.Error != "" {
		t.Fatalf("Status: %+v", directory.Status)
	}
	// Below the root /Apps/DNS are the root itself, two groups and one
	// subgroup.
	if !directory.Status.Groups.Read || directory.Status.Groups.Count != 4 {
		t.Errorf("groups: %+v", directory.Status.Groups)
	}
	if !directory.Status.Roles.Read || directory.Status.Roles.Count != 2 ||
		!directory.Status.ClientRoles.Read || directory.Status.ClientRoles.Count != 2 {
		t.Errorf("roles: %+v %+v", directory.Status.Roles, directory.Status.ClientRoles)
	}

	for _, expected := range [][2]string{
		{"group", adminPath}, {"group", editorPath + "/External"},
		{"role", "Managers"}, {"client_role", "SystemAdministrator"},
	} {
		if !directory.has(expected[0], expected[1], sso.SourceDirectory) {
			t.Errorf("%s %q is missing in the directory", expected[0], expected[1])
		}
	}
	for _, outside := range []string{"/Apps", "/Apps/Wiki/Administrators", "/Departments/Chess"} {
		if directory.has("group", outside, "") {
			t.Errorf("%q lies outside the root and can never match, but is offered", outside)
		}
	}
	for _, entry := range directory.Entries {
		if entry.ID == "" {
			t.Errorf("entry without identifier of the provider: %+v", entry)
		}
	}

	// Where the directory was read, only the directory counts: a name somebody
	// brought along once may be called differently by now.
	stale := bruno([]string{"FormerManagers"}, []string{"SystemAdministrator"})
	stale.Groups = []string{"/Apps/DNS/Renamed"}
	f.linkedGroup(t, "Role Administrators", true, true, link("client_role", "SystemAdministrator"))
	f.provider.SetCurrent(stale)
	f.signIn(t, &browser{}, "/api/v1/auth/sso/start")
	directory = f.directory(t, true)
	if directory.has("group", "/Apps/DNS/Renamed", "") || directory.has("role", "FormerManagers", "") {
		t.Errorf("values reported at sign-ins stand next to the directory that was read: %+v", directory.Entries)
	}

	// The branches /Apps/Wiki and /Departments are not opened at all.
	before := f.provider.DirectoryRequests()
	f.directory(t, true)
	if requests := f.provider.DirectoryRequests() - before; requests > 9 {
		t.Errorf("%d requests for a directory with nine groups - branches outside the root are read", requests)
	}

	// Without an explicit request the last reading is used.
	before = f.provider.DirectoryRequests()
	f.directory(t, false)
	if f.provider.DirectoryRequests() != before {
		t.Error("a fresh reading was not reused")
	}
}

// Without a service account or without rights, what was reported at sign-ins
// stays. Sign-in itself never depends on the directory.
func TestSSODirectoryFallsBackToWhatSignInsReported(t *testing.T) {
	f := newSSOFixture(t)
	f.saveConfig(t, map[string]any{"directory_enabled": true})
	f.provider.EditDirectory(func(d *ssotest.Directory) { d.ServiceAccount = false })
	f.linkedGroup(t, "Role Administrators", true, true, link("client_role", "SystemAdministrator"))

	person := bruno([]string{"default-roles-test", "Managers"}, []string{"SystemAdministrator"})
	person.Groups = []string{editorPath + "/External", "/Departments/Chess"}
	f.provider.SetCurrent(person)
	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")
	if status, _ := f.me(t, b); status != http.StatusOK {
		t.Fatalf("the sign-in fails because the directory is not readable: %d", status)
	}

	directory := f.directory(t, true)
	if directory.Status.Error == "" || directory.Status.Groups.Read {
		t.Fatalf("a service account that is not enabled must be reported: %+v", directory.Status)
	}
	if !directory.has("group", editorPath+"/External", sso.SourceSeen) ||
		!directory.has("role", "Managers", sso.SourceSeen) ||
		!directory.has("client_role", "SystemAdministrator", sso.SourceSeen) {
		t.Errorf("values reported at sign-in are missing: %+v", directory.Entries)
	}
	if directory.has("group", "/Departments/Chess", "") {
		t.Error("a path outside the root was remembered")
	}
}

// Each kind is read on its own. A missing right does not hide the others and
// is named.
func TestSSODirectoryReportsEachMissingRightOnItsOwn(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.EditDirectory(func(d *ssotest.Directory) {
		fullDirectory(d)
		d.Rights = map[string]bool{"view-realm": true}
	})
	f.saveConfig(t, map[string]any{"directory_enabled": true})

	// Somebody brings a group at sign-in. It must stay selectable although
	// the service account sees no groups.
	f.provider.SetCurrent(anna())
	f.signIn(t, &browser{}, "/api/v1/auth/sso/start")

	directory := f.directory(t, true)
	if !directory.Status.Roles.Read || directory.Status.Roles.Count != 2 {
		t.Errorf("roles must be readable: %+v", directory.Status.Roles)
	}
	if !directory.has("group", adminPath, sso.SourceSeen) {
		t.Errorf("the group reported at sign-in is missing: %+v", directory.Entries)
	}
	// Without the right to groups Keycloak returns an empty list, not an
	// error. That must not count as "there are no groups".
	if directory.Status.Groups.Read || !strings.Contains(directory.Status.Groups.Error, "read permission for groups") {
		t.Errorf("groups without permission: %+v", directory.Status.Groups)
	}
	if directory.Status.ClientRoles.Read || !strings.Contains(directory.Status.ClientRoles.Error, "read permission for its own client") {
		t.Errorf("the missing permission for client roles must be named: %+v", directory.Status.ClientRoles)
	}
}

func TestSSODirectoryIsOnlyReadWhenSwitchedOn(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.EditDirectory(fullDirectory)

	directory := f.directory(t, true)
	if directory.Status.Enabled || len(directory.Entries) != 0 {
		t.Errorf("read without being switched on: %+v", directory)
	}
	if f.provider.DirectoryRequests() != 0 {
		t.Error("the administration interface was addressed without being switched on")
	}
}

// --- Following changes --------------------------------------------------------

// What remembering the identifier is about: a group is renamed at the
// provider, and its members still get in - with the same rights.
func TestSSOAssignmentFollowsARenameAtTheProvider(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.EditDirectory(fullDirectory)
	f.saveConfig(t, map[string]any{"directory_enabled": true})

	var mu sync.Mutex
	var changes []sso.LinkChange
	f.sso.OnLinkChanged = func(_ context.Context, change sso.LinkChange) {
		mu.Lock()
		changes = append(changes, change)
		mu.Unlock()
	}

	// The fixture's assignments were created as text. The first reading gives
	// them the provider's identifier.
	f.directory(t, true)
	links, _ := f.users.ExternalLinks(context.Background())
	var adminLink users.ExternalLink
	for _, entry := range links {
		if entry.Value == adminPath {
			adminLink = entry
		}
	}
	if adminLink.ExternalID != "g-admins" {
		t.Fatalf("the assignment did not take over the identifier: %+v", adminLink)
	}

	f.provider.SetCurrent(anna())
	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")

	// Rename at the provider: same group, new path. Anna reports the new one
	// from now on.
	const renamed = "/Apps/DNS/SystemAdministrators"
	f.provider.EditDirectory(func(d *ssotest.Directory) {
		for _, group := range d.Groups {
			if group.ID == "g-admins" {
				group.Path = renamed
			}
		}
	})
	f.provider.Update("sub-anna", func(p *ssotest.Person) { p.Groups = []string{renamed} })

	// Running session: stays and keeps its rights.
	f.due(t)
	f.sso.RecheckNow(context.Background())
	if status, me := f.me(t, b); status != http.StatusOK || !me.SystemAdmin {
		t.Fatalf("after the rename: %d %+v", status, me)
	}
	// So does a new sign-in.
	again := &browser{}
	f.signIn(t, again, "/api/v1/auth/sso/start")
	if status, me := f.me(t, again); status != http.StatusOK || !me.SystemAdmin {
		t.Fatalf("new sign-in after the rename: %d %+v", status, me)
	}

	stored, _ := f.users.GroupExternalLinks(context.Background(), adminLink.GroupID)
	if len(stored) != 1 || stored[0].Value != renamed || stored[0].ExternalID != "g-admins" || stored[0].Missing {
		t.Fatalf("the assignment was not updated: %+v", stored)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(changes) != 1 || changes[0].Previous != adminPath || changes[0].Current != renamed {
		t.Errorf("the rename was not reported even once: %+v", changes)
	}
}

// Roles are followed the same way.
func TestSSOAssignmentFollowsARenamedRole(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.EditDirectory(fullDirectory)
	f.saveConfig(t, map[string]any{"directory_enabled": true})
	groupID := f.linkedGroup(t, "Role Administrators", true, true,
		map[string]any{"kind": "client_role", "value": "SystemAdministrator", "external_id": "c-admin"})

	f.provider.EditDirectory(func(d *ssotest.Directory) { d.ClientRoles[0].Name = "Administrator" })
	f.provider.SetCurrent(bruno(nil, []string{"Administrator"}))

	b := &browser{}
	f.signIn(t, b, "/api/v1/auth/sso/start")
	if status, me := f.me(t, b); status != http.StatusOK || !me.SystemAdmin {
		t.Fatalf("after the rename of the role: %d %+v", status, me)
	}
	if links := f.linksOf(t, groupID); len(links) != 1 || links[0].Value != "Administrator" {
		t.Errorf("the assignment carries the old role name: %+v", links)
	}
}

// A group deleted at the provider is marked - not removed. One moved out of
// the root is followed and is not "gone".
func TestSSOAssignmentIsMarkedWhenItsCounterpartIsGone(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.EditDirectory(fullDirectory)
	f.saveConfig(t, map[string]any{"directory_enabled": true})
	f.directory(t, true)

	f.provider.EditDirectory(func(d *ssotest.Directory) {
		kept := d.Groups[:0]
		for _, group := range d.Groups {
			switch group.ID {
			case "g-admins":
				continue // deleted
			case "g-editors":
				group.Path = "/Apps/Wiki/Editors" // moved out of /Apps/DNS
			case "g-external":
				group.Path = "/Apps/Wiki/Editors/External"
			}
			kept = append(kept, group)
		}
		d.Groups = kept
	})
	f.directory(t, true)

	links, _ := f.users.ExternalLinks(context.Background())
	state := map[string]users.ExternalLink{}
	for _, entry := range links {
		state[entry.ExternalID] = entry
	}
	if gone := state["g-admins"]; !gone.Missing || gone.Value != adminPath {
		t.Errorf("the deleted group: %+v", gone)
	}
	if moved := state["g-editors"]; moved.Missing || moved.Value != "/Apps/Wiki/Editors" {
		t.Errorf("the moved group: %+v", moved)
	}

	// When the group reappears, the mark disappears.
	f.provider.EditDirectory(func(d *ssotest.Directory) {
		d.Groups = append(d.Groups, &ssotest.DirGroup{ID: "g-admins", Path: adminPath})
	})
	f.directory(t, true)
	links, _ = f.users.ExternalLinks(context.Background())
	for _, entry := range links {
		if entry.ExternalID == "g-admins" && entry.Missing {
			t.Error("the mark stayed although the group is back")
		}
	}
}

// When a group is deleted at the provider and recreated under the same path,
// it has a new identifier. The assignment means the path the administrator
// chose and takes over the new identifier.
func TestSSOAssignmentAdoptsTheIdentifierOfARecreatedGroup(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.EditDirectory(fullDirectory)
	f.saveConfig(t, map[string]any{"directory_enabled": true})
	f.directory(t, true)

	f.provider.EditDirectory(func(d *ssotest.Directory) {
		for _, group := range d.Groups {
			if group.ID == "g-admins" {
				group.ID = "g-admins-recreated"
			}
		}
		d.ClientRoles[0].ID = "c-admin-recreated"
	})
	groupID := f.linkedGroup(t, "Role Administrators", true, true,
		map[string]any{"kind": "client_role", "value": "SystemAdministrator", "external_id": "c-admin"})
	f.directory(t, true)

	links, _ := f.users.ExternalLinks(context.Background())
	for _, entry := range links {
		switch {
		case entry.Value == adminPath && (entry.ExternalID != "g-admins-recreated" || entry.Missing):
			t.Errorf("the newly created group: %+v", entry)
		case entry.GroupID == groupID && (entry.ExternalID != "c-admin-recreated" || entry.Missing):
			t.Errorf("the newly created role: %+v", entry)
		}
	}
}

// An unreadable directory says nothing about what exists. Then nothing is
// marked and nothing renamed.
func TestSSOUnreadableDirectoryChangesNoAssignment(t *testing.T) {
	f := newSSOFixture(t)
	f.provider.EditDirectory(fullDirectory)
	f.saveConfig(t, map[string]any{"directory_enabled": true})
	f.linkedGroup(t, "By Roles", false, true,
		map[string]any{"kind": "role", "value": "Managers", "external_id": "r-board"},
		map[string]any{"kind": "client_role", "value": "ZoneEditors", "external_id": "c-editor"})
	f.directory(t, true)

	// The rights are gone, and what the service account no longer sees would
	// look deleted.
	f.provider.EditDirectory(func(d *ssotest.Directory) {
		d.Rights = map[string]bool{}
		d.Groups, d.Roles, d.ClientRoles = nil, nil, nil
	})
	f.directory(t, true)

	links, _ := f.users.ExternalLinks(context.Background())
	for _, entry := range links {
		if entry.Missing || entry.ExternalID == "" {
			t.Errorf("an assignment was changed because of a refused reading: %+v", entry)
		}
	}
}
