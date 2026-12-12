package users

import (
	"context"
	"errors"
	"testing"
)

func TestGroupPathComparison(t *testing.T) {
	for raw, want := range map[string]string{
		"/Apps/DNS/Admins":   "/Apps/DNS/Admins",
		"Apps/DNS/Admins/":   "/Apps/DNS/Admins",
		"  //Apps//DNS/ ":    "/Apps/DNS",
		"":                   "",
		"/":                  "",
		"/Departments/Chess": "/Departments/Chess",
	} {
		if got := NormalizeGroupPath(raw); got != want {
			t.Errorf("NormalizeGroupPath(%q) = %q, want %q", raw, got, want)
		}
	}

	within := []struct {
		path, base string
		want       bool
	}{
		{"/Apps/DNS/Admins", "/Apps/DNS", true},
		{"/Apps/DNS", "/Apps/DNS", true},
		{"/apps/dns/admins", "/Apps/DNS", true},
		// A longer name is not a child.
		{"/Apps/DNS-Test/Admins", "/Apps/DNS", false},
		{"/Apps", "/Apps/DNS", false},
		{"/Anything", "", true},
	}
	for _, tc := range within {
		if got := GroupPathWithin(tc.path, tc.base); got != tc.want {
			t.Errorf("GroupPathWithin(%q, %q) = %v, want %v", tc.path, tc.base, got, tc.want)
		}
	}
}

func TestMatchExternalLinksByGroupPath(t *testing.T) {
	links := []ExternalLink{
		{GroupID: "exact", Kind: LinkGroup, Value: "/Apps/DNS/Admins"},
		{GroupID: "tree", Kind: LinkGroup, Value: "/Apps/DNS/Editors", IncludeChildren: true},
	}
	ids := func(reported ...string) []string {
		return MatchExternalLinks(links, ExternalMembership{
			Groups: reported, UseGroups: true, UseRoles: true,
		})
	}

	if got := ids("apps/dns/admins"); len(got) != 1 || got[0] != "exact" {
		t.Errorf("spelling without leading slash and in lower case must match: %v", got)
	}
	if got := ids("/Apps/DNS/Admins/Trainees"); len(got) != 0 {
		t.Errorf("a child must not match a group without that option: %v", got)
	}
	if got := ids("/Apps/DNS/Editors/External/Agency"); len(got) != 1 || got[0] != "tree" {
		t.Errorf("a grandchild must match a group that includes children: %v", got)
	}
	if got := ids("/Apps/DNS/Editors-Old"); len(got) != 0 {
		t.Errorf("a similar name must not match: %v", got)
	}
}

// A group can follow several things; one match is enough, and the group
// still appears only once.
func TestMatchExternalLinksAcrossGroupsAndRoles(t *testing.T) {
	links := []ExternalLink{
		{GroupID: "admins", Kind: LinkGroup, Value: "/Apps/DNS/Admins"},
		{GroupID: "admins", Kind: LinkClientRole, Value: "SystemAdministrator"},
		{GroupID: "admins", Kind: LinkRole, Value: "Managers"},
		{GroupID: "editors", Kind: LinkRole, Value: "dns-editor"},
	}
	match := func(reported ExternalMembership) []string {
		return MatchExternalLinks(links, reported)
	}
	both := func(reported ExternalMembership) ExternalMembership {
		reported.UseGroups, reported.UseRoles = true, true
		return reported
	}

	if got := match(both(ExternalMembership{ClientRoles: []string{"SystemAdministrator"}})); len(got) != 1 || got[0] != "admins" {
		t.Errorf("a client role alone must be enough: %v", got)
	}
	if got := match(both(ExternalMembership{
		Groups: []string{"/Apps/DNS/Admins"}, Roles: []string{"Managers", "dns-editor"},
		ClientRoles: []string{"SystemAdministrator"},
	})); len(got) != 2 || got[0] != "admins" || got[1] != "editors" {
		t.Errorf("several matches of the same group must not return it twice: %v", got)
	}

	// A role of the person is not a role of the client and vice versa, even
	// when both have the same name.
	if got := match(both(ExternalMembership{Roles: []string{"SystemAdministrator"}})); len(got) != 0 {
		t.Errorf("a role of another kind with the same name matched: %v", got)
	}
	if got := match(both(ExternalMembership{ClientRoles: []string{"Managers"}})); len(got) != 0 {
		t.Errorf("a client role with the same name matched a role: %v", got)
	}

	// Role names apply as the provider writes them.
	if got := match(both(ExternalMembership{Roles: []string{"managers"}})); len(got) != 0 {
		t.Errorf("a role in different letter case matched: %v", got)
	}
}

// Evaluation can switch off group paths or roles as a whole without deleting
// the assignments.
func TestMatchExternalLinksRespectsTheSources(t *testing.T) {
	links := []ExternalLink{
		{GroupID: "by-group", Kind: LinkGroup, Value: "/Apps/DNS/Admins"},
		{GroupID: "by-role", Kind: LinkRole, Value: "Managers"},
		{GroupID: "by-client-role", Kind: LinkClientRole, Value: "SystemAdministrator"},
	}
	reported := ExternalMembership{
		Groups: []string{"/Apps/DNS/Admins"}, Roles: []string{"Managers"},
		ClientRoles: []string{"SystemAdministrator"},
	}

	reported.UseGroups, reported.UseRoles = true, false
	if got := MatchExternalLinks(links, reported); len(got) != 1 || got[0] != "by-group" {
		t.Errorf("groups only: %v", got)
	}
	reported.UseGroups, reported.UseRoles = false, true
	if got := MatchExternalLinks(links, reported); len(got) != 2 || got[0] != "by-role" || got[1] != "by-client-role" {
		t.Errorf("roles only: %v", got)
	}
	reported.UseGroups, reported.UseRoles = true, true
	if got := MatchExternalLinks(links, reported); len(got) != 3 {
		t.Errorf("groups and roles: %v", got)
	}
}

func TestNormalizeExternalLink(t *testing.T) {
	link, err := NormalizeExternalLink(context.Background(), ExternalLink{Kind: LinkGroup, Value: " Apps/DNS/Admins/ ", IncludeChildren: true})
	if err != nil || link.Value != "/Apps/DNS/Admins" || !link.IncludeChildren {
		t.Errorf("group path not normalised: %+v %v", link, err)
	}
	link, err = NormalizeExternalLink(context.Background(), ExternalLink{Kind: LinkRole, Value: "  Managers ", IncludeChildren: true})
	if err != nil || link.Value != "Managers" || link.IncludeChildren {
		t.Errorf("role not normalised, or subgroups on a role: %+v %v", link, err)
	}
	for _, bad := range []ExternalLink{
		{Kind: LinkGroup, Value: " / "}, {Kind: LinkRole, Value: ""},
		{Kind: "user", Value: "anna"}, {Kind: "", Value: "/Apps"},
	} {
		if _, err := NormalizeExternalLink(context.Background(), bad); !errors.Is(err, ErrExternalLinkInvalid) {
			t.Errorf("%+v was accepted: %v", bad, err)
		}
	}
}

func TestExternalUsername(t *testing.T) {
	for _, tc := range []struct{ preferred, email, want string }{
		{"anna.admin", "", "anna.admin"},
		{"Dummy Größe", "", "Dummy_Größe"},
		{"", "max@example.org", "max@example.org"},
		{"a", "", "a_"},
		{"evil/../name", "", "evil_.._name"},
	} {
		got := ExternalUsername(tc.preferred, tc.email, "subject")
		if got != tc.want {
			t.Errorf("ExternalUsername(%q, %q) = %q, want %q", tc.preferred, tc.email, got, tc.want)
		}
		if err := ValidateUsername(got); err != nil {
			t.Errorf("%q is not a valid username: %v", got, err)
		}
	}
}

func TestExternalAccountLifecycle(t *testing.T) {
	store, _, admin := adminTestStore(t)
	ctx := context.Background()
	if err := store.SetUserScope(ctx, admin.ID, true, true); err != nil {
		t.Fatalf("making the test account an administrator: %v", err)
	}

	identity := ExternalIdentity{
		Issuer: "https://idp.example.org", Subject: "sub-1",
		Username: "anna", DisplayName: "Anna", Email: "anna@example.org",
	}
	created, err := store.CreateExternal(ctx, identity)
	if err != nil {
		t.Fatalf("creating: %v", err)
	}
	if !created.External() || created.PasswordHash != "" || created.SystemAdmin {
		t.Fatalf("a provider account starts without password and without rights: %+v", created)
	}
	if VerifyPassword(created.PasswordHash, "") {
		t.Fatal("an account without password must not accept the empty password")
	}

	// The same person a second time is the same account, not a second one.
	if _, err := store.CreateExternal(ctx, identity); !errors.Is(err, ErrExternalConflict) {
		t.Fatalf("expected a conflict, got %v", err)
	}
	found, err := store.ByExternalIdentity(ctx, identity.Issuer, identity.Subject)
	if err != nil || found.ID != created.ID {
		t.Fatalf("lookup by provider identity failed: %v", err)
	}
	if _, err := store.ByExternalIdentity(ctx, "https://other.example.org", identity.Subject); !errors.Is(err, ErrNotFound) {
		t.Fatal("the same subject at another issuer is another person")
	}

	group, err := store.CreateGroup(ctx, "Linked", "")
	if err != nil {
		t.Fatal(err)
	}
	stored, err := store.SetGroupExternalLinks(ctx, group.ID, []ExternalLink{
		{Kind: LinkGroup, Value: "Apps/DNS/Admins", IncludeChildren: true, ExternalID: "kc-group-1"},
		{Kind: LinkGroup, Value: "/apps/dns/admins"},
		{Kind: LinkClientRole, Value: "SystemAdministrator"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 2 || stored[0].Value != "/Apps/DNS/Admins" {
		t.Fatalf("the same path in different spelling must coincide: %+v", stored)
	}

	// Saving the same assignment without an identifier keeps what was known.
	if _, err := store.UpdateExternalLink(ctx, ExternalLinkUpdate{
		ID: stored[0].ID, Value: stored[0].Value, ExternalID: "kc-group-1", Missing: true,
	}); err != nil {
		t.Fatal(err)
	}
	again, err := store.SetGroupExternalLinks(ctx, group.ID, []ExternalLink{
		{Kind: LinkGroup, Value: "/Apps/DNS/Admins", IncludeChildren: true},
		{Kind: LinkClientRole, Value: "SystemAdministrator"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if again[0].ID != stored[0].ID || again[0].ExternalID != "kc-group-1" || !again[0].Missing {
		t.Fatalf("identifier or mark of an unchanged assignment was lost: %+v", again[0])
	}

	// Two groups may follow the same thing: whoever holds it belongs to both.
	other, _ := store.CreateGroup(ctx, "Other", "")
	if _, err := store.SetGroupExternalLinks(ctx, other.ID, []ExternalLink{
		{Kind: LinkGroup, Value: "/apps/dns/admins"},
	}); err != nil {
		t.Fatalf("a second group at the same path was rejected: %v", err)
	}
	if _, err := store.SetGroupExternalLinks(ctx, other.ID, []ExternalLink{{Kind: "user", Value: "anna"}}); !errors.Is(err, ErrExternalLinkInvalid) {
		t.Fatalf("an unknown kind was accepted: %v", err)
	}
	if links, _ := store.GroupExternalLinks(ctx, other.ID); len(links) != 1 {
		t.Fatalf("a rejected change altered the previous assignments: %+v", links)
	}
	if _, err := store.SetGroupExternalLinks(ctx, other.ID, nil); err != nil {
		t.Fatal(err)
	}
	if follows, _ := store.GroupFollowsProvider(ctx, other.ID); follows {
		t.Fatal("a group without assignment still counts as centrally managed")
	}
	manual, _ := store.CreateGroup(ctx, "Manual", "")
	if err := store.AddToGroup(ctx, manual.ID, created.ID); err != nil {
		t.Fatal(err)
	}

	added, _, err := store.ReplaceExternalMemberships(ctx, created.ID, []string{group.ID})
	if err != nil || len(added) != 1 {
		t.Fatalf("adding provider membership: %v %v", added, err)
	}
	_, removed, err := store.ReplaceExternalMemberships(ctx, created.ID, nil)
	if err != nil || len(removed) != 1 {
		t.Fatalf("removing provider membership: %v %v", removed, err)
	}
	groups, _ := store.ListGroups(ctx)
	for _, g := range groups {
		if g.ID == manual.ID && len(g.MemberIDs) != 1 {
			t.Fatal("a membership given by hand was removed by the provider sync")
		}
	}

	// A profile sync must not take somebody else's username.
	if _, kept, err := store.SyncExternalProfile(ctx, created, ExternalIdentity{
		Username: admin.Username, DisplayName: "Anna Renamed", Email: "new@example.org",
	}); err != nil || !kept {
		t.Fatalf("a taken username must be skipped, not fail: kept=%v err=%v", kept, err)
	}
	synced, _ := store.ByID(ctx, created.ID)
	if synced.Username != "anna" || synced.DisplayName != "Anna Renamed" || synced.Email != "new@example.org" {
		t.Fatalf("profile sync result is wrong: %+v", synced)
	}

	if err := store.UnlinkExternal(ctx, created.ID); err != nil {
		t.Fatalf("unlinking: %v", err)
	}
	local, _ := store.ByID(ctx, created.ID)
	if local.External() || local.ExternalSubject != "" {
		t.Fatal("unlinking must turn the account into a local one")
	}
}

func TestLocalAdministratorAvailable(t *testing.T) {
	store, database, admin := adminTestStore(t)
	ctx := context.Background()

	if ok, _ := store.LocalAdministratorAvailable(ctx); ok {
		t.Fatal("an account without administrator rights does not count")
	}
	if err := store.SetUserScope(ctx, admin.ID, true, false); err != nil {
		t.Fatal(err)
	}
	if ok, _ := store.LocalAdministratorAvailable(ctx); !ok {
		t.Fatal("a local administrator with a password must count")
	}
	// Handed over to the provider, the account no longer helps in an outage.
	if _, err := database.ExecContext(ctx,
		"UPDATE users SET auth_source = 'sso', external_issuer = 'i', external_subject = 's' WHERE id = ?", admin.ID); err != nil {
		t.Fatal(err)
	}
	if ok, _ := store.LocalAdministratorAvailable(ctx); ok {
		t.Fatal("an administrator owned by the provider is not a local way in")
	}
}
