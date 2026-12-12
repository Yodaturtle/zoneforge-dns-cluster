package sso

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"zoneforge/internal/i18n"
	"zoneforge/internal/users"
)

// The Keycloak profile's directory: the administration interface of the
// realm, read with the service account of the client.
//
// What the service account needs is the right to read - never to manage:
// groups, the realm's roles if those are to be assigned, and this one client
// for its own roles. Whatever is missing is reported and left out; the rest
// keeps working.

// Keys of the messages for a kind of entry the service account may not read.
const (
	keycloakGroupsMissing      = "sso.directory.keycloak_missing_groups"
	keycloakRolesMissing       = "sso.directory.keycloak_missing_realm_roles"
	keycloakClientRolesMissing = "sso.directory.keycloak_missing_client"
)

type keycloakDirectory struct {
	client *directoryClient
	log    *slog.Logger
	// internalIDs maps a client id to the identifier Keycloak uses for it.
	internalIDs map[string]string
}

type keycloakUser struct {
	ID            string `json:"id"`
	Username      string `json:"username"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"emailVerified"`
	FirstName     string `json:"firstName"`
	LastName      string `json:"lastName"`
	Enabled       bool   `json:"enabled"`
}

func (u keycloakUser) person() DirectoryPerson {
	return DirectoryPerson{
		Subject: u.ID, Username: u.Username, Email: u.Email, EmailVerified: u.EmailVerified,
		DisplayName: strings.TrimSpace(u.FirstName + " " + u.LastName), Enabled: u.Enabled,
	}
}

func (k *keycloakDirectory) catalog(ctx context.Context, cfg Config, snapshot *directorySnapshot) {
	groups, err := k.fetchGroups(ctx, cfg.GroupsBase)
	snapshot.status.Groups = kindStatus(ctx, len(groups), err, keycloakGroupsMissing)
	if err == nil && len(groups) == 0 {
		// Keycloak answers a service account that may not see groups with an
		// empty list, not with a refusal. An empty list therefore proves
		// nothing; treating it as "no groups exist" would hide what sign-ins
		// have reported and mark every assignment as gone.
		snapshot.status.Groups = DirectoryKindStatus{Error: i18n.TC(ctx, "sso.directory.no_groups_visible", i18n.P{"reason": i18n.TC(ctx, keycloakGroupsMissing)})}
	}
	snapshot.entries = append(snapshot.entries, groups...)

	roles, err := fetchRoles(ctx, k.client, "/roles", users.LinkRole)
	snapshot.status.Roles = kindStatus(ctx, len(roles), err, keycloakRolesMissing)
	snapshot.entries = append(snapshot.entries, roles...)

	clientRoles, err := k.fetchClientRoles(ctx, cfg.ClientID)
	snapshot.status.ClientRoles = kindStatus(ctx, len(clientRoles), err, keycloakClientRolesMissing)
	snapshot.entries = append(snapshot.entries, clientRoles...)
}

// fetchGroups walks the group tree. With a stem configured only the branches
// on the way to the stem and below it are opened; a large directory then costs
// a handful of requests instead of one per group.
func (k *keycloakDirectory) fetchGroups(ctx context.Context, stem string) ([]DirectoryEntry, error) {
	result := []DirectoryEntry{}

	var visit func(group directoryGroup, depth int) error
	visit = func(group directoryGroup, depth int) error {
		path := users.NormalizeGroupPath(group.Path)
		if path == "" || group.ID == "" {
			return nil
		}
		below := users.GroupPathWithin(path, stem)
		if !below && !users.GroupPathWithin(stem, path) {
			return nil
		}
		if below && len(result) < directoryMaxItems {
			result = append(result, DirectoryEntry{
				Kind: users.LinkGroup, Value: path, ID: group.ID, Source: SourceDirectory,
			})
		}
		if depth >= directoryMaxDepth {
			return nil
		}

		// Older versions deliver the whole tree at once, newer ones only say
		// that there is something below.
		if len(group.SubGroups) > 0 {
			for _, child := range group.SubGroups {
				if err := visit(child, depth+1); err != nil {
					return err
				}
			}
			return nil
		}
		if group.SubGroupCount == 0 {
			return nil
		}
		return pages(ctx, k.client, "/groups/"+url.PathEscape(group.ID)+"/children", nil,
			func(child directoryGroup) bool {
				if err := visit(child, depth+1); err != nil {
					k.log.Debug("reading a group branch failed",
						slog.String("path", path), slog.String("error", err.Error()))
				}
				return len(result) < directoryMaxItems
			})
	}

	var visitErr error
	err := pages(ctx, k.client, "/groups", url.Values{"briefRepresentation": {"true"}}, func(group directoryGroup) bool {
		if visitErr = visit(group, 0); visitErr != nil {
			return false
		}
		return len(result) < directoryMaxItems
	})
	if err == nil {
		err = visitErr
	}
	return result, err
}

func fetchRoles(ctx context.Context, client *directoryClient, path, kind string) ([]DirectoryEntry, error) {
	result := []DirectoryEntry{}
	err := pages(ctx, client, path, nil, func(role directoryRole) bool {
		if name := strings.TrimSpace(role.Name); name != "" && role.ID != "" {
			result = append(result, DirectoryEntry{Kind: kind, Value: name, ID: role.ID, Source: SourceDirectory})
		}
		return len(result) < directoryMaxItems
	})
	return result, err
}

// internalID finds the identifier Keycloak uses for a client. Only this
// instance's own client is ever asked for.
func (k *keycloakDirectory) internalID(ctx context.Context, clientID string) (string, error) {
	if id, ok := k.internalIDs[clientID]; ok {
		return id, nil
	}
	var found []struct {
		ID       string `json:"id"`
		ClientID string `json:"clientId"`
	}
	if err := k.client.get(ctx, "/clients", url.Values{"clientId": {clientID}}, &found); err != nil {
		return "", err
	}
	for _, candidate := range found {
		if candidate.ClientID == clientID && candidate.ID != "" {
			k.internalIDs[clientID] = candidate.ID
			return candidate.ID, nil
		}
	}
	// A service account that may not see the client gets an empty list rather
	// than a refusal; either way the client's roles are not readable.
	return "", &statusError{code: http.StatusForbidden}
}

func (k *keycloakDirectory) fetchClientRoles(ctx context.Context, clientID string) ([]DirectoryEntry, error) {
	id, err := k.internalID(ctx, clientID)
	if err != nil {
		return nil, err
	}
	return fetchRoles(ctx, k.client, "/clients/"+url.PathEscape(id)+"/roles", users.LinkClientRole)
}

func (k *keycloakDirectory) lookupGroup(ctx context.Context, id string) (entry DirectoryEntry, exists, answered bool) {
	var group directoryGroup
	err := k.client.get(ctx, "/groups/"+url.PathEscape(id), nil, &group)
	if err == nil {
		if path := users.NormalizeGroupPath(group.Path); path != "" {
			return DirectoryEntry{Kind: users.LinkGroup, Value: path, ID: id, Source: SourceDirectory}, true, true
		}
		return DirectoryEntry{}, false, false
	}
	var status *statusError
	if errors.As(err, &status) && status.code == http.StatusNotFound {
		return DirectoryEntry{}, false, true
	}
	return DirectoryEntry{}, false, false
}

func (k *keycloakDirectory) personExists(ctx context.Context, subject string) (exists, answered bool) {
	var user keycloakUser
	err := k.client.get(ctx, "/users/"+url.PathEscape(subject), nil, &user)
	if err == nil {
		return true, true
	}
	var status *statusError
	if errors.As(err, &status) && status.code == http.StatusNotFound {
		return false, true
	}
	return false, false
}

// members lists who holds a group or role. People who hold a role through a
// group are found through that group, including the groups below it. Roles
// that are held only as part of a composite role are not resolved: the
// administration interface does not report them, and a person missed here is
// simply created at their first sign-in.
func (k *keycloakDirectory) members(ctx context.Context, cfg Config, link users.ExternalLink) ([]DirectoryPerson, error) {
	collected := map[string]DirectoryPerson{}
	add := func(user keycloakUser) bool {
		if user.ID != "" {
			collected[user.ID] = user.person()
		}
		return len(collected) < directoryMaxItems
	}

	var groupMembers func(id string, below bool, depth int) error
	groupMembers = func(id string, below bool, depth int) error {
		if err := pages(ctx, k.client, "/groups/"+url.PathEscape(id)+"/members",
			url.Values{"briefRepresentation": {"true"}}, add); err != nil {
			return err
		}
		if !below || depth >= directoryMaxDepth {
			return nil
		}
		var children []directoryGroup
		if err := pages(ctx, k.client, "/groups/"+url.PathEscape(id)+"/children", nil,
			func(child directoryGroup) bool { children = append(children, child); return true }); err != nil {
			return err
		}
		for _, child := range children {
			if err := groupMembers(child.ID, true, depth+1); err != nil {
				return err
			}
		}
		return nil
	}

	roleMembers := func(base string) error {
		if err := pages(ctx, k.client, base+"/users", nil, add); err != nil {
			return err
		}
		var groups []directoryGroup
		if err := pages(ctx, k.client, base+"/groups", nil,
			func(group directoryGroup) bool { groups = append(groups, group); return true }); err != nil {
			return err
		}
		for _, group := range groups {
			if err := groupMembers(group.ID, true, 0); err != nil {
				return err
			}
		}
		return nil
	}

	var err error
	switch link.Kind {
	case users.LinkGroup:
		if link.ExternalID == "" {
			return nil, errors.New("the assignment is not tied to an entry of the directory")
		}
		err = groupMembers(link.ExternalID, link.IncludeChildren, 0)
	case users.LinkRole:
		err = roleMembers("/roles/" + url.PathEscape(link.Value))
	case users.LinkClientRole:
		var id string
		if id, err = k.internalID(ctx, cfg.ClientID); err == nil {
			err = roleMembers("/clients/" + url.PathEscape(id) + "/roles/" + url.PathEscape(link.Value))
		}
	}
	if err != nil {
		return nil, err
	}

	result := make([]DirectoryPerson, 0, len(collected))
	for _, person := range collected {
		result = append(result, person)
	}
	return result, nil
}
