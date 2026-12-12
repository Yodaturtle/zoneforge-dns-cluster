package sso

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"zoneforge/internal/users"
)

// The Entra profile: what differs from plain OpenID Connect.
//
// Entra reports groups by their object id, so an assignment is tied to an
// identifier from the start and a rename cannot break it. Roles are the roles
// of the application ("app roles"), reported by their value. The directory is
// Microsoft Graph, read with the application's own permissions.
//
// Someone who belongs to more groups than fit into a token gets no group list
// at all, only a note that there are too many. The list then has to be fetched
// from Graph, which needs the directory to be switched on.

const graphDefault = "https://graph.microsoft.com/v1.0"

func (s *Service) graph() string {
	if s.graphBase != "" {
		return strings.TrimRight(s.graphBase, "/")
	}
	return graphDefault
}

const (
	entraGroupsMissing = "sso.directory.entra_missing_group_read"
	entraRolesMissing  = "sso.directory.entra_missing_application_read"
)

type entraDirectory struct {
	client *directoryClient
	log    *slog.Logger
	// principal is the object id of the application's service principal.
	principal string
}

type graphList[T any] struct {
	Value []T    `json:"value"`
	Next  string `json:"@odata.nextLink"`
}

type graphUser struct {
	ID             string `json:"id"`
	DisplayName    string `json:"displayName"`
	Mail           string `json:"mail"`
	UPN            string `json:"userPrincipalName"`
	AccountEnabled *bool  `json:"accountEnabled"`
}

func (u graphUser) person() DirectoryPerson {
	enabled := u.AccountEnabled == nil || *u.AccountEnabled
	return DirectoryPerson{
		Subject: u.ID, Username: u.UPN, DisplayName: u.DisplayName,
		// An account of the tenant counts as vouched for.
		Email: u.Mail, EmailVerified: u.Mail != "", Enabled: enabled,
	}
}

// graphPages follows a list through its continuation links. A continuation
// link is an absolute address; it is only followed while it stays on Graph.
func graphPages[T any](ctx context.Context, c *directoryClient, path string, query url.Values, each func(T) bool) error {
	target := path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	for count := 0; target != "" && count < directoryMaxItems; {
		var page graphList[T]
		if err := c.get(ctx, target, nil, &page); err != nil {
			return err
		}
		for _, item := range page.Value {
			count++
			if !each(item) {
				return nil
			}
		}
		if page.Next == "" || !strings.HasPrefix(page.Next, c.base) {
			return nil
		}
		target = strings.TrimPrefix(page.Next, c.base)
	}
	return nil
}

func (e *entraDirectory) catalog(ctx context.Context, cfg Config, snapshot *directorySnapshot) {
	groups := []DirectoryEntry{}
	err := graphPages(ctx, e.client, "/groups", url.Values{"$select": {"id,displayName"}, "$top": {"999"}},
		func(group struct {
			ID          string `json:"id"`
			DisplayName string `json:"displayName"`
		}) bool {
			if group.ID != "" {
				name := strings.TrimSpace(group.DisplayName)
				if name == "" {
					name = group.ID
				}
				groups = append(groups, DirectoryEntry{Kind: users.LinkGroup, Value: name, ID: group.ID, Source: SourceDirectory})
			}
			return len(groups) < directoryMaxItems
		})
	snapshot.status.Groups = kindStatus(ctx, len(groups), err, entraGroupsMissing)
	snapshot.entries = append(snapshot.entries, groups...)

	// Entra knows no roles beside those of the application.
	snapshot.status.Roles = DirectoryKindStatus{Read: true}

	roles, err := e.appRoles(ctx, cfg.ClientID)
	snapshot.status.ClientRoles = kindStatus(ctx, len(roles), err, entraRolesMissing)
	snapshot.entries = append(snapshot.entries, roles...)
}

type graphPrincipal struct {
	ID       string `json:"id"`
	AppRoles []struct {
		ID        string `json:"id"`
		Value     string `json:"value"`
		IsEnabled bool   `json:"isEnabled"`
	} `json:"appRoles"`
}

func (e *entraDirectory) servicePrincipal(ctx context.Context, clientID string) (graphPrincipal, error) {
	var principal graphPrincipal
	err := e.client.get(ctx, "/servicePrincipals(appId='"+url.PathEscape(clientID)+"')",
		url.Values{"$select": {"id,appRoles"}}, &principal)
	if err == nil {
		e.principal = principal.ID
	}
	return principal, err
}

func (e *entraDirectory) appRoles(ctx context.Context, clientID string) ([]DirectoryEntry, error) {
	principal, err := e.servicePrincipal(ctx, clientID)
	if err != nil {
		return nil, err
	}
	result := []DirectoryEntry{}
	for _, role := range principal.AppRoles {
		if value := strings.TrimSpace(role.Value); value != "" && role.ID != "" && role.IsEnabled {
			result = append(result, DirectoryEntry{Kind: users.LinkClientRole, Value: value, ID: role.ID, Source: SourceDirectory})
		}
	}
	return result, nil
}

func (e *entraDirectory) lookupGroup(ctx context.Context, id string) (entry DirectoryEntry, exists, answered bool) {
	var group struct {
		ID          string `json:"id"`
		DisplayName string `json:"displayName"`
	}
	err := e.client.get(ctx, "/groups/"+url.PathEscape(id), url.Values{"$select": {"id,displayName"}}, &group)
	if err == nil {
		return DirectoryEntry{Kind: users.LinkGroup, Value: group.DisplayName, ID: id, Source: SourceDirectory}, true, true
	}
	var status *statusError
	if errors.As(err, &status) && status.code == http.StatusNotFound {
		return DirectoryEntry{}, false, true
	}
	return DirectoryEntry{}, false, false
}

func (e *entraDirectory) personExists(ctx context.Context, subject string) (exists, answered bool) {
	var user graphUser
	err := e.client.get(ctx, "/users/"+url.PathEscape(subject), url.Values{"$select": {"id"}}, &user)
	if err == nil {
		return true, true
	}
	var status *statusError
	if errors.As(err, &status) && status.code == http.StatusNotFound {
		return false, true
	}
	return false, false
}

const graphUserFields = "id,displayName,mail,userPrincipalName,accountEnabled"

func (e *entraDirectory) members(ctx context.Context, cfg Config, link users.ExternalLink) ([]DirectoryPerson, error) {
	collected := map[string]DirectoryPerson{}
	add := func(user graphUser) bool {
		if user.ID != "" {
			collected[user.ID] = user.person()
		}
		return len(collected) < directoryMaxItems
	}
	groupMembers := func(id string) error {
		// Members of groups inside the group count, as they do in the token.
		return graphPages(ctx, e.client, "/groups/"+url.PathEscape(id)+"/transitiveMembers/microsoft.graph.user",
			url.Values{"$select": {graphUserFields}, "$top": {"999"}}, add)
	}

	switch link.Kind {
	case users.LinkGroup:
		if link.ExternalID == "" {
			return nil, errors.New("the assignment is not tied to an entry of the directory")
		}
		if err := groupMembers(link.ExternalID); err != nil {
			return nil, err
		}

	case users.LinkClientRole:
		principal, err := e.servicePrincipal(ctx, cfg.ClientID)
		if err != nil {
			return nil, err
		}
		roleID := link.ExternalID
		for _, role := range principal.AppRoles {
			if role.Value == link.Value {
				roleID = role.ID
			}
		}
		type assignment struct {
			PrincipalID   string `json:"principalId"`
			PrincipalType string `json:"principalType"`
			AppRoleID     string `json:"appRoleId"`
		}
		var assigned []assignment
		if err := graphPages(ctx, e.client, "/servicePrincipals/"+url.PathEscape(principal.ID)+"/appRoleAssignedTo",
			url.Values{"$top": {"999"}}, func(item assignment) bool {
				if item.AppRoleID == roleID {
					assigned = append(assigned, item)
				}
				return true
			}); err != nil {
			return nil, err
		}
		for _, item := range assigned {
			switch item.PrincipalType {
			case "User":
				var user graphUser
				if err := e.client.get(ctx, "/users/"+url.PathEscape(item.PrincipalID),
					url.Values{"$select": {graphUserFields}}, &user); err == nil {
					add(user)
				}
			case "Group":
				if err := groupMembers(item.PrincipalID); err != nil {
					return nil, err
				}
			}
		}
	}

	result := make([]DirectoryPerson, 0, len(collected))
	for _, person := range collected {
		result = append(result, person)
	}
	return result, nil
}

// memberGroups asks Graph for every group a person belongs to, directly or
// through other groups. Used when the token says there are too many to list.
func (e *entraDirectory) memberGroups(ctx context.Context, subject string) ([]string, error) {
	body, _ := json.Marshal(map[string]bool{"securityEnabledOnly": false})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		e.client.base+"/users/"+url.PathEscape(subject)+"/getMemberObjects", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+e.client.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := e.client.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, directoryMaxBody))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &statusError{code: resp.StatusCode}
	}
	var answer struct {
		Value []string `json:"value"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		return nil, err
	}
	return answer.Value, nil
}

// groupsOverLimit reports whether the token left the groups out because there
// are too many of them.
func groupsOverLimit(all map[string]any) bool {
	if names, ok := all["_claim_names"].(map[string]any); ok {
		if _, listed := names["groups"]; listed {
			return true
		}
	}
	switch value := all["hasgroups"].(type) {
	case bool:
		return value
	case string:
		return strings.EqualFold(value, "true")
	}
	return false
}

// completeEntraGroups fetches the groups of a person whose token could not
// carry them. Without the directory there is no way to learn them, and a
// sign-in that silently counted as "no groups" would take rights away from
// exactly the people who hold the most.
func (s *Service) completeEntraGroups(ctx context.Context, cfg Config, handle *providerHandle, claims *identityClaims, all map[string]any) error {
	if !groupsOverLimit(all) {
		return nil
	}
	if !cfg.DirectoryEnabled {
		s.log.Warn("the person belongs to more groups than a token can carry; reading them needs the directory to be switched on",
			slog.String("username", claims.Username))
		return flowError(CodeNotPermitted, "group list left out by the provider and the directory is switched off")
	}
	backend, message := s.backend(ctx, cfg)
	entra, ok := backend.(*entraDirectory)
	if !ok {
		return flowError(CodeUnreachable, "the directory cannot be read: %s", message)
	}
	groups, err := entra.memberGroups(ctx, claims.Subject)
	if err != nil {
		return flowError(CodeUnreachable, "reading the groups of the person failed: %v", err)
	}
	claims.Groups, claims.groupsPresent = groups, true
	return nil
}
