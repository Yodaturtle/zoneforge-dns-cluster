package app

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"zoneforge/internal/audit"
	"zoneforge/internal/clusters"
	"zoneforge/internal/i18n"
	"zoneforge/internal/users"
)

// --- Groups ---------------------------------------------------------------

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Users.ListGroups(r.Context())
	if err != nil {
		s.internal(w, r, "listing groups", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": list})
}

type groupRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Optional: tie the new group to groups or roles of the identity provider.
	ExternalLinks []users.ExternalLink `json:"external_links"`
}

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	var req groupRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	// Checked before the group exists: a group without its assignments would
	// look finished and do nothing.
	for _, link := range req.ExternalLinks {
		if _, err := users.NormalizeExternalLink(r.Context(), link); err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "group_external_invalid", externalLinkMessage(r.Context(), err))
			return
		}
	}

	group, err := s.deps.Users.CreateGroup(r.Context(), req.Name, req.Description)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "group_failed", err.Error())
		return
	}

	if len(req.ExternalLinks) > 0 {
		links, err := s.deps.Users.SetGroupExternalLinks(r.Context(), group.ID, req.ExternalLinks)
		if err != nil {
			_ = s.deps.Users.DeleteGroup(r.Context(), group.ID)
			writeError(w, r, http.StatusUnprocessableEntity, "group_external_invalid", externalLinkMessage(r.Context(), err))
			return
		}
		group.ExternalLinks = links
	}

	s.audit(r, audit.Event{
		Action: "group.created", ObjectType: "group", ObjectID: group.ID,
		ObjectLabel: group.Name,
		After:       map[string]any{"external_links": externalLinksAudit(group.ExternalLinks)},
	})
	s.triggerFederationIdentitySync()
	writeJSON(w, http.StatusCreated, map[string]any{"group": group})
}

// externalLinkMessage turns a rejected assignment into something to show.
func externalLinkMessage(ctx context.Context, err error) string {
	message := err.Error()
	if errors.Is(err, users.ErrExternalLinkInvalid) {
		message = strings.TrimPrefix(message, users.ErrExternalLinkInvalid.Error()+": ")
		return i18n.TC(ctx, "groups.error.assignment_invalid", i18n.P{"message": message})
	}
	return message
}

// externalLinksAudit is what the audit trail records about assignments.
func externalLinksAudit(links []users.ExternalLink) []map[string]any {
	result := make([]map[string]any, 0, len(links))
	for _, link := range links {
		entry := map[string]any{"kind": link.Kind, "value": link.Value}
		if link.IncludeChildren {
			entry["include_children"] = true
		}
		result = append(result, entry)
	}
	return result
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	if err := s.deps.Users.DeleteGroup(r.Context(), r.PathValue("id")); err != nil {
		s.userError(w, r, err)
		return
	}

	// Group-derived permissions disappear with the group; direct user scope remains.
	s.audit(r, audit.Event{
		Action: "group.deleted", ObjectType: "group", ObjectID: r.PathValue("id"),
		Message: "group removed; direct user permissions remain",
	})
	s.triggerFederationIdentitySync()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

type groupMemberRequest struct {
	UserID string `json:"user_id"`
}

func (s *Server) handleAddGroupMember(w http.ResponseWriter, r *http.Request) {
	var req groupMemberRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	if s.providerOwnsMembership(w, r, r.PathValue("id"), req.UserID) {
		return
	}
	if s.manualRightsLocked(r, req.UserID) {
		writeError(w, r, http.StatusConflict, "rights_managed",
			i18n.TC(r.Context(), "api.error.rights_managed"))
		return
	}
	if err := s.deps.Users.AddToGroup(r.Context(), r.PathValue("id"), req.UserID); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "group_member_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "group.member_added", ObjectType: "group", ObjectID: r.PathValue("id"),
		After: map[string]any{"user_id": req.UserID},
	})
	s.triggerFederationIdentitySync()
	writeJSON(w, http.StatusOK, map[string]string{"status": "added"})
}

// providerOwnsMembership refuses to edit a membership the identity provider
// decides: an account of the provider in a group that follows the provider.
// Whatever is set by hand would be undone at that person's next sign-in.
//
// Local accounts may still be added to such a group by hand - that is how
// somebody without a provider account gets the same rights.
func (s *Server) providerOwnsMembership(w http.ResponseWriter, r *http.Request, groupID, userID string) bool {
	follows, err := s.deps.Users.GroupFollowsProvider(r.Context(), groupID)
	if err != nil || !follows {
		return false
	}
	user, err := s.deps.Users.ByID(r.Context(), userID)
	if err != nil || !user.External() {
		return false
	}
	writeError(w, r, http.StatusConflict, "membership_managed",
		i18n.TC(r.Context(), "api.error.membership_managed"))
	return true
}

func (s *Server) handleRemoveGroupMember(w http.ResponseWriter, r *http.Request) {
	if s.providerOwnsMembership(w, r, r.PathValue("id"), r.PathValue("userId")) {
		return
	}
	if err := s.deps.Users.RemoveFromGroup(r.Context(), r.PathValue("id"), r.PathValue("userId")); err != nil {
		if errors.Is(err, users.ErrLastAdmin) {
			s.userError(w, r, err)
		} else {
			writeError(w, r, http.StatusUnprocessableEntity, "group_member_failed", err.Error())
		}
		return
	}

	s.audit(r, audit.Event{
		Action: "group.member_removed", ObjectType: "group", ObjectID: r.PathValue("id"),
		Before: map[string]any{"user_id": r.PathValue("userId")},
	})
	s.triggerFederationIdentitySync()
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

// --- Zone ACLs ------------------------------------------------------------

func (s *Server) handleListZoneACL(w http.ResponseWriter, r *http.Request) {
	entries, err := s.deps.Users.ZoneACL(r.Context(), r.PathValue("id"))
	if err != nil {
		s.internal(w, r, "listing zone acl", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"acl": entries})
}

type aclRequest struct {
	SubjectType string `json:"subject_type"`
	SubjectID   string `json:"subject_id"`
	Access      string `json:"access"`
}

func (s *Server) handleGrantZoneAccess(w http.ResponseWriter, r *http.Request) {
	var req aclRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	if err := s.deps.Users.GrantZoneAccess(r.Context(), r.PathValue("id"),
		req.SubjectType, req.SubjectID, req.Access); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "acl_failed", err.Error())
		return
	}

	// An ACL entry only ever widens access; it cannot take anything away.
	s.audit(r, audit.Event{
		Action: "zone.access_granted", ObjectType: "zone", ObjectID: r.PathValue("id"),
		After: map[string]any{
			"subject_type": req.SubjectType, "subject_id": req.SubjectID,
			"access": req.Access,
		},
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "granted"})
}

func (s *Server) handleRevokeZoneAccess(w http.ResponseWriter, r *http.Request) {
	if err := s.deps.Users.RevokeZoneAccess(r.Context(), r.PathValue("id"),
		r.PathValue("aclId")); err != nil {
		writeError(w, r, http.StatusNotFound, "acl_not_found", i18n.TC(r.Context(), "api.error.acl_not_found"))
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.access_revoked", ObjectType: "zone", ObjectID: r.PathValue("id"),
		Before: map[string]any{"acl_id": r.PathValue("aclId")},
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

// --- Login history --------------------------------------------------------

// handleLoginEvents shows who signed in and, more usefully, who tried and
// failed. Attempts against usernames that do not exist are kept as well -
// those are what an attack looks like.
func (s *Server) handleLoginEvents(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 500 {
			limit = parsed
		}
	}

	rows, err := s.deps.DB.QueryContext(r.Context(), `
		SELECT occurred_at, username, result, reason, client_ip, user_agent
		  FROM login_events ORDER BY occurred_at DESC LIMIT ?`, limit)
	if err != nil {
		s.internal(w, r, "listing login events", err)
		return
	}
	defer rows.Close()

	events := []map[string]string{}
	for rows.Next() {
		var at, username, result, reason, ip, agent string
		if err := rows.Scan(&at, &username, &result, &reason, &ip, &agent); err != nil {
			s.internal(w, r, "reading login events", err)
			return
		}
		events = append(events, map[string]string{
			"occurred_at": at, "username": username, "result": result,
			"reason": reason, "client_ip": ip, "user_agent": agent,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

// --- Zone management mode -------------------------------------------------

type modeRequest struct {
	Mode string `json:"management_mode"`
}

// handleSetManagementMode switches between managed and observed.
//
// Observed is the honest state for a zone somebody else owns: Zoneforge
// watches and reports, but writes nothing.
func (s *Server) handleSetManagementMode(w http.ResponseWriter, r *http.Request) {
	zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.zoneError(w, r, err)
		return
	}

	var req modeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	if err := s.deps.Zones.SetManagementMode(r.Context(), zone.ID, req.Mode); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "mode_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.mode_changed", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(),
		Before:      map[string]any{"management_mode": zone.ManagementMode},
		After:       map[string]any{"management_mode": req.Mode},
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "changed"})
}

// --- Cluster update -------------------------------------------------------

type clusterSettingsRequest struct {
	Name               *string `json:"name"`
	Description        *string `json:"description"`
	Color              *string `json:"color"`
	PrimaryNodeID      *string `json:"primary_node_id"`
	DefaultNameservers *string `json:"default_nameservers"`
}

func (s *Server) handleUpdateCluster(w http.ResponseWriter, r *http.Request) {
	var req clusterSettingsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	cluster, err := s.deps.Clusters.UpdateSettings(r.Context(), r.PathValue("id"),
		clusters.UpdateInput{
			Name: req.Name, Description: req.Description, Color: req.Color,
			PrimaryNodeID: req.PrimaryNodeID, DefaultNameservers: req.DefaultNameservers,
		})
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "cluster_update_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "cluster.updated", ObjectType: "cluster", ObjectID: cluster.ID,
		ObjectLabel: cluster.Name,
	})
	writeJSON(w, http.StatusOK, map[string]any{"cluster": cluster})
}

// --- Operation cancellation -----------------------------------------------

// handleCancelOperation asks a running operation to stop.
//
// Steps already performed on a name server are not undone: cancelling means
// "do no more", not "make it as if nothing happened".
func (s *Server) handleCancelOperation(w http.ResponseWriter, r *http.Request) {
	if s.deps.Runner == nil {
		writeError(w, r, http.StatusServiceUnavailable, "not_ready", i18n.TC(r.Context(), "api.error.not_ready"))
		return
	}

	if !s.deps.Runner.Cancel(r.PathValue("id")) {
		writeError(w, r, http.StatusConflict, "not_running",
			i18n.TC(r.Context(), "api.error.not_running"))
		return
	}

	s.audit(r, audit.Event{
		Action: "operation.cancelled", ObjectType: "operation", ObjectID: r.PathValue("id"),
		Message: "cancellation requested; steps already performed on nodes remain",
	})
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "cancelling",
		"note":   i18n.TC(r.Context(), "groups.note.steps_remain"),
	})
}
