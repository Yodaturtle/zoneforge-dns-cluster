package app

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"

	"zoneforge/internal/audit"
	"zoneforge/internal/federation"
	"zoneforge/internal/i18n"
)

type accessProfileView struct {
	SystemAdmin               bool     `json:"system_admin"`
	GlobalZoneAccess          bool     `json:"global_zone_access"`
	EffectiveSystemAdmin      bool     `json:"effective_system_admin"`
	EffectiveGlobalZoneAccess bool     `json:"effective_global_zone_access"`
	ZoneIDs                   []string `json:"zone_ids"`
}

type updateAccessProfileRequest struct {
	SystemAdmin      bool     `json:"system_admin"`
	GlobalZoneAccess bool     `json:"global_zone_access"`
	ZoneIDs          []string `json:"zone_ids"`
}

func (s *Server) userAccessProfile(r *http.Request, userID string) (accessProfileView, error) {
	direct, err := s.deps.Users.DirectUserScope(r.Context(), userID)
	if err != nil {
		return accessProfileView{}, err
	}
	effective, err := s.deps.Users.EffectiveScope(r.Context(), userID)
	if err != nil {
		return accessProfileView{}, err
	}
	zones := append([]string{}, direct.ZoneIDs...)
	sort.Strings(zones)
	return accessProfileView{
		SystemAdmin: direct.SystemAdmin, GlobalZoneAccess: direct.GlobalZoneAccess,
		EffectiveSystemAdmin:      effective.SystemAdmin,
		EffectiveGlobalZoneAccess: effective.GlobalZoneAccess,
		ZoneIDs:                   zones,
	}, nil
}

func (s *Server) groupAccessProfile(r *http.Request, groupID string) (accessProfileView, error) {
	direct, err := s.deps.Users.DirectGroupScope(r.Context(), groupID)
	if err != nil {
		return accessProfileView{}, err
	}
	zones := append([]string{}, direct.ZoneIDs...)
	sort.Strings(zones)
	return accessProfileView{
		SystemAdmin: direct.SystemAdmin, GlobalZoneAccess: direct.GlobalZoneAccess,
		EffectiveSystemAdmin:      direct.SystemAdmin,
		EffectiveGlobalZoneAccess: direct.GlobalZoneAccess,
		ZoneIDs:                   zones,
	}, nil
}

func splitAccessZoneIDs(ctx context.Context, values []string) ([]string, error) {
	seen := map[string]bool{}
	local := []string{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		if _, remote, err := federation.DecodeRemoteRef(value); err != nil {
			return nil, err
		} else if remote {
			return nil, errors.New(i18n.TC(ctx, "access.error.remote_zones_elsewhere"))
		}
		seen[value] = true
		local = append(local, value)
	}
	return local, nil
}

func (s *Server) validateLocalAccessZones(r *http.Request, zoneIDs []string) error {
	for _, zoneID := range zoneIDs {
		if _, err := s.deps.Zones.ByID(r.Context(), zoneID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) handleGetUserAccess(w http.ResponseWriter, r *http.Request) {
	profile, err := s.userAccessProfile(r, r.PathValue("id"))
	if err != nil {
		s.userError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access": profile})
}

func (s *Server) handleUpdateUserAccess(w http.ResponseWriter, r *http.Request) {
	targetID := r.PathValue("id")
	if actor := UserFrom(r.Context()); actor != nil && actor.ID == targetID {
		writeError(w, r, http.StatusForbidden, "self_access_change",
			i18n.TC(r.Context(), "api.error.self_access_change"))
		return
	}
	var req updateAccessProfileRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	local, err := splitAccessZoneIDs(r.Context(), req.ZoneIDs)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_zone_scope", err.Error())
		return
	}
	if err := s.validateLocalAccessZones(r, local); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_zone_scope", i18n.TC(r.Context(), "api.error.invalid_zone_scope"))
		return
	}
	if (req.SystemAdmin || req.GlobalZoneAccess) && s.manualRightsLocked(r, targetID) {
		// Zones may still be assigned to the account: that is a responsibility
		// for single zones, not a right of the account as such.
		writeError(w, r, http.StatusConflict, "rights_managed",
			i18n.TC(r.Context(), "api.error.rights_managed"))
		return
	}
	if err := s.deps.Users.SetUserScope(r.Context(), targetID, req.SystemAdmin, req.GlobalZoneAccess); err != nil {
		s.userError(w, r, err)
		return
	}
	if err := s.deps.Users.ReplaceLocalZoneAccess(r.Context(), "user", targetID, local); err != nil {
		s.userError(w, r, err)
		return
	}
	s.audit(r, audit.Event{
		Action: "user.access_changed", ObjectType: "user", ObjectID: targetID,
		After: map[string]any{
			"system_admin": req.SystemAdmin, "global_zone_access": req.GlobalZoneAccess,
			"zone_ids": req.ZoneIDs,
		},
	})
	s.triggerFederationIdentitySync()
	profile, err := s.userAccessProfile(r, targetID)
	if err != nil {
		s.internal(w, r, "reading updated user access", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access": profile})
}

func (s *Server) handleGetGroupAccess(w http.ResponseWriter, r *http.Request) {
	profile, err := s.groupAccessProfile(r, r.PathValue("id"))
	if err != nil {
		s.userError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access": profile})
}

func (s *Server) handleUpdateGroupAccess(w http.ResponseWriter, r *http.Request) {
	groupID := r.PathValue("id")
	var req updateAccessProfileRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	local, err := splitAccessZoneIDs(r.Context(), req.ZoneIDs)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_zone_scope", err.Error())
		return
	}
	if err := s.validateLocalAccessZones(r, local); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_zone_scope", i18n.TC(r.Context(), "api.error.invalid_zone_scope"))
		return
	}
	if err := s.deps.Users.SetGroupScope(r.Context(), groupID, req.SystemAdmin, req.GlobalZoneAccess); err != nil {
		s.userError(w, r, err)
		return
	}
	if err := s.deps.Users.ReplaceLocalZoneAccess(r.Context(), "group", groupID, local); err != nil {
		s.userError(w, r, err)
		return
	}
	s.audit(r, audit.Event{
		Action: "group.access_changed", ObjectType: "group", ObjectID: groupID,
		After: map[string]any{
			"system_admin": req.SystemAdmin, "global_zone_access": req.GlobalZoneAccess,
			"zone_ids": req.ZoneIDs,
		},
	})
	s.triggerFederationIdentitySync()
	profile, err := s.groupAccessProfile(r, groupID)
	if err != nil {
		s.internal(w, r, "reading updated group access", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access": profile})
}

// handleAccessZones returns every zone a local system administrator can assign.
// Only local zones are returned here. Remote-zone permissions are assigned on
// the authoritative remote instance, never in the local user/group editor.
func (s *Server) handleAccessZones(w http.ResponseWriter, r *http.Request) {
	items := []map[string]any{}
	local, err := s.deps.Zones.List(r.Context())
	if err != nil {
		s.internal(w, r, "listing zones for access management", err)
		return
	}
	for _, zone := range local {
		items = append(items, map[string]any{
			"id": zone.ID, "name": zone.Display(), "remote": false, "source": "",
		})
	}
	sort.Slice(items, func(i, j int) bool { return items[i]["name"].(string) < items[j]["name"].(string) })
	remoteSources := []string{}
	if s.deps.Federation != nil {
		if connections, listErr := s.deps.Federation.ListConnections(r.Context()); listErr == nil {
			for _, connection := range connections {
				remoteSources = append(remoteSources, connection.DisplayName)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"zones": items, "remote_sources": remoteSources})
}
