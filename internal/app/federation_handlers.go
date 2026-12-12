package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"zoneforge/internal/audit"
	"zoneforge/internal/authlog"
	"zoneforge/internal/federation"
	"zoneforge/internal/i18n"
	"zoneforge/internal/permissions"
)

const federationBodyLimit = 4 << 20

type federationCredentialRequest struct {
	Name string `json:"name"`
}

type federationConnectionRequest struct {
	DisplayName string `json:"display_name"`
	BaseURL     string `json:"base_url"`
	Credential  string `json:"credential"`
}

type federationCascadeRequest struct {
	Allow bool `json:"allow"`
}

type federationAccessRequest struct {
	Access string `json:"access"`
}

func (s *Server) handleFederationMeta(w http.ResponseWriter, r *http.Request) {
	meta, err := s.deps.Federation.Meta(r.Context())
	if err != nil {
		s.internal(w, r, "reading federation metadata", err)
		return
	}
	writeJSON(w, http.StatusOK, meta)
}

func (s *Server) handleListFederationCredentials(w http.ResponseWriter, r *http.Request) {
	items, err := s.deps.Federation.ListCredentials(r.Context())
	if err != nil {
		s.internal(w, r, "listing federation credentials", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": items})
}

func (s *Server) handleCreateFederationCredential(w http.ResponseWriter, r *http.Request) {
	var req federationCredentialRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	actor := UserFrom(r.Context())
	createdBy := ""
	if actor != nil {
		createdBy = actor.Username
	}
	item, secret, err := s.deps.Federation.CreateCredential(r.Context(), req.Name, createdBy)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "federation_credential_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "federation.credential_created", ObjectType: "federation_credential",
		ObjectID: item.ID, ObjectLabel: item.Name,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"credential": item,
		"secret":     secret,
		"note":       i18n.TC(r.Context(), "federation.note.secret_shown_once"),
	})
}

func (s *Server) handleRevokeFederationCredential(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.deps.Federation.RevokeCredential(r.Context(), id); err != nil {
		if errors.Is(err, federation.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "federation_credential_not_found", i18n.TC(r.Context(), "api.error.federation_credential_not_found"))
			return
		}
		s.internal(w, r, "revoking federation credential", err)
		return
	}

	// Revocation changes the identity graph. A complete downstream push makes
	// derived identities disappear transitively without touching audit history.
	s.syncFederationIdentities(r)
	s.audit(r, audit.Event{
		Action: "federation.credential_revoked", ObjectType: "federation_credential", ObjectID: id,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *Server) handleListFederationConnections(w http.ResponseWriter, r *http.Request) {
	items, err := s.deps.Federation.ListConnections(r.Context())
	if err != nil {
		s.internal(w, r, "listing federation connections", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"connections": items})
}

// handleProbeFederationConnections performs a bounded live handshake against
// every configured remote in parallel. The ordinary list endpoint remains
// cache-only and therefore instant; the UI starts this probe in the background
// and replaces the status badges as results arrive.
func (s *Server) handleProbeFederationConnections(w http.ResponseWriter, r *http.Request) {
	items, err := s.deps.Federation.ListConnections(r.Context())
	if err != nil {
		s.internal(w, r, "listing federation connections for probe", err)
		return
	}

	var wg sync.WaitGroup
	for i := range items {
		id := items[i].ID
		wg.Add(1)
		go func() {
			defer wg.Done()
			probeCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			defer cancel()
			_, _ = s.deps.Federation.RefreshConnection(probeCtx, id)
		}()
	}
	wg.Wait()

	refreshed, err := s.deps.Federation.ListConnections(r.Context())
	if err != nil {
		s.internal(w, r, "listing probed federation connections", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"connections": refreshed})
}

func (s *Server) handleCreateFederationConnection(w http.ResponseWriter, r *http.Request) {
	var req federationConnectionRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	actor := UserFrom(r.Context())
	createdBy := ""
	if actor != nil {
		createdBy = actor.Username
	}
	item, err := s.deps.Federation.CreateConnection(r.Context(), req.DisplayName, req.BaseURL, req.Credential, createdBy)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "federation_connect_failed", err.Error())
		return
	}

	warning := ""
	users, listErr := s.deps.Users.List(r.Context())
	if listErr != nil {
		warning = i18n.TC(r.Context(), "federation.connect.users_not_pushed")
	} else if pushErr := s.deps.Federation.PushIdentities(r.Context(), item.ID, users); pushErr != nil {
		warning = i18n.TC(r.Context(), "federation.connect.users_not_pushed_reason", i18n.P{"reason": pushErr.Error()})
	}

	s.audit(r, audit.Event{
		Action: "federation.connection_created", ObjectType: "federation_connection",
		ObjectID: item.ID, ObjectLabel: item.DisplayName,
		After: map[string]any{
			"base_url": item.BaseURL, "remote_instance_uuid": item.RemoteInstanceUUID,
			"protocol_version": item.ProtocolVersion,
		},
	})
	writeJSON(w, http.StatusCreated, map[string]any{"connection": item, "warning": warning})
}

func (s *Server) handleRefreshFederationConnection(w http.ResponseWriter, r *http.Request) {
	item, err := s.deps.Federation.RefreshConnection(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadGateway, "federation_refresh_failed", err.Error())
		return
	}
	users, listErr := s.deps.Users.List(r.Context())
	if listErr == nil {
		_ = s.deps.Federation.PushIdentities(r.Context(), item.ID, users)
	}
	writeJSON(w, http.StatusOK, map[string]any{"connection": item})
}

func (s *Server) handleSetFederationCascade(w http.ResponseWriter, r *http.Request) {
	var req federationCascadeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	if err := s.deps.Federation.SetConnectionCascade(r.Context(), r.PathValue("id"), req.Allow); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "federation_update_failed", err.Error())
		return
	}
	users, listErr := s.deps.Users.List(r.Context())
	if listErr == nil {
		_ = s.deps.Federation.PushIdentities(r.Context(), r.PathValue("id"), users)
	}
	writeJSON(w, http.StatusOK, map[string]any{"allow_cascade": req.Allow})
}

func (s *Server) handleDeleteFederationConnection(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.deps.Federation.DeleteConnection(r.Context(), id); err != nil {
		writeError(w, r, http.StatusBadGateway, "federation_disconnect_unconfirmed",
			i18n.TC(r.Context(), "api.error.federation_disconnect_unconfirmed", i18n.P{"reason": err.Error()}))
		return
	}
	s.audit(r, audit.Event{
		Action: "federation.connection_deleted", ObjectType: "federation_connection", ObjectID: id,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleListExternalIdentities(w http.ResponseWriter, r *http.Request) {
	items, err := s.deps.Federation.ListExternalIdentities(r.Context())
	if err != nil {
		s.internal(w, r, "listing external identities", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"identities": items})
}

func (s *Server) handleSetExternalGlobalAccess(w http.ResponseWriter, r *http.Request) {
	var req federationAccessRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	if err := s.deps.Federation.SetExternalGlobalAccess(r.Context(), r.PathValue("id"), req.Access); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "federation_access_failed", err.Error())
		return
	}
	s.audit(r, audit.Event{
		Action: "federation.identity_global_access_changed", ObjectType: "external_identity",
		ObjectID: r.PathValue("id"), After: map[string]any{"access": strings.ToLower(strings.TrimSpace(req.Access))},
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) handleSetExternalZoneAccess(w http.ResponseWriter, r *http.Request) {
	var req federationAccessRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	if err := s.deps.Federation.SetExternalZoneAccess(r.Context(), r.PathValue("id"), r.PathValue("zone"), req.Access); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "federation_access_failed", err.Error())
		return
	}
	s.audit(r, audit.Event{
		Action: "federation.identity_zone_access_changed", ObjectType: "external_identity",
		ObjectID: r.PathValue("id"), ObjectLabel: r.PathValue("zone"),
		After: map[string]any{"access": strings.ToLower(strings.TrimSpace(req.Access))},
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) handleListExternalGroups(w http.ResponseWriter, r *http.Request) {
	items, err := s.deps.Federation.ListExternalGroups(r.Context())
	if err != nil {
		s.internal(w, r, "listing external groups", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": items})
}

func (s *Server) handleSetExternalGroupGlobalAccess(w http.ResponseWriter, r *http.Request) {
	var req federationAccessRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	if err := s.deps.Federation.SetExternalGroupGlobalAccess(r.Context(), r.PathValue("id"), req.Access); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "federation_access_failed", err.Error())
		return
	}
	s.audit(r, audit.Event{
		Action: "federation.group_global_access_changed", ObjectType: "external_group",
		ObjectID: r.PathValue("id"), After: map[string]any{"access": strings.ToLower(strings.TrimSpace(req.Access))},
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) handleSetExternalGroupZoneAccess(w http.ResponseWriter, r *http.Request) {
	var req federationAccessRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	if err := s.deps.Federation.SetExternalGroupZoneAccess(r.Context(), r.PathValue("id"), r.PathValue("zone"), req.Access); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "federation_access_failed", err.Error())
		return
	}
	s.audit(r, audit.Event{
		Action: "federation.group_zone_access_changed", ObjectType: "external_group",
		ObjectID: r.PathValue("id"), ObjectLabel: r.PathValue("zone"),
		After: map[string]any{"access": strings.ToLower(strings.TrimSpace(req.Access))},
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) federationRequest(w http.ResponseWriter, r *http.Request, out any) (*federation.Credential, []byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, federationBodyLimit))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "federation.error.request_too_large"))
		return nil, nil, false
	}
	credential, err := s.deps.Federation.AuthenticateRequest(r.Context(), r, body)
	if err != nil {
		reason := "rejected"
		if errors.Is(err, federation.ErrReplay) {
			reason = "replay"
		}
		s.authLog(r, authlog.FederationInvalid, "", reason)
		status := http.StatusUnauthorized
		if errors.Is(err, federation.ErrReplay) {
			status = http.StatusConflict
		}
		writeError(w, r, status, "federation_auth_failed", i18n.TC(r.Context(), "api.error.federation_auth_failed"))
		return nil, nil, false
	}
	if out != nil && len(body) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "federation.error.request_unreadable"))
			return nil, nil, false
		}
	}
	return credential, body, true
}

func (s *Server) handleFederationHandshake(w http.ResponseWriter, r *http.Request) {
	var peer federation.InstanceMeta
	credential, _, ok := s.federationRequest(w, r, &peer)
	if !ok {
		return
	}
	if peer.ProtocolVersion != federation.ProtocolVersion || strings.TrimSpace(peer.InstanceUUID) == "" {
		writeError(w, r, http.StatusUnprocessableEntity, "federation_protocol_unsupported", i18n.TC(r.Context(), "api.error.federation_protocol_unsupported"))
		return
	}
	local, err := s.deps.Federation.Meta(r.Context())
	if err != nil {
		s.internal(w, r, "reading local federation metadata", err)
		return
	}
	if peer.InstanceUUID == local.InstanceUUID {
		writeError(w, r, http.StatusConflict, "federation_loop", i18n.TC(r.Context(), "api.error.federation_loop"))
		return
	}
	if err := s.deps.Federation.BindPeer(r.Context(), credential.ID, peer); err != nil {
		writeError(w, r, http.StatusConflict, "federation_peer_mismatch", i18n.TC(r.Context(), "api.error.federation_peer_mismatch"))
		return
	}
	writeJSON(w, http.StatusOK, local)
}

func (s *Server) handleFederationIdentitySync(w http.ResponseWriter, r *http.Request) {
	var req federation.IdentitySyncRequest
	credential, _, ok := s.federationRequest(w, r, &req)
	if !ok {
		return
	}
	if strings.TrimSpace(credential.PeerInstanceUUID) == "" {
		writeError(w, r, http.StatusConflict, "federation_handshake_required", i18n.TC(r.Context(), "api.error.federation_handshake_required"))
		return
	}
	if err := s.deps.Federation.ApplyIdentitySync(r.Context(), credential.ID, req); err != nil {
		status := http.StatusUnprocessableEntity
		if errors.Is(err, federation.ErrLoop) || errors.Is(err, federation.ErrHopLimit) {
			status = http.StatusConflict
		}
		writeError(w, r, status, "federation_identity_sync_failed", err.Error())
		return
	}

	// A complete identity set is also the deletion signal for disappeared
	// upstream users. Forwarding our new complete set performs cascade cleanup.
	s.syncFederationIdentitiesExcept(r, credential.PeerInstanceUUID)
	writeJSON(w, http.StatusOK, map[string]any{"status": "synchronised", "users": len(req.Identities), "groups": len(req.Groups)})
}

func (s *Server) handleFederationLinkDelete(w http.ResponseWriter, r *http.Request) {
	credential, _, ok := s.federationRequest(w, r, nil)
	if !ok {
		return
	}
	if err := s.deps.Federation.RevokeCredential(r.Context(), credential.ID); err != nil {
		s.internal(w, r, "revoking disconnected federation credential", err)
		return
	}
	s.syncFederationIdentitiesExcept(r, credential.PeerInstanceUUID)
	_ = audit.Record(r.Context(), s.deps.DB, audit.Event{
		ActorType: audit.ActorFederated, ActorName: credential.PeerName,
		Action: "federation.link_disconnected", ObjectType: "federation_credential",
		ObjectID: credential.ID, ObjectLabel: credential.Name,
		FederationOriginInstanceUUID: credential.PeerInstanceUUID,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "disconnected"})
}

func (s *Server) syncFederationIdentities(r *http.Request) {
	s.syncFederationIdentitiesExcept(r, "")
}

func (s *Server) syncFederationIdentitiesExcept(r *http.Request, excludeRemoteUUID string) {
	if s.deps.Federation == nil || s.deps.Users == nil {
		return
	}
	list, err := s.deps.Users.List(r.Context())
	if err != nil {
		s.log.Error("listing users for federation identity sync", "error", err)
		return
	}
	connections, err := s.deps.Federation.ListConnections(r.Context())
	if err != nil {
		s.log.Error("listing connections for federation identity sync", "error", err)
		return
	}
	for i := range connections {
		if excludeRemoteUUID != "" && connections[i].RemoteInstanceUUID == excludeRemoteUUID {
			continue
		}
		if err := s.deps.Federation.PushIdentities(r.Context(), connections[i].ID, list); err != nil {
			s.log.Warn("federation identity sync failed", "connection_id", connections[i].ID, "error", err)
		}
	}
}

func (s *Server) handleFederationQueue(w http.ResponseWriter, r *http.Request) {
	items, err := s.deps.Federation.ListQueue(r.Context())
	if err != nil {
		s.internal(w, r, "listing federation queue", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"queue": items})
}

func (s *Server) triggerFederationIdentitySync() {
	if s.deps.Federation == nil || s.deps.Users == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		list, err := s.deps.Users.List(ctx)
		if err != nil {
			s.log.Warn("listing users for federation identity sync failed", "error", err)
			return
		}
		for connectionID, syncErr := range s.deps.Federation.PushIdentitiesAll(ctx, list) {
			s.log.Warn("federation identity sync failed", "connection_id", connectionID, "error", syncErr)
		}
	}()
}

// federationAdmin wraps the federation management endpoints in the same
// permission used for local account and grant administration.
func (s *Server) federationAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requirePermission(permissions.UserManage, next)
}
