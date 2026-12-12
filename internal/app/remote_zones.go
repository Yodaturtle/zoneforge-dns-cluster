package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"zoneforge/internal/audit"
	"zoneforge/internal/federation"
	"zoneforge/internal/i18n"
	"zoneforge/internal/permissions"
	"zoneforge/internal/zones"
)

func (s *Server) federationActorForRequest(r *http.Request) (federation.Actor, error) {
	if APIKeyFrom(r.Context()) != nil {
		return federation.Actor{}, errors.New("generic API keys are local to this instance and cannot traverse instance connections")
	}
	user := UserFrom(r.Context())
	steppedUp := false
	if session := SessionFrom(r.Context()); session != nil {
		steppedUp = session.SteppedUp()
	}
	return s.deps.Federation.ActorForLocalUser(r.Context(), user, RequestIDFrom(r.Context()), steppedUp)
}

func (s *Server) refreshRemoteSnapshot(ctx context.Context, connection *federation.Connection, actor federation.Actor) (*federation.ResourceSnapshot, error) {
	var snapshot federation.ResourceSnapshot
	err := s.deps.Federation.DoRemote(ctx, connection.ID, http.MethodPost,
		"/api/federation/v1/resources/snapshot",
		federation.ResourceSnapshotRequest{Actor: actor}, &snapshot)
	if err != nil {
		return nil, err
	}
	if err := s.deps.Federation.CacheSnapshot(ctx, connection.ID, actor, snapshot); err != nil {
		return nil, err
	}
	return &snapshot, nil
}

func (s *Server) remoteZoneView(ctx context.Context, connection *federation.Connection, actor federation.Actor, cached federation.CachedResource, userID string) (map[string]any, bool, error) {
	allowed := true
	var err error
	if userID != "" {
		allowed, err = s.deps.Federation.LocalRemoteAllowed(ctx, connection.ID, userID, cached.ID, federation.AccessRead)
		if err != nil || !allowed {
			return nil, allowed, err
		}
	}
	var view map[string]any
	if err := json.Unmarshal(cached.Payload, &view); err != nil {
		return nil, false, err
	}
	ref, err := federation.EncodeRemoteRef(federation.RemoteRef{
		ConnectionID: connection.ID, Route: cached.Route, Type: "zone", ObjectID: cached.ID,
	})
	if err != nil {
		return nil, false, err
	}
	view["id"] = ref
	view["remote"] = true
	view["remote_instance_name"] = connection.DisplayName
	view["remote_origin_instance_uuid"] = cached.OriginInstanceUUID
	view["remote_stale"] = cached.Stale || connection.Status != "connected"
	view["remote_last_sync"] = cached.FetchedAt
	view["remote_revision"] = cached.Revision
	view["remote_connection_status"] = connection.Status
	view["remote_available"] = connection.Status == "connected" && !cached.Stale
	view["can_manage"] = userID != "" && allowed

	if rawCluster, ok := view["cluster_id"].(string); ok && rawCluster != "" {
		if clusterRef, encodeErr := federation.EncodeRemoteRef(federation.RemoteRef{
			ConnectionID: connection.ID, Route: cached.Route, Type: "cluster", ObjectID: rawCluster,
		}); encodeErr == nil {
			view["cluster_id"] = clusterRef
		}
	}
	if placements, ok := view["placements"].([]any); ok {
		for _, raw := range placements {
			placement, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			nodeID, _ := placement["node_id"].(string)
			if nodeID == "" {
				continue
			}
			if nodeRef, encodeErr := federation.EncodeRemoteRef(federation.RemoteRef{
				ConnectionID: connection.ID, Route: cached.Route, Type: "node", ObjectID: nodeID,
			}); encodeErr == nil {
				placement["node_id"] = nodeRef
			}
		}
	}
	return view, true, nil
}

func remoteInfrastructureView(connection *federation.Connection, cached federation.CachedResource) (map[string]any, error) {
	var view map[string]any
	if err := json.Unmarshal(cached.Payload, &view); err != nil {
		return nil, err
	}
	ref, err := federation.EncodeRemoteRef(federation.RemoteRef{
		ConnectionID: connection.ID, Route: cached.Route, Type: cached.Type, ObjectID: cached.ID,
	})
	if err != nil {
		return nil, err
	}
	view["id"] = ref
	view["remote"] = true
	view["remote_instance_name"] = connection.DisplayName
	view["remote_origin_instance_uuid"] = cached.OriginInstanceUUID
	view["remote_stale"] = cached.Stale || connection.Status != "connected"
	view["remote_last_sync"] = cached.FetchedAt
	view["remote_connection_status"] = connection.Status
	view["remote_available"] = connection.Status == "connected" && !cached.Stale

	encodeNode := func(rawID string) string {
		if rawID == "" {
			return ""
		}
		encoded, encodeErr := federation.EncodeRemoteRef(federation.RemoteRef{
			ConnectionID: connection.ID, Route: cached.Route, Type: "node", ObjectID: rawID,
		})
		if encodeErr != nil {
			return rawID
		}
		return encoded
	}
	encodeCluster := func(rawID string) string {
		if rawID == "" {
			return ""
		}
		encoded, encodeErr := federation.EncodeRemoteRef(federation.RemoteRef{
			ConnectionID: connection.ID, Route: cached.Route, Type: "cluster", ObjectID: rawID,
		})
		if encodeErr != nil {
			return rawID
		}
		return encoded
	}

	switch cached.Type {
	case "cluster":
		if primary, ok := view["primary_node_id"].(string); ok {
			view["primary_node_id"] = encodeNode(primary)
		}
		if rawIDs, ok := view["node_ids"].([]any); ok {
			ids := make([]string, 0, len(rawIDs))
			for _, raw := range rawIDs {
				if id, ok := raw.(string); ok {
					ids = append(ids, encodeNode(id))
				}
			}
			view["node_ids"] = ids
		}
	case "node":
		if clusterID, ok := view["cluster_id"].(string); ok {
			view["cluster_id"] = encodeCluster(clusterID)
		}
	}
	return view, nil
}

func (s *Server) handleZonePlacementTargets(w http.ResponseWriter, r *http.Request) {
	localClusters, err := s.deps.Clusters.List(r.Context())
	if err != nil {
		s.internal(w, r, "listing zone placement clusters", err)
		return
	}
	localNodes, err := s.deps.Nodes.List(r.Context())
	if err != nil {
		s.internal(w, r, "listing zone placement nodes", err)
		return
	}

	clusterViews := make([]any, 0, len(localClusters))
	for _, cluster := range localClusters {
		clusterViews = append(clusterViews, cluster)
	}
	nodeViews := make([]any, 0, len(localNodes))
	for _, node := range localNodes {
		nodeViews = append(nodeViews, s.withMembership(r.Context(), toView(node)))
	}

	if s.deps.Federation == nil {
		writeJSON(w, http.StatusOK, map[string]any{"clusters": clusterViews, "nodes": nodeViews})
		return
	}
	actor, err := s.federationActorForRequest(r)
	if err != nil {
		s.internal(w, r, "building federation actor", err)
		return
	}
	connections, err := s.deps.Federation.ListConnections(r.Context())
	if err != nil {
		s.internal(w, r, "listing federation connections", err)
		return
	}
	for i := range connections {
		connection := &connections[i]
		for _, objectType := range []string{"cluster", "node"} {
			cached, cacheErr := s.deps.Federation.CachedResources(r.Context(), connection.ID, actor, objectType)
			if cacheErr != nil {
				s.log.Warn("loading cached remote infrastructure failed", "connection_id", connection.ID, "type", objectType, "error", cacheErr)
				continue
			}
			for _, resource := range cached {
				view, viewErr := remoteInfrastructureView(connection, resource)
				if viewErr != nil {
					s.log.Warn("building remote infrastructure view failed", "connection_id", connection.ID, "type", objectType, "error", viewErr)
					continue
				}
				if objectType == "cluster" {
					clusterViews = append(clusterViews, view)
				} else {
					nodeViews = append(nodeViews, view)
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"clusters": clusterViews, "nodes": nodeViews})
}

func sameRemoteRoute(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *Server) requireRemoteConnectionAvailable(w http.ResponseWriter, r *http.Request, connectionID string) (*federation.Connection, bool) {
	connection, err := s.deps.Federation.ConnectionByID(r.Context(), connectionID)
	if err != nil {
		s.internal(w, r, "loading federation connection", err)
		return nil, false
	}
	if connection.Status != "connected" {
		writeError(w, r, http.StatusServiceUnavailable, "remote_unavailable",
			i18n.TC(r.Context(), "api.error.remote_unavailable"))
		return connection, false
	}
	return connection, true
}

func (s *Server) handleCreateRemoteZone(w http.ResponseWriter, r *http.Request, req createZoneRequest, clusterRef federation.RemoteRef) {
	actor, err := s.federationActorForRequest(r)
	if err != nil {
		s.internal(w, r, "building federation actor", err)
		return
	}
	connection, available := s.requireRemoteConnectionAvailable(w, r, clusterRef.ConnectionID)
	if !available {
		return
	}

	remoteReq := req
	remoteReq.ClusterID = clusterRef.ObjectID
	if req.PrimaryNodeID != "" {
		primaryRef, remote, decodeErr := federation.DecodeRemoteRef(req.PrimaryNodeID)
		if decodeErr != nil || !remote || primaryRef.Type != "node" || primaryRef.ConnectionID != clusterRef.ConnectionID || !sameRemoteRoute(primaryRef.Route, clusterRef.Route) {
			writeError(w, r, http.StatusBadRequest, "invalid_remote_primary", i18n.TC(r.Context(), "api.error.invalid_remote_primary"))
			return
		}
		remoteReq.PrimaryNodeID = primaryRef.ObjectID
	}

	request := federation.ResourceRequest{
		Actor: actor, Route: clusterRef.Route, ObjectID: clusterRef.ObjectID,
		Operation: "zone.create", Payload: remoteReq,
	}
	var response federation.ResourceResponse
	if err := s.deps.Federation.DoRemote(r.Context(), clusterRef.ConnectionID, http.MethodPost,
		"/api/federation/v1/zones/create", request, &response); err != nil {
		writeRemoteFederationError(w, r, err)
		return
	}
	if response.Resource.ID == "" {
		writeError(w, r, http.StatusBadGateway, "remote_zone_create_failed", i18n.TC(r.Context(), "api.error.remote_zone_create_failed"))
		return
	}

	if err := s.deps.Federation.UpsertCachedResource(r.Context(), clusterRef.ConnectionID, actor, response.Resource, "", false); err != nil {
		s.internal(w, r, "caching created remote zone", err)
		return
	}
	cached := federation.CachedResource{
		Resource: response.Resource, ConnectionID: clusterRef.ConnectionID,
	}
	view, _, err := s.remoteZoneView(r.Context(), connection, actor, cached, UserFrom(r.Context()).ID)
	if err != nil {
		s.internal(w, r, "building created remote zone", err)
		return
	}

	s.audit(r, audit.Event{
		Action: "remote.zone_created", ObjectType: "remote_zone", ObjectID: response.Resource.ID,
		ObjectLabel: remoteZoneName(view), FederationConnectionID: clusterRef.ConnectionID,
		FederationOriginInstanceUUID: response.Resource.OriginInstanceUUID,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"zone":      view,
		"operation": map[string]any{"message": response.Message},
	})
}

func (s *Server) refreshRemoteSnapshots(ctx context.Context, actor federation.Actor, connections []federation.Connection) {
	var wg sync.WaitGroup
	for i := range connections {
		connection := connections[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Overview refreshes are health probes, not long-running remote jobs.
			// Keep an offline installation from occupying a background request for
			// the full federation transport timeout.
			probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			if _, err := s.refreshRemoteSnapshot(probeCtx, &connection, actor); err == nil {
				s.flushFederationQueue(probeCtx, connection.ID)
			}
		}()
	}
	wg.Wait()
}

func (s *Server) handleListAllZones(w http.ResponseWriter, r *http.Request) {
	localZones, err := s.deps.Zones.List(r.Context())
	if err != nil {
		s.internal(w, r, "listing zones", err)
		return
	}
	user := UserFrom(r.Context())
	views := make([]map[string]any, 0, len(localZones))
	for _, zone := range localZones {
		allowed := false
		canManage := false
		if tokenSet, isToken := r.Context().Value(ctxTokenPermissions).(permissions.Set); isToken {
			allowed = tokenSet.Has(permissions.ZoneRead)
			canManage = tokenSet.Has(permissions.ZoneWrite)
		} else if user != nil {
			access, accessErr := s.deps.Users.ZoneAccess(r.Context(), user.ID, zone.ID)
			if accessErr != nil {
				s.internal(w, r, "resolving local zone access", accessErr)
				return
			}
			allowed = accessSufficient(access, permissions.AccessRead)
			canManage = accessSufficient(access, permissions.AccessWrite)
		}
		if !allowed {
			continue
		}
		view := zoneView(zone)
		view["remote"] = false
		view["can_manage"] = canManage
		if user == nil || !user.SystemAdmin {
			redactZoneInfrastructure(view)
		}
		views = append(views, view)
	}

	// Generic API keys are deliberately local credentials. They must never be
	// forwarded over Zoneforge instance connections or cause remote resources to
	// be loaded implicitly.
	if s.deps.Federation == nil || user == nil || APIKeyFrom(r.Context()) != nil {
		writeJSON(w, http.StatusOK, map[string]any{"zones": views})
		return
	}
	actor, err := s.federationActorForRequest(r)
	if err != nil {
		s.internal(w, r, "building federation actor", err)
		return
	}
	connections, err := s.deps.Federation.ListConnections(r.Context())
	if err != nil {
		s.internal(w, r, "listing federation connections", err)
		return
	}
	// The default list is deliberately cache-first. A slow or offline remote
	// instance must never delay local zones. The UI can explicitly request a
	// live refresh in the background and update only the remote rows afterwards.
	if r.URL.Query().Get("refresh_remote") == "1" || r.URL.Query().Get("refresh_remote") == "true" {
		s.refreshRemoteSnapshots(r.Context(), actor, connections)
		if refreshed, listErr := s.deps.Federation.ListConnections(r.Context()); listErr == nil {
			connections = refreshed
		}
	}
	for i := range connections {
		connection := &connections[i]
		cached, cacheErr := s.deps.Federation.CachedResources(r.Context(), connection.ID, actor, "zone")
		if cacheErr != nil {
			s.log.Warn("loading cached remote zones failed", "connection_id", connection.ID, "error", cacheErr)
			continue
		}
		for _, resource := range cached {
			view, allowed, viewErr := s.remoteZoneView(r.Context(), connection, actor, resource, user.ID)
			if viewErr != nil {
				s.log.Warn("building remote zone view failed", "connection_id", connection.ID, "error", viewErr)
				continue
			}
			if allowed {
				if !user.SystemAdmin {
					redactZoneInfrastructure(view)
				}
				views = append(views, view)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"zones": views})
}

func (s *Server) getRemoteZone(ctx context.Context, userID string, actor federation.Actor, ref federation.RemoteRef, refresh bool) (map[string]any, error) {
	connection, err := s.deps.Federation.ConnectionByID(ctx, ref.ConnectionID)
	if err != nil {
		return nil, err
	}
	allowed, err := s.deps.Federation.LocalRemoteAllowed(ctx, ref.ConnectionID, userID, ref.ObjectID, federation.AccessRead)
	if err != nil || !allowed {
		if err == nil {
			err = federation.ErrAccessDenied
		}
		return nil, err
	}
	if refresh {
		_, _ = s.refreshRemoteSnapshot(ctx, connection, actor)
		if current, currentErr := s.deps.Federation.ConnectionByID(ctx, ref.ConnectionID); currentErr == nil {
			connection = current
		}
	}
	cached, err := s.deps.Federation.CachedResource(ctx, ref.ConnectionID, actor, "zone", ref.ObjectID, ref.Route)
	if err != nil {
		if !refresh {
			if _, refreshErr := s.refreshRemoteSnapshot(ctx, connection, actor); refreshErr == nil {
				cached, err = s.deps.Federation.CachedResource(ctx, ref.ConnectionID, actor, "zone", ref.ObjectID, ref.Route)
			}
			if current, currentErr := s.deps.Federation.ConnectionByID(ctx, ref.ConnectionID); currentErr == nil {
				connection = current
			}
		}
		if err != nil {
			return nil, err
		}
	}
	view, _, err := s.remoteZoneView(ctx, connection, actor, *cached, userID)
	return view, err
}

func (s *Server) handleGetAnyZone(w http.ResponseWriter, r *http.Request) {
	ref, remote, err := federation.DecodeRemoteRef(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_remote_reference", err.Error())
		return
	}
	if !remote {
		s.handleGetManagedZone(w, r)
		return
	}
	if ref.Type != "zone" {
		writeError(w, r, http.StatusBadRequest, "invalid_remote_reference", i18n.TC(r.Context(), "registration.error.not_a_zone"))
		return
	}
	actor, err := s.federationActorForRequest(r)
	if err != nil {
		s.internal(w, r, "building federation actor", err)
		return
	}
	view, err := s.getRemoteZone(r.Context(), UserFrom(r.Context()).ID, actor, ref, false)
	if err == nil {
		if user := UserFrom(r.Context()); user == nil || !user.SystemAdmin {
			redactZoneInfrastructure(view)
		}
	}
	if err != nil {
		if errors.Is(err, federation.ErrAccessDenied) {
			writeError(w, r, http.StatusForbidden, "zone_access_denied", i18n.TC(r.Context(), "registration.error.remote_access_denied"))
			return
		}
		writeError(w, r, http.StatusBadGateway, "remote_zone_unavailable", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"zone": view})
}

func (s *Server) handleRefreshAnyZone(w http.ResponseWriter, r *http.Request) {
	ref, remote, err := federation.DecodeRemoteRef(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_remote_reference", err.Error())
		return
	}
	if !remote {
		s.handleRefreshZone(w, r)
		return
	}
	actor, err := s.federationActorForRequest(r)
	if err != nil {
		s.internal(w, r, "building federation actor", err)
		return
	}
	view, err := s.getRemoteZone(r.Context(), UserFrom(r.Context()).ID, actor, ref, true)
	if err == nil {
		if user := UserFrom(r.Context()); user == nil || !user.SystemAdmin {
			redactZoneInfrastructure(view)
		}
	}
	if err != nil {
		// A manual refresh explicitly asks for live data. A cached answer would
		// hide the fact that the remote endpoint is currently unreachable.
		writeError(w, r, http.StatusBadGateway, "remote_refresh_failed", err.Error())
		return
	}
	s.flushFederationQueue(r.Context(), ref.ConnectionID)
	writeJSON(w, http.StatusOK, map[string]any{"zone": view})
}

func (s *Server) handleManagedZoneRecords(w http.ResponseWriter, r *http.Request) {
	ref, remote, err := federation.DecodeRemoteRef(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_remote_reference", err.Error())
		return
	}
	if !remote {
		payload, _, err := s.managedZoneRecords(r.Context(), r.PathValue("id"))
		if err != nil {
			s.zoneError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"zone": payload})
		return
	}
	if ref.Type != "zone" {
		writeError(w, r, http.StatusBadRequest, "invalid_remote_reference", i18n.TC(r.Context(), "registration.error.not_a_zone"))
		return
	}
	actor, err := s.federationActorForRequest(r)
	if err != nil {
		s.internal(w, r, "building federation actor", err)
		return
	}
	allowed, err := s.deps.Federation.LocalRemoteAllowed(r.Context(), ref.ConnectionID,
		UserFrom(r.Context()).ID, ref.ObjectID, federation.AccessRead)
	if err != nil || !allowed {
		writeError(w, r, http.StatusForbidden, "zone_access_denied", i18n.TC(r.Context(), "registration.error.remote_access_denied"))
		return
	}
	connection, connectionErr := s.deps.Federation.ConnectionByID(r.Context(), ref.ConnectionID)
	if connectionErr == nil && connection.Status != "connected" {
		cached, cacheErr := s.deps.Federation.CachedResource(r.Context(), ref.ConnectionID, actor,
			"zone_records", ref.ObjectID, ref.Route)
		if cacheErr != nil {
			writeError(w, r, http.StatusServiceUnavailable, "remote_records_unavailable",
				i18n.TC(r.Context(), "api.error.remote_records_unavailable"))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"zone": json.RawMessage(cached.Payload), "revision": cached.Revision,
			"remote_stale": true, "remote_last_sync": cached.FetchedAt,
		})
		return
	}
	var response federation.ResourceResponse
	err = s.deps.Federation.DoRemote(r.Context(), ref.ConnectionID, http.MethodPost,
		"/api/federation/v1/zones/records", federation.ResourceRequest{
			Actor: actor, Route: ref.Route, ObjectID: ref.ObjectID,
		}, &response)
	if err == nil {
		_ = s.deps.Federation.UpsertCachedResource(r.Context(), ref.ConnectionID, actor, response.Resource, "", false)
		writeJSON(w, http.StatusOK, map[string]any{"zone": json.RawMessage(response.Resource.Payload), "revision": response.Resource.Revision, "remote_stale": false})
		return
	}
	cached, cacheErr := s.deps.Federation.CachedResource(r.Context(), ref.ConnectionID, actor,
		"zone_records", ref.ObjectID, ref.Route)
	if cacheErr != nil {
		writeRemoteFederationError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"zone": json.RawMessage(cached.Payload), "revision": cached.Revision,
		"remote_stale": true, "remote_last_sync": cached.FetchedAt,
	})
}

func (s *Server) handleManagedZoneRRset(w http.ResponseWriter, r *http.Request) {
	var change rrsetRequest
	if err := decodeJSON(w, r, &change); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	ref, remote, err := federation.DecodeRemoteRef(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_remote_reference", err.Error())
		return
	}
	if !remote {
		result, err := s.replaceManagedZoneRRset(r.Context(), r.PathValue("id"), change)
		if err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "record_write_failed", err.Error())
			return
		}
		s.audit(r, audit.Event{
			Action: "record.replaced", ObjectType: "zone", ObjectID: r.PathValue("id"), After: result,
		})
		writeJSON(w, http.StatusOK, result)
		return
	}
	actor, err := s.federationActorForRequest(r)
	if err != nil {
		s.internal(w, r, "building federation actor", err)
		return
	}
	allowed, err := s.deps.Federation.LocalRemoteAllowed(r.Context(), ref.ConnectionID,
		UserFrom(r.Context()).ID, ref.ObjectID, federation.AccessWrite)
	if err != nil || !allowed {
		writeError(w, r, http.StatusForbidden, "zone_access_denied", i18n.TC(r.Context(), "remote.error.write_access_denied"))
		return
	}
	connection, available := s.requireRemoteConnectionAvailable(w, r, ref.ConnectionID)
	if !available {
		return
	}
	if rrsetIdentityChanged(change) && !federation.SupportsCapability(connection.Capabilities, "records.rename") {
		writeError(w, r, http.StatusConflict, "remote_record_rename_unsupported",
			i18n.TC(r.Context(), "remote.error.rename_unsupported"))
		return
	}
	if change.Append && !federation.SupportsCapability(connection.Capabilities, "records.txt_append") {
		writeError(w, r, http.StatusConflict, "remote_txt_append_unsupported",
			i18n.TC(r.Context(), "api.error.remote_txt_append_unsupported"))
		return
	}
	if change.OriginalContent != nil && !federation.SupportsCapability(connection.Capabilities, "records.txt_value_edit") {
		writeError(w, r, http.StatusConflict, "remote_txt_value_edit_unsupported",
			i18n.TC(r.Context(), "remote.error.txt_edit_unsupported"))
		return
	}
	cached, cacheErr := s.deps.Federation.CachedResource(r.Context(), ref.ConnectionID, actor,
		"zone_records", ref.ObjectID, ref.Route)
	if cacheErr != nil {
		// Establish a real base revision before permitting an offline write.
		var read federation.ResourceResponse
		readErr := s.deps.Federation.DoRemote(r.Context(), ref.ConnectionID, http.MethodPost,
			"/api/federation/v1/zones/records", federation.ResourceRequest{
				Actor: actor, Route: ref.Route, ObjectID: ref.ObjectID,
			}, &read)
		if readErr != nil {
			writeError(w, r, http.StatusServiceUnavailable, "remote_base_revision_missing",
				i18n.TC(r.Context(), "api.error.remote_base_revision_missing"))
			return
		}
		_ = s.deps.Federation.UpsertCachedResource(r.Context(), ref.ConnectionID, actor, read.Resource, "", false)
		cached = &federation.CachedResource{Resource: read.Resource, ConnectionID: ref.ConnectionID}
	}
	request := federation.ResourceRequest{
		Actor: actor, Route: ref.Route, ObjectID: ref.ObjectID,
		BaseRevision: cached.Revision, Operation: "rrset.replace", Payload: change,
	}
	var response federation.ResourceResponse
	err = s.deps.Federation.DoRemote(r.Context(), ref.ConnectionID, http.MethodPut,
		"/api/federation/v1/zones/rrset", request, &response)
	if err == nil {
		_ = s.deps.Federation.UpsertCachedResource(r.Context(), ref.ConnectionID, actor, response.Resource, "", false)
		s.audit(r, audit.Event{
			Action: "remote.record_replaced", ObjectType: "remote_zone", ObjectID: ref.ObjectID,
			FederationConnectionID: ref.ConnectionID, FederationOriginInstanceUUID: response.Resource.OriginInstanceUUID,
			After: change,
		})
		writeJSON(w, http.StatusOK, map[string]any{"status": response.Status, "queued": false})
		return
	}
	if federation.IsConflictRemoteError(err) {
		s.refreshRemoteZoneRecords(r.Context(), ref.ConnectionID, actor, ref)
		writeError(w, r, http.StatusConflict, "remote_revision_conflict",
			i18n.TC(r.Context(), "remote.error.revision_conflict"))
		return
	}
	if !federation.IsTemporaryRemoteError(err) {
		writeRemoteFederationError(w, r, err)
		return
	}
	queue, queueErr := s.deps.Federation.QueueOperation(r.Context(), ref.ConnectionID, actor,
		ref.Route, "zone", ref.ObjectID, "rrset.replace", change, cached.Revision)
	if queueErr != nil {
		s.internal(w, r, "queueing remote record change", queueErr)
		return
	}
	s.audit(r, audit.Event{
		Action: "remote.record_queued", ObjectType: "remote_zone", ObjectID: ref.ObjectID,
		FederationConnectionID: ref.ConnectionID, After: change,
		Message: "remote instance unavailable; change queued with optimistic revision",
	})
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status": "queued", "queued": true, "queue_id": queue.ID,
		"message": i18n.TC(r.Context(), "remote.change_queued"),
	})
}

func (s *Server) handleManagedZonePush(w http.ResponseWriter, r *http.Request) {
	ref, remote, err := federation.DecodeRemoteRef(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_remote_reference", err.Error())
		return
	}
	if !remote {
		zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id"))
		if err != nil {
			s.zoneError(w, r, err)
			return
		}
		if zone.ClusterID != "" {
			op, err := s.deps.Orchestrator.SynchroniseCluster(r.Context(), s.actor(r), zone.ClusterID)
			if err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "zone_push_failed", err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"operation": op})
			return
		}
		primary, err := s.deps.Zones.PrimaryPlacement(r.Context(), zone.ID)
		if err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "zone_push_failed", err.Error())
			return
		}
		node, err := s.deps.Nodes.ByID(r.Context(), primary.NodeID)
		if err != nil {
			s.internal(w, r, "loading primary node", err)
			return
		}
		client, err := s.deps.Nodes.Client(node)
		if err != nil {
			s.internal(w, r, "building primary client", err)
			return
		}
		if err := client.Notify(r.Context(), zone.Name); err != nil {
			writeError(w, r, http.StatusBadGateway, "zone_push_failed", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "pushed", "message": i18n.TC(r.Context(), "remote.notify_sent")})
		return
	}
	actor, err := s.federationActorForRequest(r)
	if err != nil {
		s.internal(w, r, "building federation actor", err)
		return
	}
	allowed, err := s.deps.Federation.LocalRemoteAllowed(r.Context(), ref.ConnectionID,
		UserFrom(r.Context()).ID, ref.ObjectID, federation.AccessWrite)
	if err != nil || !allowed {
		writeError(w, r, http.StatusForbidden, "zone_access_denied", i18n.TC(r.Context(), "remote.error.write_access_denied"))
		return
	}
	if _, available := s.requireRemoteConnectionAvailable(w, r, ref.ConnectionID); !available {
		return
	}
	var response federation.ResourceResponse
	if err := s.deps.Federation.DoRemote(r.Context(), ref.ConnectionID, http.MethodPost,
		"/api/federation/v1/zones/push", federation.ResourceRequest{
			Actor: actor, Route: ref.Route, ObjectID: ref.ObjectID,
		}, &response); err != nil {
		writeRemoteFederationError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": response.Status, "message": response.Message})
}

func (s *Server) refreshRemoteZoneRecords(ctx context.Context, connectionID string, actor federation.Actor, ref federation.RemoteRef) {
	var response federation.ResourceResponse
	if err := s.deps.Federation.DoRemote(ctx, connectionID, http.MethodPost,
		"/api/federation/v1/zones/records", federation.ResourceRequest{
			Actor: actor, Route: ref.Route, ObjectID: ref.ObjectID,
		}, &response); err == nil {
		_ = s.deps.Federation.UpsertCachedResource(ctx, connectionID, actor, response.Resource, "", false)
	}
}

func (s *Server) flushFederationQueue(ctx context.Context, connectionID string) {
	entries, err := s.deps.Federation.ListQueue(ctx)
	if err != nil {
		s.log.Warn("listing federation queue failed", "error", err)
		return
	}
	for _, entry := range entries {
		if entry.ConnectionID != connectionID || entry.Status != "queued" || entry.Operation != "rrset.replace" {
			continue
		}
		var payload rrsetRequest
		if err := json.Unmarshal([]byte(entry.Payload), &payload); err != nil {
			_ = s.deps.Federation.SetQueueResult(ctx, entry.ID, "discarded", "queued payload is invalid")
			continue
		}
		var response federation.ResourceResponse
		err := s.deps.Federation.DoRemote(ctx, entry.ConnectionID, http.MethodPut,
			"/api/federation/v1/zones/rrset", federation.ResourceRequest{
				Actor: entry.Actor, Route: entry.Route, ObjectID: entry.RemoteObjectID,
				BaseRevision: entry.BaseRevision, Operation: entry.Operation, Payload: payload,
			}, &response)
		switch {
		case err == nil:
			_ = s.deps.Federation.SetQueueResult(ctx, entry.ID, "applied", "applied after reconnect")
			_ = s.deps.Federation.UpsertCachedResource(ctx, entry.ConnectionID, entry.Actor, response.Resource, "", false)
		case federation.IsConflictRemoteError(err):
			_ = s.deps.Federation.SetQueueResult(ctx, entry.ID, "discarded", "remote revision changed; remote state won")
			ref := federation.RemoteRef{ConnectionID: entry.ConnectionID, Route: entry.Route, Type: "zone", ObjectID: entry.RemoteObjectID}
			s.refreshRemoteZoneRecords(ctx, entry.ConnectionID, entry.Actor, ref)
		case federation.IsTemporaryRemoteError(err):
			_ = s.deps.Federation.SetQueueResult(ctx, entry.ID, "queued", err.Error())
			return
		default:
			_ = s.deps.Federation.SetQueueResult(ctx, entry.ID, "discarded", err.Error())
		}
	}
}

func remoteZoneName(view map[string]any) string {
	if value, ok := view["name"].(string); ok {
		return strings.TrimSpace(value)
	}
	return ""
}

var _ = zones.ErrNotFound
