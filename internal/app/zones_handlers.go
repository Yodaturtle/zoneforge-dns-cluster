package app

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"zoneforge/internal/audit"
	"zoneforge/internal/clusters"
	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/federation"
	"zoneforge/internal/i18n"
	"zoneforge/internal/records"
	"zoneforge/internal/zones"
)

// --- Clusters -------------------------------------------------------------

func (s *Server) handleListClusters(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Clusters.List(r.Context())
	if err != nil {
		s.internal(w, r, "listing clusters", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"clusters": list})
}

type clusterRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Color       string `json:"color"`
}

func (s *Server) handleCreateCluster(w http.ResponseWriter, r *http.Request) {
	var req clusterRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	cluster, err := s.deps.Clusters.Create(r.Context(), req.Name, req.Description, req.Color)
	if err != nil {
		if errors.Is(err, clusters.ErrNameTaken) {
			writeError(w, r, http.StatusConflict, "name_taken", i18n.TC(r.Context(), "clusters.error.name_taken"))
			return
		}
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_cluster", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "cluster.created", ObjectType: "cluster", ObjectID: cluster.ID,
		ObjectLabel: cluster.Name, After: map[string]any{"name": cluster.Name},
	})
	writeJSON(w, http.StatusCreated, map[string]any{"cluster": cluster})
}

func (s *Server) handleGetCluster(w http.ResponseWriter, r *http.Request) {
	cluster, err := s.deps.Clusters.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.clusterError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cluster": cluster})
}

func (s *Server) handleDeleteCluster(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cluster, err := s.deps.Clusters.ByID(r.Context(), id)
	if err != nil {
		s.clusterError(w, r, err)
		return
	}

	zonesInCluster, err := s.deps.Zones.ListByCluster(r.Context(), id)
	if err != nil {
		s.internal(w, r, "checking cluster zones", err)
		return
	}
	if len(zonesInCluster) > 0 {
		writeError(w, r, http.StatusConflict, "cluster_not_empty",
			i18n.TC(r.Context(), "api.error.cluster_not_empty"))
		return
	}

	if err := s.deps.Clusters.Delete(r.Context(), id); err != nil {
		s.clusterError(w, r, err)
		return
	}

	s.audit(r, audit.Event{
		Action: "cluster.deleted", ObjectType: "cluster", ObjectID: id,
		ObjectLabel: cluster.Name,
		Message:     "empty cluster removed",
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

type clusterMemberRequest struct {
	NodeID string `json:"node_id"`
}

// handleAddClusterNode adds a node and sets it up directly for all zones of
// the cluster.
//
// A cluster states "these nodes carry the same zones". Having to click for
// every zone afterwards would make it a list, not a cluster.
func (s *Server) handleAddClusterNode(w http.ResponseWriter, r *http.Request) {
	var req clusterMemberRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	clusterID := r.PathValue("id")
	if _, err := s.deps.Clusters.ByID(r.Context(), clusterID); err != nil {
		s.clusterError(w, r, err)
		return
	}
	node, err := s.deps.Nodes.ByID(r.Context(), req.NodeID)
	if err != nil {
		writeError(w, r, http.StatusNotFound, "node_not_found", i18n.TC(r.Context(), "nodes.error.not_found"))
		return
	}

	if err := s.deps.Clusters.AddNode(r.Context(), clusterID, node.ID); err != nil {
		if errors.Is(err, clusters.ErrNodeInOtherCluster) {
			writeError(w, r, http.StatusConflict, "node_in_other_cluster",
				i18n.TC(r.Context(), "api.error.node_in_other_cluster", i18n.P{"node": node.Name}))
			return
		}
		s.internal(w, r, "adding cluster member", err)
		return
	}

	s.audit(r, audit.Event{
		Action: "cluster.node_added", ObjectType: "cluster", ObjectID: clusterID,
		ObjectLabel: node.Name, After: map[string]any{"node": node.Name},
	})

	// A cluster states "these nodes carry the same zones". The new node
	// therefore gets all zones of its cluster as secondary right away.
	//
	// provision=false allows adding only, for example when a node is to be
	// prepared first.
	if r.URL.Query().Get("provision") == "false" {
		writeJSON(w, http.StatusOK, map[string]string{"status": "added"})
		return
	}

	operation, err := s.deps.Orchestrator.ProvisionClusterNode(r.Context(),
		s.actor(r), clusterID, node.ID)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "added",
			"note":   i18n.TC(r.Context(), "clusters.join.zones_not_set_up", i18n.P{"reason": err.Error()}),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status": "added", "operation": operation,
	})
}

// handleSynchroniseCluster restores the intended state of a cluster.
//
// The copy on the cluster primary is authoritative. What can be repaired
// safely is repaired; what needs a decision is reported.
func (s *Server) handleCheckCluster(w http.ResponseWriter, r *http.Request) {
	clusterID := r.PathValue("id")
	if _, err := s.deps.Clusters.ByID(r.Context(), clusterID); err != nil {
		s.clusterError(w, r, err)
		return
	}

	operation, err := s.deps.Orchestrator.CheckCluster(r.Context(), s.actor(r), clusterID)
	if err != nil {
		message := i18n.TC(r.Context(), "operations.check_incomplete")
		if operation != nil && operation.Message != "" {
			message = operation.Message
		}
		writeError(w, r, http.StatusUnprocessableEntity, "cluster_check_failed", message)
		return
	}

	s.audit(r, audit.Event{
		Action: "cluster.checked", ObjectType: "cluster", ObjectID: clusterID,
		Message: operation.Message,
	})
	writeJSON(w, http.StatusOK, map[string]any{"operation": operation})
}

func (s *Server) handleSynchroniseCluster(w http.ResponseWriter, r *http.Request) {
	clusterID := r.PathValue("id")
	if _, err := s.deps.Clusters.ByID(r.Context(), clusterID); err != nil {
		s.clusterError(w, r, err)
		return
	}

	operation, err := s.deps.Orchestrator.SynchroniseCluster(r.Context(), s.actor(r), clusterID)
	if err != nil {
		message := i18n.TC(r.Context(), "operations.check_incomplete")
		if operation != nil {
			message = operation.Message
		}
		writeError(w, r, http.StatusUnprocessableEntity, "cluster_check_failed", message)
		return
	}

	s.audit(r, audit.Event{
		Action: "cluster.synchronised", ObjectType: "cluster", ObjectID: clusterID,
		Message: operation.Message,
	})
	writeJSON(w, http.StatusOK, map[string]any{"operation": operation})
}

type clusterTSIGRequest struct {
	// Enabled switches transfer protection for this cluster on or off.
	Enabled bool `json:"enabled"`
	// KeyID uses an existing key. Empty creates a new one.
	KeyID string `json:"key_id"`
	// Name for a newly created key.
	Name string `json:"name"`
}

// handleClusterTSIG switches the transfer protection of a cluster.
//
// For the administrator the key belongs to the cluster: one question, not
// one per node and zone. That PowerDNS binds it per zone is hidden by
// Zoneforge.
func (s *Server) handleClusterTSIG(w http.ResponseWriter, r *http.Request) {
	clusterID := r.PathValue("id")

	cluster, err := s.deps.Clusters.ByID(r.Context(), clusterID)
	if err != nil {
		s.clusterError(w, r, err)
		return
	}

	var req clusterTSIGRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body",
			i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	if !req.Enabled {
		empty := ""
		if _, err := s.deps.Clusters.UpdateSettings(r.Context(), clusterID,
			clusters.UpdateInput{TSIGKeyID: &empty}); err != nil {
			s.internal(w, r, "disabling cluster tsig", err)
			return
		}

		// Unbind the key from every zone of the cluster, so transfers no
		// longer require it. The key stays installed on the nodes.
		var problems []string
		if clusterZones, err := s.deps.Zones.ListByCluster(r.Context(), clusterID); err == nil {
			for _, zone := range clusterZones {
				if zone.ManagementMode != zones.ModeManaged {
					continue
				}
				nodeIDs := make([]string, 0, len(zone.Placements))
				for _, placement := range zone.Placements {
					nodeIDs = append(nodeIDs, placement.NodeID)
				}
				for _, problem := range s.deps.TSIG.ClearZone(r.Context(), zone.Name, nodeIDs) {
					problems = append(problems, zone.Display()+" · "+problem)
				}
			}
		} else {
			problems = append(problems, err.Error())
		}

		s.audit(r, audit.Event{
			Action: "cluster.tsig_disabled", ObjectType: "cluster", ObjectID: clusterID,
			ObjectLabel: cluster.Name,
		})

		note := i18n.TC(r.Context(), "clusters.tsig.disabled_note")
		if len(problems) > 0 {
			note = i18n.TC(r.Context(), "clusters.tsig.disabled_partial", i18n.P{"reason": strings.Join(problems, "; ")})
		}
		writeJSON(w, http.StatusOK, map[string]any{"note": note, "problems": problems})
		return
	}

	if cluster.PrimaryNodeID == "" {
		writeError(w, r, http.StatusUnprocessableEntity, "no_primary",
			i18n.TC(r.Context(), "clusters.tsig.no_primary"))
		return
	}

	keyID := req.KeyID
	if keyID == "" {
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = "cluster-" + strings.ToLower(cluster.Name)
		}

		// Switching on again reuses the key of the same name instead of
		// failing on it.
		if existing, err := s.deps.TSIG.List(r.Context()); err == nil {
			for _, key := range existing {
				if strings.EqualFold(key.Name, name) {
					keyID = key.ID
					break
				}
			}
		}
	}
	if keyID == "" {
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = "cluster-" + strings.ToLower(cluster.Name)
		}

		key, err := s.deps.TSIG.Create(r.Context(), name, "hmac-sha256",
			i18n.TC(r.Context(), "clusters.tsig.description", i18n.P{"cluster": cluster.Name}), cluster.PrimaryNodeID)
		if err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "tsig_create_failed", err.Error())
			return
		}
		keyID = key.ID
	}

	if _, err := s.deps.Clusters.UpdateSettings(r.Context(), clusterID,
		clusters.UpdateInput{TSIGKeyID: &keyID}); err != nil {
		s.internal(w, r, "enabling cluster tsig", err)
		return
	}

	// Installing and attaching it to all zones is done by synchronisation -
	// it can do that anyway and must, because a node joining later takes the
	// same path.
	operation, err := s.deps.Orchestrator.SynchroniseCluster(r.Context(), s.actor(r), clusterID)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"key_id": keyID,
			"note":   i18n.TC(r.Context(), "clusters.tsig.distribution_failed", i18n.P{"reason": err.Error()}),
		})
		return
	}

	s.audit(r, audit.Event{
		Action: "cluster.tsig_enabled", ObjectType: "cluster", ObjectID: clusterID,
		ObjectLabel: cluster.Name, Message: operation.Message,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"key_id": keyID, "operation": operation,
	})
}

type joinRequest struct {
	NodeID     string `json:"node_id"`
	AdoptZones bool   `json:"adopt_zones"`
}

// handlePreviewJoin reports what adding a node would mean.
//
// Changes nothing. Adding a standalone node with zones of its own ends with
// those zones being deleted there - that belongs on the screen beforehand,
// with names.
func (s *Server) handlePreviewJoin(w http.ResponseWriter, r *http.Request) {
	var req joinRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body",
			i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	preview, err := s.deps.Orchestrator.PreviewJoin(r.Context(), req.NodeID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "preview_failed", err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"preview": preview})
}

// handleJoinCluster adds a node as secondary.
func (s *Server) handleJoinCluster(w http.ResponseWriter, r *http.Request) {
	var req joinRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body",
			i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	operation, err := s.deps.Orchestrator.JoinCluster(r.Context(), s.actor(r),
		req.NodeID, r.PathValue("id"), req.AdoptZones)
	if err != nil {
		message := i18n.TC(r.Context(), "clusters.join.failed")
		if operation != nil {
			message = operation.Message
		}
		writeError(w, r, http.StatusUnprocessableEntity, "join_failed", message)
		return
	}

	s.audit(r, audit.Event{
		Action: "cluster.node_joined", ObjectType: "cluster", ObjectID: r.PathValue("id"),
		Message: operation.Message,
	})
	writeJSON(w, http.StatusOK, map[string]any{"operation": operation})
}

func (s *Server) handleRemoveClusterNode(w http.ResponseWriter, r *http.Request) {
	clusterID := r.PathValue("id")
	nodeID := r.PathValue("nodeId")

	if err := s.deps.Clusters.RemoveNode(r.Context(), clusterID, nodeID); err != nil {
		if errors.Is(err, clusters.ErrNotMember) {
			writeError(w, r, http.StatusNotFound, "not_member", i18n.TC(r.Context(), "api.error.not_member"))
			return
		}
		s.internal(w, r, "removing cluster member", err)
		return
	}

	// Zones already placed on that node stay there; membership is bookkeeping.
	s.audit(r, audit.Event{
		Action: "cluster.node_removed", ObjectType: "cluster", ObjectID: clusterID,
		Before:  map[string]any{"node_id": nodeID},
		Message: "membership removed; existing zone placements were not changed",
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

func (s *Server) clusterError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, clusters.ErrNotFound) {
		writeError(w, r, http.StatusNotFound, "cluster_not_found", i18n.TC(r.Context(), "api.error.cluster_not_found"))
		return
	}
	s.internal(w, r, "cluster operation", err)
}

// --- Zones ----------------------------------------------------------------

func redactZoneInfrastructure(view map[string]any) {
	view["placements"] = []any{}
	view["cluster_id"] = ""
	view["infrastructure_hidden"] = true
	delete(view, "cluster_name")
	delete(view, "remote_instance_name")
	delete(view, "remote_origin_instance_uuid")
	delete(view, "remote_last_sync")
	delete(view, "remote_revision")
}

func zoneView(zone *zones.Zone) map[string]any {
	inSync := true
	for _, placement := range zone.Placements {
		if !placement.InSync() {
			inSync = false
		}
	}

	return map[string]any{
		"id":              zone.ID,
		"name":            zone.Display(),
		"missing_since":   zone.MissingSince,
		"description":     zone.Description,
		"cluster_id":      zone.ClusterID,
		"management_mode": zone.ManagementMode,
		"dnssec_state":    zone.DNSSECState,
		"placements":      zone.Placements,
		"in_sync":         inSync,
	}
}

type createZoneRequest struct {
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	ClusterID     string   `json:"cluster_id"`
	PrimaryNodeID string   `json:"primary_node_id"`
	Nameservers   []string `json:"nameservers"`
}

func (s *Server) zoneSOADefaults(ctx context.Context) records.SOADefaults {
	defaults := records.RecommendedSOADefaults()
	stored, err := s.loadSettings(ctx)
	if err != nil {
		return defaults
	}

	read := func(key string, fallback int) int {
		raw := strings.TrimSpace(stored[key])
		if raw == "" {
			return fallback
		}
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 {
			return fallback
		}
		return value
	}

	defaults.TTL = read("soa.ttl", defaults.TTL)
	defaults.Refresh = read("soa.refresh", defaults.Refresh)
	defaults.Retry = read("soa.retry", defaults.Retry)
	defaults.Expire = read("soa.expire", defaults.Expire)
	defaults.NegativeTTL = read("soa.negative_ttl", defaults.NegativeTTL)
	return defaults
}

func (s *Server) resolveCreateZoneRequest(ctx context.Context, req *createZoneRequest) error {
	if req.ClusterID == "" {
		return errors.New(i18n.TC(ctx, "zones.error.cluster_required"))
	}

	cluster, err := s.deps.Clusters.ByID(ctx, req.ClusterID)
	if err != nil {
		return err
	}
	req.PrimaryNodeID = cluster.PrimaryNodeID
	if len(req.Nameservers) == 0 {
		for _, line := range strings.Split(cluster.DefaultNameservers, "\n") {
			if trimmed := strings.TrimSpace(line); trimmed != "" {
				req.Nameservers = append(req.Nameservers, trimmed)
			}
		}
	}
	return nil
}

func (s *Server) handleCreateManagedZone(w http.ResponseWriter, r *http.Request) {
	var req createZoneRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	canonicalName, err := normalize.CanonicalZoneName(req.Name)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_zone_name",
			i18n.TC(r.Context(), "api.error.invalid_zone_name"))
		return
	}
	req.Name = canonicalName

	if ref, remote, err := federation.DecodeRemoteRef(req.ClusterID); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_remote_reference", err.Error())
		return
	} else if remote {
		if ref.Type != "cluster" {
			writeError(w, r, http.StatusBadRequest, "invalid_remote_reference", i18n.TC(r.Context(), "registration.error.not_a_cluster"))
			return
		}
		s.handleCreateRemoteZone(w, r, req, ref)
		return
	}

	if err := s.resolveCreateZoneRequest(r.Context(), &req); err != nil {
		if errors.Is(err, clusters.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "cluster_not_found", i18n.TC(r.Context(), "api.error.cluster_not_found"))
			return
		}
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_zone_target", err.Error())
		return
	}

	if req.PrimaryNodeID == "" {
		writeError(w, r, http.StatusUnprocessableEntity, "no_primary",
			i18n.TC(r.Context(), "zones.error.cluster_no_primary"))
		return
	}

	operation, zone, err := s.deps.Orchestrator.CreateInCluster(r.Context(), s.actor(r), zones.CreateZoneInput{
		Name: req.Name, Description: req.Description, ClusterID: req.ClusterID,
		PrimaryNodeID: req.PrimaryNodeID, Nameservers: req.Nameservers,
		SOA: s.zoneSOADefaults(r.Context()),
	})
	if err != nil {
		message := i18n.TC(r.Context(), "zones.create.failed")
		if operation != nil && operation.Message != "" {
			message = operation.Message
		}
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error": map[string]string{
				"code": "zone_creation_failed", "message": message,
				"request_id": RequestIDFrom(r.Context()),
			},
			"operation": operation,
		})
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.created", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(),
		After: map[string]any{
			"cluster_id": req.ClusterID, "primary_node_id": req.PrimaryNodeID,
			"nameservers": req.Nameservers,
		},
	})

	writeJSON(w, http.StatusCreated, map[string]any{
		"zone": zoneView(zone), "operation": operation,
	})
}

func (s *Server) handleGetManagedZone(w http.ResponseWriter, r *http.Request) {
	zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.zoneError(w, r, err)
		return
	}
	view := zoneView(zone)
	view["can_manage"] = s.canManageLocalZone(r, zone.ID)
	if actor := UserFrom(r.Context()); actor == nil || !actor.SystemAdmin {
		redactZoneInfrastructure(view)
	}
	writeJSON(w, http.StatusOK, map[string]any{"zone": view})
}

// handleRefreshZone asks every node what it currently has. This is the button
// an operator presses when the interface and reality seem to disagree.
func (s *Server) handleRefreshZone(w http.ResponseWriter, r *http.Request) {
	zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.zoneError(w, r, err)
		return
	}

	if err := s.deps.Orchestrator.Refresh(r.Context(), zone); err != nil {
		s.internal(w, r, "refreshing zone", err)
		return
	}

	fresh, err := s.deps.Zones.ByID(r.Context(), zone.ID)
	if err != nil {
		s.zoneError(w, r, err)
		return
	}
	view := zoneView(fresh)
	view["can_manage"] = s.canManageLocalZone(r, fresh.ID)
	if actor := UserFrom(r.Context()); actor == nil || !actor.SystemAdmin {
		redactZoneInfrastructure(view)
	}
	writeJSON(w, http.StatusOK, map[string]any{"zone": view})
}

type placementRequest struct {
	NodeID     string `json:"node_id"`
	DeleteData bool   `json:"delete_data"`
}

func (s *Server) handleAddSecondary(w http.ResponseWriter, r *http.Request) {
	// For a zone in a cluster, membership decides where it lives. A secondary
	// added by hand would be a placement the next cluster reconciliation does
	// not recognise as intended - and the next node joining would create a
	// second way to the same thing.
	if zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id")); err == nil &&
		zone.ClusterID != "" {
		writeError(w, r, http.StatusConflict, "zone_in_cluster",
			i18n.TC(r.Context(), "api.error.zone_in_cluster"))
		return
	}

	var req placementRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	operation, err := s.deps.Orchestrator.AddSecondary(r.Context(), s.actor(r),
		r.PathValue("id"), req.NodeID)
	if err != nil {
		message := i18n.TC(r.Context(), "zones.secondary.add_failed")
		if operation != nil {
			message = operation.Message
		}
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error": map[string]string{
				"code": "add_secondary_failed", "message": message,
				"request_id": RequestIDFrom(r.Context()),
			},
			"operation": operation,
		})
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.secondary_added", ObjectType: "zone", ObjectID: r.PathValue("id"),
		ObjectLabel: operation.ObjectLabel, After: map[string]any{"node_id": req.NodeID},
	})
	writeJSON(w, http.StatusOK, map[string]any{"operation": operation})
}

func (s *Server) handleRemoveSecondary(w http.ResponseWriter, r *http.Request) {
	var req placementRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.zoneError(w, r, err)
		return
	}
	if zone.ClusterID != "" {
		writeError(w, r, http.StatusConflict, "cluster_managed_topology",
			i18n.TC(r.Context(), "zones.error.cluster_managed_roles"))
		return
	}

	operation, err := s.deps.Orchestrator.RemoveSecondary(r.Context(), s.actor(r),
		r.PathValue("id"), r.PathValue("nodeId"), req.DeleteData)
	if err != nil {
		message := i18n.TC(r.Context(), "zones.secondary.remove_failed")
		if operation != nil {
			message = operation.Message
		}
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error": map[string]string{
				"code": "remove_secondary_failed", "message": message,
				"request_id": RequestIDFrom(r.Context()),
			},
			"operation": operation,
		})
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.secondary_removed", ObjectType: "zone", ObjectID: r.PathValue("id"),
		ObjectLabel: operation.ObjectLabel,
		Before:      map[string]any{"node_id": r.PathValue("nodeId")},
		Message:     deleteNote(req.DeleteData),
	})
	writeJSON(w, http.StatusOK, map[string]any{"operation": operation})
}

func deleteNote(deleted bool) string {
	if deleted {
		return "zone data deleted on that node"
	}
	return "zone data kept on that node"
}

// handleDeleteManagedZone removes a zone. Two very different things hide
// behind one verb, so the caller has to say which one it means.
func (s *Server) handleDeleteManagedZone(w http.ResponseWriter, r *http.Request) {
	zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.zoneError(w, r, err)
		return
	}

	// delete_data=true means: delete on all nodes. Without it only the
	// bookkeeping changes, and the zone keeps being served.
	deleteData := r.URL.Query().Get("delete_data") == "true"

	if !deleteData {
		if err := s.deps.Zones.Delete(r.Context(), zone.ID); err != nil {
			s.zoneError(w, r, err)
			return
		}

		s.audit(r, audit.Event{
			Action: "zone.unmanaged", ObjectType: "zone", ObjectID: zone.ID,
			ObjectLabel: zone.Display(),
			Message:     "zone removed from Zoneforge; DNS data on the nodes was not touched",
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "removed",
			"note":   i18n.TC(r.Context(), "zones.delete.node_data_unchanged"),
		})
		return
	}

	operation, err := s.deps.Orchestrator.DeleteEverywhere(r.Context(), s.actor(r), zone.ID)
	if err != nil {
		message := i18n.TC(r.Context(), "zones.delete.failed")
		if operation != nil {
			message = operation.Message
		}
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error": map[string]string{
				"code": "delete_failed", "message": message,
				"request_id": RequestIDFrom(r.Context()),
			},
			"operation": operation,
		})
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.deleted", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(),
		Message:     "zone deleted on every node and removed from Zoneforge",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "deleted", "operation": operation,
	})
}

// --- Discovery ------------------------------------------------------------

func (s *Server) handleDiscoverZones(w http.ResponseWriter, r *http.Request) {
	found, problems, err := s.deps.Orchestrator.Discover(r.Context())
	if err != nil {
		s.internal(w, r, "discovering zones", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"discovered": found,
		"problems":   problems,
	})
}

type adoptRequest struct {
	Name           string `json:"name"`
	ClusterID      string `json:"cluster_id"`
	ManagementMode string `json:"management_mode"`
}

func (s *Server) handleAdoptZone(w http.ResponseWriter, r *http.Request) {
	var req adoptRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	if strings.TrimSpace(req.ClusterID) == "" {
		writeError(w, r, http.StatusUnprocessableEntity, "cluster_required",
			i18n.TC(r.Context(), "zones.adopt.cluster_required"))
		return
	}

	zone, err := s.deps.Orchestrator.Adopt(r.Context(), s.actor(r),
		req.Name, req.ClusterID, req.ManagementMode)
	if err != nil {
		if errors.Is(err, zones.ErrNameTaken) {
			writeError(w, r, http.StatusConflict, "already_managed",
				i18n.TC(r.Context(), "api.error.already_managed"))
			return
		}
		if errors.Is(err, zones.ErrAdoptPrimaryMismatch) {
			writeError(w, r, http.StatusUnprocessableEntity, "adopt_primary_mismatch",
				i18n.TC(r.Context(), "zones.adopt.primary_mismatch"))
			return
		}
		writeError(w, r, http.StatusUnprocessableEntity, "adopt_failed", err.Error())
		return
	}

	// Adoption changes nothing on the nodes. It only means Zoneforge is now
	// allowed to look - and, in managed mode, to act.
	s.audit(r, audit.Event{
		Action: "zone.adopted", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(),
		After:       map[string]any{"management_mode": zone.ManagementMode},
		Message:     "existing zone adopted; no DNS data was changed",
	})
	writeJSON(w, http.StatusCreated, map[string]any{"zone": zoneView(zone)})
}

// --- Promotion and reconciliation -----------------------------------------

type promoteRequest struct {
	NodeID string `json:"node_id"`
	Force  bool   `json:"force"`
}

// handlePromotePrimary moves the writable copy to another node. There is no
// automatic failover: an unreachable primary and a partitioned network look
// identical from here, and guessing wrong produces two writable copies.
func (s *Server) handlePromotePrimary(w http.ResponseWriter, r *http.Request) {
	var req promoteRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.zoneError(w, r, err)
		return
	}
	if zone.ClusterID != "" {
		writeError(w, r, http.StatusConflict, "cluster_managed_topology",
			i18n.TC(r.Context(), "zones.error.cluster_managed_primary"))
		return
	}

	operation, err := s.deps.Orchestrator.PromotePrimary(r.Context(), s.actor(r),
		r.PathValue("id"), req.NodeID, req.Force)
	if err != nil {
		message := i18n.TC(r.Context(), "zones.primary_change.failed")
		if operation != nil {
			message = operation.Message
		}
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error": map[string]string{
				"code": "promotion_failed", "message": message,
				"request_id": RequestIDFrom(r.Context()),
			},
			"operation": operation,
		})
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.primary_promoted", ObjectType: "zone", ObjectID: r.PathValue("id"),
		ObjectLabel: operation.ObjectLabel,
		After:       map[string]any{"new_primary_node_id": req.NodeID, "forced": req.Force},
	})
	writeJSON(w, http.StatusOK, map[string]any{"operation": operation})
}

func (s *Server) handleAnalyseZone(w http.ResponseWriter, r *http.Request) {
	zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.zoneError(w, r, err)
		return
	}

	findings, err := s.deps.Orchestrator.Analyse(r.Context(), zone)
	if err != nil {
		s.internal(w, r, "analysing zone", err)
		return
	}

	repairable := 0
	for _, finding := range findings {
		if finding.Repairable {
			repairable++
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"zone": zone.Display(), "findings": findings, "repairable": repairable,
	})
}

func (s *Server) handleRepairZone(w http.ResponseWriter, r *http.Request) {
	operation, err := s.deps.Orchestrator.Repair(r.Context(), s.actor(r), r.PathValue("id"))
	if err != nil {
		message := i18n.TC(r.Context(), "zones.repair.failed")
		if operation != nil {
			message = operation.Message
		}
		writeError(w, r, http.StatusUnprocessableEntity, "repair_failed", message)
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.repaired", ObjectType: "zone", ObjectID: r.PathValue("id"),
		ObjectLabel: operation.ObjectLabel, Message: operation.Message,
	})
	writeJSON(w, http.StatusOK, map[string]any{"operation": operation})
}

type moveRequest struct {
	ClusterID string `json:"cluster_id"`
}

func (s *Server) handleMoveZoneToCluster(w http.ResponseWriter, r *http.Request) {
	var req moveRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	if req.ClusterID == "" {
		writeError(w, r, http.StatusUnprocessableEntity, "cluster_required",
			i18n.TC(r.Context(), "zones.error.managed_cluster_required"))
		return
	}

	zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.zoneError(w, r, err)
		return
	}
	if zone.ClusterID == req.ClusterID {
		writeJSON(w, http.StatusOK, map[string]string{"status": "unchanged"})
		return
	}

	if err := s.deps.Orchestrator.MoveToCluster(r.Context(), s.actor(r),
		r.PathValue("id"), req.ClusterID); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "move_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.moved_to_cluster", ObjectType: "zone", ObjectID: r.PathValue("id"),
		After:   map[string]any{"cluster_id": req.ClusterID},
		Message: "cluster assignment changed; target members provisioned without deleting old DNS copies",
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "moved"})
}

// handleRecordTypes tells the interface which editors it can offer.
func (s *Server) handleRecordTypes(w http.ResponseWriter, r *http.Request) {
	defaultTTL, err := strconv.Atoi(strings.TrimSpace(s.SettingValue(r.Context(), "ui.default_ttl")))
	if err != nil || defaultTTL < 1 {
		defaultTTL = 300
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"types": records.SupportedTypes(r.Context()), "default_ttl": defaultTTL,
	})
}

// --- Operations -----------------------------------------------------------

func (s *Server) handleListOperations(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Operations.List(r.Context(), 50)
	if err != nil {
		s.internal(w, r, "listing operations", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"operations": list})
}

func (s *Server) handleGetOperation(w http.ResponseWriter, r *http.Request) {
	operation, err := s.deps.Operations.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "operation_not_found",
			i18n.TC(r.Context(), "api.error.operation_not_found"))
		return
	}

	// Explicit operation.read API keys and system administrators may inspect
	// the full diagnostic trail. Ordinary users may poll operations they
	// started themselves (or that belong to one of their zones), but step-level
	// node information remains infrastructure data and is therefore redacted.
	if APIKeyFrom(r.Context()) == nil {
		user := UserFrom(r.Context())
		if user == nil {
			unauthorized(w, r)
			return
		}
		if !user.SystemAdmin {
			allowed := operation.ActorUserID != "" && operation.ActorUserID == user.ID
			if !allowed && operation.ObjectType == "zone" && operation.ObjectID != "" {
				allowed = s.canAccessLocalZone(r, operation.ObjectID)
			}
			if !allowed {
				writeError(w, r, http.StatusNotFound, "operation_not_found",
					i18n.TC(r.Context(), "api.error.operation_not_found"))
				return
			}
			operation.Steps = nil
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"operation": operation})
}

// --- helpers --------------------------------------------------------------

func (s *Server) actor(r *http.Request) zones.Actor {
	actor := zones.Actor{RequestID: RequestIDFrom(r.Context())}
	if user := UserFrom(r.Context()); user != nil {
		actor.UserID = user.ID
		actor.Name = user.Username
	}
	return actor
}

// nodeFailure marks an error that came from a particular node, so that the
// answer can name the node and the reason instead of a generic failure.
type nodeFailure struct {
	node string
	err  error
}

func (e *nodeFailure) Error() string { return "node " + e.node + ": " + e.err.Error() }
func (e *nodeFailure) Unwrap() error { return e.err }

func (s *Server) zoneError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, zones.ErrNotFound) {
		writeError(w, r, http.StatusNotFound, "zone_not_found", i18n.TC(r.Context(), "api.error.zone_not_found"))
		return
	}
	var failure *nodeFailure
	if errors.As(err, &failure) {
		s.nodeError(w, r, failure.node, failure.err)
		return
	}
	s.internal(w, r, "zone operation", err)
}
