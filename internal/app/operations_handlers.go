package app

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"zoneforge/internal/audit"
	"zoneforge/internal/dns/dnssec"
	"zoneforge/internal/dns/probe"
	"zoneforge/internal/i18n"
	"zoneforge/internal/mail"
	"zoneforge/internal/zones"
)

// --- Dashboard ------------------------------------------------------------

// handleDashboard aggregates what an operator wants to see first: what is
// broken, and what needs attention.
func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	nodeList, err := s.deps.Nodes.List(r.Context())
	if err != nil {
		s.internal(w, r, "loading dashboard", err)
		return
	}
	allZones, err := s.deps.Zones.List(r.Context())
	if err != nil {
		s.internal(w, r, "loading dashboard", err)
		return
	}
	zoneList := make([]*zones.Zone, 0, len(allZones))
	for _, zone := range allZones {
		if s.canAccessLocalZone(r, zone.ID) {
			zoneList = append(zoneList, zone)
		}
	}
	clusterList, err := s.deps.Clusters.List(r.Context())
	if err != nil {
		s.internal(w, r, "loading dashboard", err)
		return
	}

	actor := UserFrom(r.Context())
	showInfrastructure := actor != nil && actor.SystemAdmin

	nodesHealthy, nodesActive := 0, 0
	var nodeProblems []map[string]string
	for _, node := range nodeList {
		// A node that is switched off is not checked and no problem.
		if !node.Active {
			continue
		}
		nodesActive++
		if node.Status == "healthy" {
			nodesHealthy++
			continue
		}
		if showInfrastructure {
			nodeProblems = append(nodeProblems, map[string]string{
				"id": node.ID, "name": node.Name,
				"status": node.Status, "message": node.StatusMessage,
			})
		}
	}

	// Which node belongs to which cluster - for the gaps below.
	clusterMembers := map[string][]string{}
	for _, cluster := range clusterList {
		clusterMembers[cluster.ID] = cluster.NodeIDs
	}

	nodeNames := map[string]string{}
	for _, node := range nodeList {
		nodeNames[node.ID] = node.Name
	}

	zonesInSync := 0
	var zoneProblems []map[string]any
	for _, zone := range zoneList {
		problems := []string{}
		for _, placement := range zone.Placements {
			if !placement.InSync() {
				problems = append(problems,
					placement.NodeName+": "+placement.ObservedState)
			}
		}

		// A cluster member without a placement would otherwise slip through:
		// Zoneforge checks only where it expects something, and expects
		// nothing where it never created anything. The information is there,
		// though - cluster membership here, placements there.
		if zone.ClusterID != "" && zone.ManagementMode != "observed" {
			placed := map[string]bool{}
			for _, placement := range zone.Placements {
				placed[placement.NodeID] = true
			}

			for _, nodeID := range clusterMembers[zone.ClusterID] {
				if placed[nodeID] {
					continue
				}
				name := nodeNames[nodeID]
				if name == "" {
					name = nodeID
				}
				problems = append(problems,
					i18n.TC(r.Context(), "operations.placement.in_cluster_without_zone", i18n.P{"name": name}))
			}
		}
		// A zone without any placement is not out of sync, it is unplaced -
		// worth pointing out separately rather than hiding among the healthy.
		if len(zone.Placements) == 0 {
			zoneProblems = append(zoneProblems, map[string]any{
				"id": zone.ID, "name": zone.Display(),
				"problems": []string{i18n.TC(r.Context(), "operations.placement.none")},
			})
			continue
		}
		if len(problems) == 0 {
			zonesInSync++
			continue
		}
		zoneProblems = append(zoneProblems, map[string]any{
			"id": zone.ID, "name": zone.Display(), "problems": problems,
		})
	}

	var recent any
	if showInfrastructure {
		items, listErr := s.deps.Operations.List(r.Context(), 5)
		if listErr == nil {
			recent = items
		}
	}

	// Additional figures that actually matter in operation.
	signed := 0
	observed := 0
	placements := 0
	for _, zone := range zoneList {
		if zone.DNSSECState != "unsigned" {
			signed++
		}
		if zone.ManagementMode == "observed" {
			observed++
		}
		placements += len(zone.Placements)
	}

	// Node names, health and check timestamps are intentionally considered
	// neutral operating information. They are useful to every signed-in zone
	// operator, while addresses, API URLs, transfer addresses and cluster
	// membership remain on the administrator-only node endpoints.
	nodeOverview := make([]map[string]string, 0, len(nodeList))
	for _, node := range nodeList {
		nodeOverview = append(nodeOverview, map[string]string{
			"id": node.ID, "name": node.Name, "status": node.Status,
			"last_checked_at": node.LastChecked(),
		})
	}

	visibleClusterCount := 0
	if showInfrastructure {
		visibleClusterCount = len(clusterList)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"counts": map[string]int{
			"nodes": nodesActive, "nodes_healthy": nodesHealthy,
			"zones": len(zoneList), "zones_in_sync": zonesInSync,
			"clusters":     visibleClusterCount,
			"zones_signed": signed, "zones_observed": observed,
			"placements": placements,
		},
		"nodes":             nodeOverview,
		"node_problems":     nodeProblems,
		"zone_problems":     zoneProblems,
		"recent_operations": recent,
		"checks":            s.schedulerState(),
		"secret_notices":    s.secretNotices(r),
	})
}

// secretNotice names a stored secret that runs out within thirty days or has
// run out already.
type secretNotice struct {
	Source    string `json:"source"`
	ExpiresOn string `json:"expires_on"`
}

// secretNotices lists expiring secrets for administrators. Others get an
// empty list: where a secret is configured is administration.
func (s *Server) secretNotices(r *http.Request) []secretNotice {
	notices := []secretNotice{}
	user := UserFrom(r.Context())
	if user == nil || !user.SystemAdmin {
		return notices
	}
	if s.deps.SSO != nil {
		if cfg, err := s.deps.SSO.Config(r.Context()); err == nil {
			if day := cfg.SecretExpiryWarning(time.Now()); day != "" {
				notices = append(notices, secretNotice{Source: "sso", ExpiresOn: day})
			}
		}
	}
	if s.deps.Mail != nil {
		for _, day := range s.deps.Mail.SecretExpiry(r.Context(), time.Now()) {
			notices = append(notices, secretNotice{Source: "mail", ExpiresOn: day})
		}
		if settings, err := s.deps.Mail.Settings(r.Context()); err == nil &&
			settings.Transport == mail.TransportMSAccount && settings.Account.TokenExpired {
			notices = append(notices, secretNotice{Source: "mail_account"})
		}
	}
	return notices
}

func (s *Server) schedulerState() map[string]string {
	if s.deps.Scheduler == nil {
		return map[string]string{}
	}
	return s.deps.Scheduler.LastRun()
}

// --- DNSSEC ---------------------------------------------------------------

// clientForZonePrimary resolves a managed zone to a client for its primary
// node. Signing happens on the primary; secondaries receive the signed data
// through the normal transfer.
func (s *Server) clientForZonePrimary(w http.ResponseWriter, r *http.Request) (*zones.Zone, *pdnsClient, bool) {
	zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.zoneError(w, r, err)
		return nil, nil, false
	}

	placement, err := s.deps.Zones.PrimaryPlacement(r.Context(), zone.ID)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "no_primary",
			i18n.TC(r.Context(), "zones.error.no_primary"))
		return nil, nil, false
	}

	node, err := s.deps.Nodes.ByID(r.Context(), placement.NodeID)
	if err != nil {
		writeError(w, r, http.StatusNotFound, "node_not_found",
			i18n.TC(r.Context(), "nodes.error.primary_missing"))
		return nil, nil, false
	}

	client, err := s.deps.Nodes.Client(node)
	if err != nil {
		s.internal(w, r, "building node client", err)
		return nil, nil, false
	}

	return zone, &pdnsClient{client: client, nodeName: node.Name}, true
}

func (s *Server) handleZoneDNSSEC(w http.ResponseWriter, r *http.Request) {
	zone, primary, ok := s.clientForZonePrimary(w, r)
	if !ok {
		return
	}

	status, err := s.deps.DNSSEC.Inspect(r.Context(), primary.client, zone.Name)
	if err != nil {
		s.nodeError(w, r, primary.nodeName, err)
		return
	}
	s.rememberDNSSECState(r, zone.ID, status.State)
	writeJSON(w, http.StatusOK, map[string]any{"dnssec": status})
}

type dnssecRequest struct {
	Algorithm string `json:"algorithm"`
	Confirm   bool   `json:"confirm"`
}

func (s *Server) handleEnableDNSSEC(w http.ResponseWriter, r *http.Request) {
	zone, primary, ok := s.clientForZonePrimary(w, r)
	if !ok {
		return
	}

	var req dnssecRequest
	_ = decodeJSON(w, r, &req)

	key, err := s.deps.DNSSEC.Enable(r.Context(), primary.client, zone.Name, req.Algorithm)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "dnssec_enable_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.dnssec_enabled", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(),
		After:       map[string]any{"keytype": key.KeyType, "algorithm": key.Algorithm},
		Message:     "zone signed; DS must still be published at the registrar",
	})

	status, _ := s.deps.DNSSEC.Inspect(r.Context(), primary.client, zone.Name)
	if status != nil {
		s.rememberDNSSECState(r, zone.ID, status.State)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"dnssec": status,
		// The DS is what has to be carried to the registrar by hand. Showing
		// it right here is the whole point of the step.
		"ds":        key.DS,
		"next_step": i18n.TC(r.Context(), "dnssec.next_step.publish_ds"),
	})
}

func (s *Server) handleDisableDNSSEC(w http.ResponseWriter, r *http.Request) {
	zone, primary, ok := s.clientForZonePrimary(w, r)
	if !ok {
		return
	}

	var req dnssecRequest
	_ = decodeJSON(w, r, &req)

	// Removing keys while the parent still publishes a DS makes the zone
	// unresolvable for validating resolvers. Refusing unless confirmed keeps
	// that from being a one-click accident.
	safe, reason := s.deps.DNSSEC.ParentSafeToDisable(r.Context(), zone.Name)
	if !safe && !req.Confirm {
		writeError(w, r, http.StatusConflict, "parent_ds_present", i18n.TC(r.Context(), "api.error.parent_ds_present", i18n.P{"reason": reason}))
		return
	}

	if err := s.deps.DNSSEC.Disable(r.Context(), primary.client, zone.Name); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "dnssec_disable_failed", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.dnssec_disabled", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(),
		Message:     disableNote(safe),
	})

	s.rememberDNSSECState(r, zone.ID, dnssec.Unsigned)
	writeJSON(w, http.StatusOK, map[string]string{"status": "unsigned"})
}

// rememberDNSSECState keeps the state shown in zone lists in step with what
// the primary reported. A failure only leaves the list behind; it is logged.
func (s *Server) rememberDNSSECState(r *http.Request, zoneID, state string) {
	if err := s.deps.Zones.SetDNSSECState(r.Context(), zoneID, state); err != nil {
		s.log.Warn("storing DNSSEC state", slog.String("zone", zoneID), slog.String("error", err.Error()))
	}
}

func disableNote(safe bool) string {
	if safe {
		return "keys removed; parent published no DS"
	}
	return "keys removed while the parent still published a DS - confirmed by the operator"
}

// --- Live DNS check -------------------------------------------------------

// handleZoneLiveCheck asks every placement over DNS instead of through the
// API. A server whose API lists a zone but which does not answer for it on
// port 53 is exactly the failure this catches.
func (s *Server) handleZoneLiveCheck(w http.ResponseWriter, r *http.Request) {
	zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.zoneError(w, r, err)
		return
	}

	prober := &probe.Client{}
	results := make([]map[string]any, 0, len(zone.Placements))
	serials := map[uint32]int{}

	for _, placement := range zone.Placements {
		node, err := s.deps.Nodes.ByID(r.Context(), placement.NodeID)
		if err != nil {
			continue
		}

		entry := map[string]any{
			"node_id": node.ID, "node_name": node.Name, "role": placement.Role,
		}

		address := strings.TrimSpace(node.TransferAddress)
		if address == "" {
			entry["error"] = i18n.TC(r.Context(), "operations.serial.no_transfer_address")
			results = append(results, entry)
			continue
		}

		soa, err := prober.SOAAt(r.Context(), address, zone.Name)
		if err != nil {
			entry["error"] = err.Error()
			results = append(results, entry)
			continue
		}

		entry["rcode"] = soa.Rcode
		entry["authoritative"] = soa.Authoritative
		entry["serial"] = soa.Serial
		entry["primary_ns"] = soa.PrimaryNS
		if soa.Serial > 0 {
			serials[soa.Serial]++
		}
		results = append(results, entry)
	}

	// Equal serials are not proof of identical content, but different serials
	// are always a real difference.
	verdict := i18n.TC(r.Context(), "common.state.unknown_lower")
	switch {
	case len(serials) == 0:
		verdict = i18n.TC(r.Context(), "operations.serial.no_answer")
	case len(serials) == 1:
		verdict = i18n.TC(r.Context(), "operations.serial.same")
	default:
		verdict = i18n.TC(r.Context(), "operations.serial.differs")
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"zone": zone.Display(), "results": results, "verdict": verdict,
	})
}

// handleZoneDelegation compares the delegation in the parent zone with the
// nodes Zoneforge knows about.
func (s *Server) handleZoneDelegation(w http.ResponseWriter, r *http.Request) {
	zone, err := s.deps.Zones.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.zoneError(w, r, err)
		return
	}

	prober := &probe.Client{}
	servers, err := prober.NSAt(r.Context(), s.cfg.Resolver, zone.Name)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"zone": zone.Display(), "error": err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"zone": zone.Display(), "delegated_nameservers": servers,
	})
}

// --- Audit ----------------------------------------------------------------

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 500 {
			limit = parsed
		}
	}

	rows, err := s.deps.DB.QueryContext(r.Context(), `
		SELECT id, occurred_at, actor_name, actor_type, action, object_type, object_label,
		       result, message, before_json, after_json, client_ip,
		       federation_connection_id, federation_origin_instance_uuid, federation_path
		  FROM audit_events ORDER BY occurred_at DESC LIMIT ?`, limit)
	if err != nil {
		s.internal(w, r, "listing audit events", err)
		return
	}
	defer rows.Close()

	events := []map[string]any{}
	for rows.Next() {
		var id, at, actor, actorType, action, objectType, objectLabel, result, message string
		var before, after, ip, federationConnectionID, federationOriginUUID, federationPath string
		if err := rows.Scan(&id, &at, &actor, &actorType, &action, &objectType, &objectLabel,
			&result, &message, &before, &after, &ip, &federationConnectionID,
			&federationOriginUUID, &federationPath); err != nil {
			s.internal(w, r, "reading audit events", err)
			return
		}
		events = append(events, map[string]any{
			"id": id, "occurred_at": at, "actor_name": actor, "actor_type": actorType, "action": action,
			"object_type": objectType, "object_label": objectLabel,
			"result": result, "message": message,
			"before": before, "after": after, "client_ip": ip,
			"federation_connection_id":        federationConnectionID,
			"federation_origin_instance_uuid": federationOriginUUID,
			"federation_path":                 federationPath,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}
