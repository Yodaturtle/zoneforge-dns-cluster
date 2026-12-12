package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"zoneforge/internal/audit"
	"zoneforge/internal/certtool"
	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/i18n"
	"zoneforge/internal/nodes"
	"zoneforge/internal/records"
	"zoneforge/internal/zones"
)

// nodeView is what the API returns for a node. The API key is absent by
// construction - it is not a field of this type.
type nodeView struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Description     string `json:"description"`
	APIURL          string `json:"api_url"`
	ServerID        string `json:"server_id"`
	TransferAddress string `json:"transfer_address"`
	DialAddress     string `json:"dial_address"`

	// Mode is "standalone" or "cluster". Derived from membership, not stored.
	Mode        string `json:"mode"`
	ClusterID   string `json:"cluster_id"`
	ClusterName string `json:"cluster_name"`
	// ClusterRole is "primary" or "secondary"; empty for standalone.
	ClusterRole   string `json:"cluster_role"`
	VerifyTLS     bool   `json:"verify_tls"`
	Color         string `json:"color"`
	Status        string `json:"status"`
	StatusMessage string `json:"status_message"`
	PDNSVersion   string `json:"pdns_version"`
	LastCheckedAt string `json:"last_checked_at"`
	CreatedAt     string `json:"created_at"`
	// Active says whether Zoneforge talks to the node. ConnectionStatus is the
	// combined state shown at the top of the node view.
	Active           bool   `json:"active"`
	ConnectionStatus string `json:"connection_status"`
}

// connectionStatus combines "switched on" and the result of the last check.
func connectionStatus(n *nodes.Node) string {
	switch {
	case !n.Active:
		return "saved_inactive"
	case n.Status == nodes.StatusHealthy || n.Status == nodes.StatusUnknown || n.Status == "":
		return "active"
	}
	return "active_check_failed"
}

func toView(n *nodes.Node) nodeView {
	return nodeView{
		ID: n.ID, Name: n.Name, Description: n.Description, APIURL: n.APIURL,
		ServerID: n.ServerID, TransferAddress: n.TransferAddress,
		DialAddress: n.DialAddress,
		VerifyTLS:   n.VerifyTLS, Color: n.Color,
		Status: n.Status, StatusMessage: n.StatusMessage,
		PDNSVersion: n.PDNSVersion, LastCheckedAt: n.LastChecked(),
		CreatedAt: n.CreatedAt,
		Active:    n.Active, ConnectionStatus: connectionStatus(n),

		// Default. Membership comes from cluster_nodes and is added by
		// withMembership.
		Mode: "standalone",
	}
}

// withMembership adds mode, cluster and role.
//
// Both are derived, not stored: a node is either listed in cluster_nodes or
// not, and its role follows from whether it is the primary of its cluster.
// An additional column would be a second truth that eventually diverges.
func (s *Server) withMembership(ctx context.Context, view nodeView) nodeView {
	if s.deps.Clusters == nil {
		return view
	}
	cluster, err := s.deps.Clusters.ClusterOf(ctx, view.ID)
	if err != nil || cluster == nil {
		return view
	}

	view.Mode = "cluster"
	view.ClusterID = cluster.ID
	view.ClusterName = cluster.Name

	if cluster.PrimaryNodeID == view.ID {
		view.ClusterRole = "primary"
	} else {
		view.ClusterRole = "secondary"
	}
	return view
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Nodes.List(r.Context())
	if err != nil {
		s.internal(w, r, "listing nodes", err)
		return
	}

	views := make([]nodeView, 0, len(list))
	for _, n := range list {
		views = append(views, s.withMembership(r.Context(), toView(n)))
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": views})
}

type nodeRequest struct {
	Name            *string `json:"name"`
	Description     *string `json:"description"`
	APIURL          *string `json:"api_url"`
	ServerID        *string `json:"server_id"`
	APIKey          *string `json:"api_key"`
	VerifyTLS       *bool   `json:"verify_tls"`
	Color           *string `json:"color"`
	TransferAddress *string `json:"transfer_address"`
	DialAddress     *string `json:"dial_address"`
}

func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	var req nodeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body",
			i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	if req.Name == nil || req.APIURL == nil || req.APIKey == nil {
		writeError(w, r, http.StatusUnprocessableEntity, "missing_fields",
			i18n.TC(r.Context(), "api.error.missing_fields"))
		return
	}

	verifyTLS := true
	if req.VerifyTLS != nil {
		verifyTLS = *req.VerifyTLS
	}

	node, err := s.deps.Nodes.Create(r.Context(), nodes.CreateInput{
		Name:            *req.Name,
		Description:     valueOr(req.Description, ""),
		APIURL:          *req.APIURL,
		ServerID:        valueOr(req.ServerID, ""),
		APIKey:          *req.APIKey,
		VerifyTLS:       verifyTLS,
		Color:           valueOr(req.Color, ""),
		TransferAddress: valueOr(req.TransferAddress, ""),
		DialAddress:     valueOr(req.DialAddress, ""),
	})
	if err != nil {
		if errors.Is(err, nodes.ErrNameTaken) {
			writeError(w, r, http.StatusConflict, "name_taken",
				i18n.TC(r.Context(), "nodes.error.name_taken"))
			return
		}
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_node", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "node.created", ObjectType: "node", ObjectID: node.ID,
		ObjectLabel: node.Name,
		After: map[string]any{
			"name": node.Name, "api_url": node.APIURL, "server_id": node.ServerID,
		},
	})

	// Saved without a connection test and switched off. Switching on is a
	// separate step that checks first.
	writeJSON(w, http.StatusCreated, map[string]any{
		"node": s.withMembership(r.Context(), toView(node)),
	})
}

func (s *Server) handleGetNode(w http.ResponseWriter, r *http.Request) {
	node, ok := s.lookupNode(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"node": s.withMembership(r.Context(), toView(node))})
}

func (s *Server) handleNodeDowntimes(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.lookupNode(w, r); !ok {
		return
	}
	if s.deps.Metrics == nil {
		writeJSON(w, http.StatusOK, map[string]any{"available": false, "incidents": []any{}})
		return
	}

	hours := 24 * 30
	if raw := r.URL.Query().Get("hours"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 24*365 {
			hours = parsed
		}
	}

	incidents, err := s.deps.Metrics.Downtimes(r.Context(), r.PathValue("id"), hours, 50)
	if err != nil {
		s.internal(w, r, "reading node downtime history", err)
		return
	}
	current, err := s.deps.Metrics.CurrentDowntime(r.Context(), r.PathValue("id"))
	if err != nil {
		s.internal(w, r, "reading current node downtime", err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"available": true, "hours": hours, "current": current, "incidents": incidents,
	})
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	node, ok := s.lookupNode(w, r)
	if !ok {
		return
	}

	var req nodeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body",
			i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	before := map[string]any{"name": node.Name, "api_url": node.APIURL}

	updated, err := s.deps.Nodes.Update(r.Context(), node.ID, nodes.UpdateInput{
		Name: req.Name, Description: req.Description, APIURL: req.APIURL,
		ServerID: req.ServerID, APIKey: req.APIKey, VerifyTLS: req.VerifyTLS,
		Color: req.Color, TransferAddress: req.TransferAddress,
		DialAddress: req.DialAddress,
	})
	if err != nil {
		if errors.Is(err, nodes.ErrNameTaken) {
			writeError(w, r, http.StatusConflict, "name_taken",
				i18n.TC(r.Context(), "nodes.error.name_taken"))
			return
		}
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_node", err.Error())
		return
	}

	s.audit(r, audit.Event{
		Action: "node.updated", ObjectType: "node", ObjectID: updated.ID,
		ObjectLabel: updated.Name,
		Before:      before,
		After:       map[string]any{"name": updated.Name, "api_url": updated.APIURL},
		// Whether the key was replaced is worth recording; its value is not.
		Message: keyChangeNote(req.APIKey != nil),
	})

	body := map[string]any{}
	// The connection of a running node changed: check right away. If the
	// check fails, the interface asks whether to keep the node switched on.
	if updated.Active && connectionChanged(node, updated, req.APIKey != nil) {
		result, _ := s.deps.Nodes.Selftest(r.Context(), updated)
		body["selftest"] = result
		if fresh, err := s.deps.Nodes.ByID(r.Context(), updated.ID); err == nil {
			updated = fresh
		}
	}
	body["node"] = s.withMembership(r.Context(), toView(updated))
	writeJSON(w, http.StatusOK, body)
}

func connectionChanged(before, after *nodes.Node, keyReplaced bool) bool {
	return keyReplaced || before.APIURL != after.APIURL || before.ServerID != after.ServerID ||
		before.VerifyTLS != after.VerifyTLS || before.DialAddress != after.DialAddress ||
		before.CACertificate != after.CACertificate
}

type nodeActiveRequest struct {
	Active bool `json:"active"`
}

// handleSetNodeActive switches a node on or off. Switching on checks the
// connection first and only switches on when the check succeeds.
func (s *Server) handleSetNodeActive(w http.ResponseWriter, r *http.Request) {
	node, ok := s.lookupNode(w, r)
	if !ok {
		return
	}
	var req nodeActiveRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	var selftest *nodes.SelftestResult
	if req.Active {
		result, err := s.deps.Nodes.SelftestWithReachability(r.Context(), node)
		if err != nil {
			s.internal(w, r, "checking node before switching it on", err)
			return
		}
		selftest = result
		if result == nil || !result.OK {
			fresh, _ := s.deps.Nodes.ByID(r.Context(), node.ID)
			if fresh == nil {
				fresh = node
			}
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"error": map[string]string{
					"code": "node_check_failed", "message": i18n.TC(r.Context(), "nodes.error.activate_check_failed"),
					"request_id": RequestIDFrom(r.Context()),
				},
				"selftest": result,
				"node":     s.withMembership(r.Context(), toView(fresh)),
			})
			return
		}
	}

	if err := s.deps.Nodes.SetActive(r.Context(), node.ID, req.Active); err != nil {
		s.internal(w, r, "switching node", err)
		return
	}
	action, message := "node.deactivated", "node switched off; Zoneforge no longer talks to it"
	if req.Active {
		action, message = "node.activated", "node switched on after a successful check"
	}
	s.audit(r, audit.Event{
		Action: action, ObjectType: "node", ObjectID: node.ID, ObjectLabel: node.Name, Message: message,
	})
	fresh, err := s.deps.Nodes.ByID(r.Context(), node.ID)
	if err != nil {
		s.internal(w, r, "loading node", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node": s.withMembership(r.Context(), toView(fresh)), "selftest": selftest,
	})
}

func keyChangeNote(changed bool) string {
	if changed {
		return "API key replaced"
	}
	return ""
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	node, ok := s.lookupNode(w, r)
	if !ok {
		return
	}

	if err := s.deps.Nodes.Delete(r.Context(), node.ID); err != nil {
		s.internal(w, r, "deleting node", err)
		return
	}

	// Removing a node from Zoneforge does not touch the name server itself.
	// The zones stay exactly where they are - this is a bookkeeping change.
	s.audit(r, audit.Event{
		Action: "node.deleted", ObjectType: "node", ObjectID: node.ID,
		ObjectLabel: node.Name,
		Before:      map[string]any{"name": node.Name, "api_url": node.APIURL},
		Message:     "node removed from Zoneforge; the PowerDNS server itself was not modified",
	})

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleSelftestNode(w http.ResponseWriter, r *http.Request) {
	node, ok := s.lookupNode(w, r)
	if !ok {
		return
	}

	// For an explicit test the full check, including port 53. Every minute it
	// would be too expensive and would distort the measured API response
	// time.
	result, err := s.deps.Nodes.SelftestWithReachability(r.Context(), node)
	if err != nil {
		s.internal(w, r, "running selftest", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"selftest": result})
}

// --- Zones ----------------------------------------------------------------

func (s *Server) handleListZones(w http.ResponseWriter, r *http.Request) {
	node, ok := s.lookupNode(w, r)
	if !ok {
		return
	}

	client, err := s.deps.Nodes.Client(node)
	if err != nil {
		s.internal(w, r, "building node client", err)
		return
	}

	zones, err := client.Zones(r.Context())
	if err != nil {
		s.nodeError(w, r, node.Name, err)
		return
	}

	type zoneView struct {
		Name    string `json:"name"`
		Role    string `json:"role"`
		Serial  uint32 `json:"serial"`
		DNSSEC  bool   `json:"dnssec"`
		Masters int    `json:"masters"`
	}

	views := make([]zoneView, 0, len(zones))
	for _, z := range zones {
		views = append(views, zoneView{
			Name:    normalize.Display(z.Name),
			Role:    z.PrimaryRole(),
			Serial:  z.Serial,
			DNSSEC:  z.DNSSEC,
			Masters: len(z.Masters),
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"node":  s.withMembership(r.Context(), toView(node)),
		"zones": views,
	})
}

func (s *Server) handleGetZone(w http.ResponseWriter, r *http.Request) {
	node, ok := s.lookupNode(w, r)
	if !ok {
		return
	}

	zoneName := r.PathValue("zone")
	if err := normalize.ValidateName(zoneName); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_zone", err.Error())
		return
	}

	client, err := s.deps.Nodes.Client(node)
	if err != nil {
		s.internal(w, r, "building node client", err)
		return
	}

	zone, err := client.Zone(r.Context(), zoneName)
	if err != nil {
		s.nodeError(w, r, node.Name, err)
		return
	}

	type recordView struct {
		Name     string   `json:"name"`
		Relative string   `json:"relative"`
		Type     string   `json:"type"`
		TTL      int      `json:"ttl"`
		Contents []string `json:"contents"`
		Disabled bool     `json:"disabled"`
	}

	sets := make([]recordView, 0, len(zone.RRsets))
	for _, rrset := range zone.RRsets {
		contents := make([]string, 0, len(rrset.Records))
		disabled := len(rrset.Records) > 0
		for _, rec := range rrset.Records {
			contents = append(contents, records.ContentFromPowerDNS(rrset.Type, rec.Content))
			if !rec.Disabled {
				disabled = false
			}
		}
		sets = append(sets, recordView{
			Name:     normalize.Display(rrset.Name),
			Relative: normalize.RelativeName(rrset.Name, zone.Name),
			Type:     rrset.Type,
			TTL:      rrset.TTL,
			Contents: contents,
			Disabled: disabled,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"node": toView(node),
		"zone": map[string]any{
			"name":            normalize.Display(zone.Name),
			"role":            zone.PrimaryRole(),
			"serial":          zone.Serial,
			"notified_serial": zone.NotifiedSerial,
			"dnssec":          zone.DNSSEC,
			"masters":         zone.Masters,
			"rrsets":          sets,
		},
	})
}

type rrsetRequest struct {
	Name            string   `json:"name"`
	Type            string   `json:"type"`
	TTL             int      `json:"ttl"`
	Contents        []string `json:"contents"`
	OriginalName    string   `json:"original_name,omitempty"`
	OriginalType    string   `json:"original_type,omitempty"`
	OriginalContent *string  `json:"original_content,omitempty"`
	Append          bool     `json:"append,omitempty"`
}

// handleReplaceRRset writes one complete record set. Single TXT value edits
// are implemented as a read-modify-write of that RRset so sibling values stay
// intact even though the PowerDNS API writes records at RRset granularity.
func (s *Server) handleReplaceRRset(w http.ResponseWriter, r *http.Request) {
	node, ok := s.lookupNode(w, r)
	if !ok {
		return
	}

	zoneName := r.PathValue("zone")
	if err := normalize.ValidateName(zoneName); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_zone", err.Error())
		return
	}

	// Invariant: a secondary zone is read-only in the node view. Writes go to
	// the primary; anything else creates a state the next zone transfer
	// overwrites.
	//
	// And: while two nodes both consider themselves primary for the same
	// zone, nothing is written at all. Zoneforge cannot know which copy is
	// right - and writing into the wrong one makes the damage worse.
	if err := s.zoneWritable(r, node.ID, zoneName); err != nil {
		writeError(w, r, http.StatusConflict, "zone_not_writable", err.Error())
		return
	}

	var req rrsetRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body",
			i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	recordType := normalize.RecordType(req.Type)
	if recordType == "" {
		writeError(w, r, http.StatusUnprocessableEntity, "missing_type",
			i18n.TC(r.Context(), "records.error.type_missing"))
		return
	}
	if recordType == "SOA" {
		// The SOA carries the serial, which is the synchronisation truth for
		// the whole cluster. Editing it by hand belongs in a dedicated flow.
		writeError(w, r, http.StatusUnprocessableEntity, "soa_not_editable",
			i18n.TC(r.Context(), "api.error.soa_not_editable"))
		return
	}

	fullName := normalize.AbsoluteName(req.Name, zoneName)
	if !normalize.InZone(fullName, zoneName) {
		writeError(w, r, http.StatusUnprocessableEntity, "outside_zone",
			i18n.TC(r.Context(), "api.error.outside_zone"))
		return
	}

	normalizedContents, err := records.NormalizeInputContents(r.Context(), recordType, req.Contents)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_record", err.Error())
		return
	}
	req.Contents = normalizedContents
	if err := prepareTXTValueMutation(r.Context(), &req, recordType); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_record_value_operation", err.Error())
		return
	}

	// Checked here as well as on the node: PowerDNS answers "invalid content",
	// which tells an operator far less than naming the missing field.
	if len(req.Contents) > 0 {
		if err := records.ValidateRRset(r.Context(), recordType, fullName, zoneName, req.Contents); err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "invalid_record", err.Error())
			return
		}
	}

	client, err := s.deps.Nodes.Client(node)
	if err != nil {
		s.internal(w, r, "building node client", err)
		return
	}

	if req.Append {
		if strings.TrimSpace(req.OriginalName) != "" || strings.TrimSpace(req.OriginalType) != "" {
			writeError(w, r, http.StatusUnprocessableEntity, "append_edit_conflict",
				i18n.TC(r.Context(), "api.error.append_edit_conflict"))
			return
		}
		if recordType != "TXT" {
			writeError(w, r, http.StatusUnprocessableEntity, "append_not_supported",
				i18n.TC(r.Context(), "api.error.append_not_supported"))
			return
		}
		if len(req.Contents) == 0 {
			writeError(w, r, http.StatusUnprocessableEntity, "missing_record_value",
				i18n.TC(r.Context(), "api.error.missing_record_value"))
			return
		}
		req.Contents, req.TTL, err = appendTXTValues(r.Context(), client, zoneName, fullName, req.Contents, req.TTL)
		if err != nil {
			s.nodeError(w, r, node.Name, err)
			return
		}
	}

	changeType := "REPLACE"
	var pdnsRecords []powerdns.Record
	if req.OriginalContent != nil {
		pdnsRecords, req.TTL, err = replaceTXTValue(
			r.Context(), client, zoneName, fullName, *req.OriginalContent, req.Contents,
		)
		if err != nil {
			writeError(w, r, http.StatusConflict, "record_value_changed", err.Error())
			return
		}
	} else {
		pdnsRecords = make([]powerdns.Record, 0, len(req.Contents))
		for _, content := range req.Contents {
			content = records.ContentForPowerDNS(recordType, content)
			if content == "" {
				continue
			}
			pdnsRecords = append(pdnsRecords, powerdns.Record{Content: content})
		}
	}
	if len(pdnsRecords) == 0 {
		changeType = "DELETE"
	}

	rrset := powerdns.RRset{
		Name:       fullName,
		Type:       recordType,
		TTL:        normalize.TTL(req.TTL, 3600),
		ChangeType: changeType,
		Records:    pdnsRecords,
	}

	if err := client.PatchRRsets(r.Context(), zoneName, []powerdns.RRset{rrset}); err != nil {
		s.nodeError(w, r, node.Name, err)
		return
	}

	// Notify the secondaries immediately.
	//
	// PowerDNS sends NOTIFY on its own, but only when its master communicator
	// next looks for zones whose serial is above the last one announced - by
	// default once a minute. Until then the interface shows a difference that
	// is not one.
	//
	// Errors here are no reason to spoil the response: the record is written,
	// and the transfer catches up.
	if err := client.Notify(r.Context(), zoneName); err != nil {
		s.log.Debug("notify after record change failed",
			slog.String("zone", zoneName), slog.String("error", err.Error()))
	}

	s.audit(r, audit.Event{
		Action:      "record.replaced",
		ObjectType:  "rrset",
		ObjectID:    normalize.Display(fullName) + "/" + recordType,
		ObjectLabel: normalize.Display(zoneName),
		After: map[string]any{
			"node": node.Name, "name": normalize.Display(fullName),
			"type": recordType, "ttl": rrset.TTL, "contents": req.Contents,
			"change": changeType,
		},
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"status": strings.ToLower(changeType),
		"rrset": map[string]any{
			"name": normalize.Display(fullName),
			"type": recordType,
			"ttl":  rrset.TTL,
		},
	})
}

func (s *Server) handleNotifyZone(w http.ResponseWriter, r *http.Request) {
	node, ok := s.lookupNode(w, r)
	if !ok {
		return
	}

	zoneName := r.PathValue("zone")
	if err := normalize.ValidateName(zoneName); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_zone", err.Error())
		return
	}

	client, err := s.deps.Nodes.Client(node)
	if err != nil {
		s.internal(w, r, "building node client", err)
		return
	}

	if err := client.Notify(r.Context(), zoneName); err != nil {
		s.nodeError(w, r, node.Name, err)
		return
	}

	s.audit(r, audit.Event{
		Action: "zone.notify_sent", ObjectType: "zone",
		ObjectID: normalize.Display(zoneName), ObjectLabel: node.Name,
	})

	writeJSON(w, http.StatusOK, map[string]string{"status": "notify_sent"})
}

// --- helpers --------------------------------------------------------------

func (s *Server) lookupNode(w http.ResponseWriter, r *http.Request) (*nodes.Node, bool) {
	if s.deps.Nodes == nil {
		writeError(w, r, http.StatusServiceUnavailable, "not_ready",
			i18n.TC(r.Context(), "api.error.not_ready"))
		return nil, false
	}

	node, err := s.deps.Nodes.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, nodes.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "node_not_found",
				i18n.TC(r.Context(), "nodes.error.not_found"))
			return nil, false
		}
		s.internal(w, r, "loading node", err)
		return nil, false
	}
	return node, true
}

// nodeError translates an adapter failure into an answer that says which node
// failed and why, without leaking the credential.
func (s *Server) nodeError(w http.ResponseWriter, r *http.Request, nodeName string, err error) {
	if errors.Is(err, nodes.ErrInactive) {
		writeError(w, r, http.StatusConflict, "node_inactive", i18n.TC(r.Context(), "nodes.error.inactive_named", i18n.P{"node": nodeName}))
		return
	}
	s.log.Warn("node request failed",
		slog.String("request_id", RequestIDFrom(r.Context())),
		slog.String("node", nodeName),
		slog.String("error", err.Error()))

	switch {
	case errors.Is(err, powerdns.ErrUnauthorized):
		writeError(w, r, http.StatusBadGateway, "node_unauthorized",
			i18n.TC(r.Context(), "api.error.node_unauthorized", i18n.P{"node": nodeName}))
	case errors.Is(err, powerdns.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "not_found_on_node",
			i18n.TC(r.Context(), "api.error.not_found_on_node", i18n.P{"node": nodeName}))
	case errors.Is(err, powerdns.ErrUnreachable):
		writeError(w, r, http.StatusBadGateway, "node_unreachable",
			i18n.TC(r.Context(), "api.error.node_unreachable", i18n.P{"node": nodeName}))
	default:
		var apiErr *powerdns.APIError
		if errors.As(err, &apiErr) {
			writeError(w, r, http.StatusUnprocessableEntity, "node_rejected",
				i18n.TC(r.Context(), "api.error.node_rejected", i18n.P{"node": nodeName, "reason": apiErr.Message}))
			return
		}
		writeError(w, r, http.StatusBadGateway, "node_error",
			i18n.TC(r.Context(), "api.error.node_error", i18n.P{"node": nodeName}))
	}
}

func (s *Server) internal(w http.ResponseWriter, r *http.Request, what string, err error) {
	s.serverError(w, r, what, err, i18n.TC(r.Context(), "api.error.internal"))
}

// audit writes an entry for the current actor. A failure here is logged but
// does not roll back the action that already happened on the node.
func (s *Server) audit(r *http.Request, event audit.Event) {
	if s.deps.DB == nil {
		return
	}

	if key := APIKeyFrom(r.Context()); key != nil {
		event.ActorType = audit.ActorToken
		event.ActorUserID = key.ID
		event.ActorName = key.Name
	} else if user := UserFrom(r.Context()); user != nil {
		event.ActorUserID = user.ID
		event.ActorName = user.Username
	}
	event.RequestID = RequestIDFrom(r.Context())
	event.ClientIP = clientIP(r, s.cfg.TrustedProxies)

	if err := audit.Record(r.Context(), s.deps.DB, event); err != nil {
		s.log.Error("writing audit event",
			slog.String("action", event.Action),
			slog.String("error", err.Error()))
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, out any) error {
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, 512*1024)).Decode(out)
}

func valueOr(p *string, fallback string) string {
	if p == nil {
		return fallback
	}
	return *p
}

// --- Certificates ----------------------------------------------------------

func (s *Server) handleListCertificates(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Certificates.List(r.Context())
	if err != nil {
		s.internal(w, r, "listing certificates", err)
		return
	}

	// No assignment to nodes any more: Zoneforge trusts every stored
	// certificate for every node.
	type view struct {
		*certtool.Certificate
		ExpiresInDays int `json:"expires_in_days"`
	}

	views := make([]view, 0, len(list))
	for _, record := range list {
		views = append(views, view{
			Certificate:   record,
			ExpiresInDays: record.ExpiresInDays(),
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{"certificates": views})
}

type certificateRequest struct {
	Name        string   `json:"name"`
	CommonName  string   `json:"common_name"`
	ExtraNames  []string `json:"extra_names"`
	IPAddresses []string `json:"ip_addresses"`
	ValidDays   int      `json:"valid_days"`
}

// handleCreateCertificate creates a self-signed certificate and stores it.
//
// The API of the PowerDNS Authoritative Server has no TLS; using it across
// hosts requires a reverse proxy in front of it. A publicly issued
// certificate would be of no use there: there is exactly one client, and that
// is Zoneforge itself.
func (s *Server) handleCreateCertificate(w http.ResponseWriter, r *http.Request) {
	var req certificateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body",
			i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	result, err := certtool.Generate(r.Context(), certtool.Input{
		CommonName:  req.CommonName,
		ExtraNames:  req.ExtraNames,
		IPAddresses: req.IPAddresses,
		ValidDays:   req.ValidDays,
	})
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_certificate_request", err.Error())
		return
	}

	record, err := s.deps.Certificates.Save(r.Context(), certtool.SaveInput{
		Name:      req.Name,
		Result:    result,
		CreatedBy: s.actor(r).Name,
	})
	if err != nil {
		if errors.Is(err, certtool.ErrNameTaken) {
			writeError(w, r, http.StatusConflict, "name_taken", err.Error())
			return
		}
		s.internal(w, r, "saving certificate", err)
		return
	}

	s.audit(r, audit.Event{
		Action: "certificate.created", ObjectType: "certificate", ObjectID: record.ID,
		ObjectLabel: record.Name,
		Message:     i18n.TC(r.Context(), "certificates.valid_until", i18n.P{"time": record.NotAfter}),
	})

	writeJSON(w, http.StatusCreated, map[string]any{
		"certificate": record,
		// The key is included once here so it can be downloaded directly.
		// Later it is available through its own endpoint.
		"private_key": result.PrivateKey,
	})
}

// handleDownloadCertificate returns the certificate or the key as a file.
func (s *Server) handleDownloadCertificate(w http.ResponseWriter, r *http.Request) {
	record, err := s.deps.Certificates.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "certificate_not_found", err.Error())
		return
	}

	base := strings.Map(func(c rune) rune {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-' {
			return c
		}
		return '_'
	}, record.Name)

	content := record.Certificate
	suffix := "cert"

	if r.URL.Query().Get("part") == "key" {
		content, err = s.deps.Certificates.PrivateKey(r.Context(), record.ID)
		if err != nil {
			s.internal(w, r, "decrypting private key", err)
			return
		}
		suffix = "key"

		s.audit(r, audit.Event{
			Action: "certificate.key_downloaded", ObjectType: "certificate",
			ObjectID: record.ID, ObjectLabel: record.Name,
		})
	}

	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition",
		"attachment; filename=\""+base+"."+suffix+".pem\"")
	_, _ = w.Write([]byte(content))
}

func (s *Server) handleDeleteCertificate(w http.ResponseWriter, r *http.Request) {
	record, err := s.deps.Certificates.ByID(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "certificate_not_found", err.Error())
		return
	}

	if err := s.deps.Certificates.Delete(r.Context(), record.ID); err != nil {
		s.internal(w, r, "deleting certificate", err)
		return
	}

	s.audit(r, audit.Event{
		Action: "certificate.deleted", ObjectType: "certificate",
		ObjectID: record.ID, ObjectLabel: record.Name,
	})
	w.WriteHeader(http.StatusNoContent)
}

// zoneWritable checks the two invariants that forbid a write: a secondary
// role on this node, and two writable copies of the same zone.
//
// If Zoneforge does not know the zone - for example because it exists only on
// the node - nothing is blocked: there is no intent to check against, and the
// role comes from the node itself.
func (s *Server) zoneWritable(r *http.Request, nodeID, zoneName string) error {
	zone, err := s.deps.Zones.ByName(r.Context(), zoneName)
	if err != nil || zone == nil {
		return nil
	}

	primaries := 0
	var role string

	for _, placement := range zone.Placements {
		if placement.Role == "primary" {
			primaries++
		}
		if placement.NodeID == nodeID {
			role = placement.Role
		}
		// Two nodes that both consider themselves primary: that is the observed
		// state, not the intent.
		if placement.ObservedRole == "primary" && placement.Role != "primary" {
			primaries++
		}
	}

	if primaries > 1 {
		return errors.New(
			i18n.TC(r.Context(), "records.error.several_primaries"))
	}

	if role == "secondary" {
		return errors.New(
			i18n.TC(r.Context(), "records.error.secondary_read_only"))
	}

	return nil
}

// --- Transitions between standalone and cluster ---------------------------

type leaveRequest struct {
	// RemoveZones deletes the cluster zones on this node. Safe, because they
	// are secondary copies and the original lives on the primary.
	RemoveZones bool `json:"remove_zones"`
}

// handlePreviewLeave shows what leaving would mean. Changes nothing.
func (s *Server) handlePreviewLeave(w http.ResponseWriter, r *http.Request) {
	preview, err := s.deps.Orchestrator.PreviewLeave(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "preview_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"preview": preview})
}

// handleLeaveCluster ends the membership.
func (s *Server) handleLeaveCluster(w http.ResponseWriter, r *http.Request) {
	var req leaveRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body",
			i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	operation, err := s.deps.Orchestrator.LeaveCluster(r.Context(), s.actor(r),
		r.PathValue("id"), req.RemoveZones)
	if err != nil {
		message := i18n.TC(r.Context(), "clusters.leave.failed")
		if operation != nil {
			message = operation.Message
		}
		writeError(w, r, http.StatusUnprocessableEntity, "leave_failed", message)
		return
	}

	s.audit(r, audit.Event{
		Action: "cluster.node_left", ObjectType: "node", ObjectID: r.PathValue("id"),
		Message: operation.Message,
	})
	writeJSON(w, http.StatusOK, map[string]any{"operation": operation})
}

type promoteToClusterRequest struct {
	ClusterName string `json:"cluster_name"`
	Description string `json:"description"`
	Nameservers string `json:"nameservers"`
}

// handlePromoteToCluster turns a standalone node into the primary of a new
// cluster and takes over its zones as cluster zones.
func (s *Server) handlePromoteToCluster(w http.ResponseWriter, r *http.Request) {
	var req promoteToClusterRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body",
			i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	operation, err := s.deps.Orchestrator.PromoteToCluster(r.Context(), s.actor(r),
		zones.PromoteInput{
			NodeID:      r.PathValue("id"),
			ClusterName: req.ClusterName,
			Description: req.Description,
			Nameservers: req.Nameservers,
		})
	if err != nil {
		message := i18n.TC(r.Context(), "clusters.create.failed")
		if operation != nil {
			message = operation.Message
		}
		writeError(w, r, http.StatusUnprocessableEntity, "promote_failed", message)
		return
	}

	s.audit(r, audit.Event{
		Action: "cluster.created_from_node", ObjectType: "node",
		ObjectID: r.PathValue("id"), Message: operation.Message,
	})
	writeJSON(w, http.StatusOK, map[string]any{"operation": operation})
}

// There is no extra check after each record change: the fast loop in the
// scheduler does the same and more - it checks every pending zone, not only
// the one just changed. Two ways for the same thing are one too many.
