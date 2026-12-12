package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"zoneforge/internal/audit"
	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/federation"
	"zoneforge/internal/i18n"
	"zoneforge/internal/records"
	"zoneforge/internal/zones"
)

type managedRecordView struct {
	Name     string   `json:"name"`
	Relative string   `json:"relative"`
	Type     string   `json:"type"`
	TTL      int      `json:"ttl"`
	Contents []string `json:"contents"`
	Disabled bool     `json:"disabled"`
}

type zoneRecordsPayload struct {
	Name   string              `json:"name"`
	RRsets []managedRecordView `json:"rrsets"`
}

func resourceHash(value any) string {
	raw, _ := json.Marshal(value)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s *Server) managedZoneRecords(ctx context.Context, zoneID string) (zoneRecordsPayload, string, error) {
	zone, err := s.deps.Zones.ByID(ctx, zoneID)
	if err != nil {
		return zoneRecordsPayload{}, "", err
	}
	primary, err := s.deps.Zones.PrimaryPlacement(ctx, zone.ID)
	if err != nil {
		return zoneRecordsPayload{}, "", err
	}
	node, err := s.deps.Nodes.ByID(ctx, primary.NodeID)
	if err != nil {
		return zoneRecordsPayload{}, "", err
	}
	client, err := s.deps.Nodes.Client(node)
	if err != nil {
		return zoneRecordsPayload{}, "", &nodeFailure{node: node.Name, err: err}
	}
	remote, err := client.Zone(ctx, zone.Name)
	if err != nil {
		return zoneRecordsPayload{}, "", &nodeFailure{node: node.Name, err: err}
	}

	sets := make([]managedRecordView, 0, len(remote.RRsets))
	for _, rrset := range remote.RRsets {
		contents := make([]string, 0, len(rrset.Records))
		disabled := len(rrset.Records) > 0
		for _, rec := range rrset.Records {
			contents = append(contents, records.ContentFromPowerDNS(rrset.Type, rec.Content))
			if !rec.Disabled {
				disabled = false
			}
		}
		sets = append(sets, managedRecordView{
			Name: normalize.Display(rrset.Name), Relative: normalize.RelativeName(rrset.Name, remote.Name),
			Type: rrset.Type, TTL: rrset.TTL, Contents: contents, Disabled: disabled,
		})
	}
	sortManagedRecordViews(sets)
	payload := zoneRecordsPayload{Name: zone.Display(), RRsets: sets}

	// Revision hashing uses a canonical copy so harmless API ordering changes do
	// not create false conflicts while real RRset changes always do.
	canonical := append([]managedRecordView(nil), sets...)
	for i := range canonical {
		canonical[i].Contents = append([]string(nil), canonical[i].Contents...)
		sort.Strings(canonical[i].Contents)
	}
	sort.Slice(canonical, func(i, j int) bool {
		if canonical[i].Name == canonical[j].Name {
			return canonical[i].Type < canonical[j].Type
		}
		return canonical[i].Name < canonical[j].Name
	})
	return payload, resourceHash(canonical), nil
}

func sortManagedRecordViews(sets []managedRecordView) {
	sort.SliceStable(sets, func(i, j int) bool {
		leftName := strings.ToLower(strings.TrimSpace(sets[i].Relative))
		rightName := strings.ToLower(strings.TrimSpace(sets[j].Relative))
		if leftName == "@" && rightName != "@" {
			return true
		}
		if rightName == "@" && leftName != "@" {
			return false
		}
		if leftName != rightName {
			return leftName < rightName
		}
		return strings.ToUpper(sets[i].Type) < strings.ToUpper(sets[j].Type)
	})
}

func rrsetIdentityChanged(req rrsetRequest) bool {
	if strings.TrimSpace(req.OriginalName) == "" || strings.TrimSpace(req.OriginalType) == "" {
		return false
	}
	return !strings.EqualFold(strings.TrimSpace(req.OriginalName), strings.TrimSpace(req.Name)) ||
		!strings.EqualFold(strings.TrimSpace(req.OriginalType), strings.TrimSpace(req.Type))
}

func rrsetRequestFromPayload(payload any) (rrsetRequest, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return rrsetRequest{}, err
	}
	var change rrsetRequest
	if err := json.Unmarshal(raw, &change); err != nil {
		return rrsetRequest{}, err
	}
	return change, nil
}

func (s *Server) replaceManagedZoneRRset(ctx context.Context, zoneID string, req rrsetRequest) (map[string]any, error) {
	zone, err := s.deps.Zones.ByID(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	if zone.ManagementMode != zones.ModeManaged {
		return nil, errors.New("this zone is observation-only")
	}
	primary, err := s.deps.Zones.PrimaryPlacement(ctx, zone.ID)
	if err != nil {
		return nil, err
	}
	node, err := s.deps.Nodes.ByID(ctx, primary.NodeID)
	if err != nil {
		return nil, err
	}
	recordType := normalize.RecordType(req.Type)
	if recordType == "" {
		return nil, errors.New("record type is missing")
	}
	if recordType == "SOA" {
		return nil, errors.New("SOA records are not editable through this operation")
	}
	fullName := normalize.AbsoluteName(req.Name, zone.Name)
	if !normalize.InZone(fullName, zone.Name) {
		return nil, errors.New("record name lies outside the zone")
	}
	normalizedContents, err := records.NormalizeInputContents(ctx, recordType, req.Contents)
	if err != nil {
		return nil, err
	}
	req.Contents = normalizedContents
	if err := prepareTXTValueMutation(ctx, &req, recordType); err != nil {
		return nil, err
	}
	if len(req.Contents) > 0 {
		if err := records.ValidateRRset(ctx, recordType, fullName, zone.Name, req.Contents); err != nil {
			return nil, err
		}
	}
	client, err := s.deps.Nodes.Client(node)
	if err != nil {
		return nil, err
	}

	if req.Append {
		if recordType != "TXT" {
			return nil, errors.New("append is only supported for TXT records")
		}
		if strings.TrimSpace(req.OriginalName) != "" || strings.TrimSpace(req.OriginalType) != "" {
			return nil, errors.New("append cannot be combined with editing an existing record")
		}
		if len(req.Contents) == 0 {
			return nil, errors.New("at least one TXT value is required for append")
		}
		req.Contents, req.TTL, err = appendTXTValues(ctx, client, zone.Name, fullName, req.Contents, req.TTL)
		if err != nil {
			return nil, err
		}
	}

	// A record rename or type change is represented as one PowerDNS RRset patch:
	// create/replace the new identity and delete the old identity in the same
	// request. The old identity is optional so older clients keep working.
	originalName := ""
	originalType := ""
	identityChanged := false
	if strings.TrimSpace(req.OriginalName) != "" || strings.TrimSpace(req.OriginalType) != "" {
		if strings.TrimSpace(req.OriginalName) == "" || strings.TrimSpace(req.OriginalType) == "" {
			return nil, errors.New("original record name and type must be supplied together")
		}
		originalType = normalize.RecordType(req.OriginalType)
		if originalType == "" || originalType == "SOA" {
			return nil, errors.New("original record type is invalid")
		}
		originalName = normalize.AbsoluteName(req.OriginalName, zone.Name)
		if !normalize.InZone(originalName, zone.Name) {
			return nil, errors.New("original record name lies outside the zone")
		}
		identityChanged = originalName != fullName || originalType != recordType
	}

	if identityChanged {
		current, err := client.Zone(ctx, zone.Name)
		if err != nil {
			return nil, err
		}
		oldFound := false
		targetFound := false
		existingTypesAtTarget := make([]string, 0, 4)
		for _, currentSet := range current.RRsets {
			currentName := normalize.FQDN(currentSet.Name)
			currentType := normalize.RecordType(currentSet.Type)
			if currentName == originalName && currentType == originalType {
				oldFound = true
			}
			if currentName == fullName {
				if currentType == recordType {
					targetFound = true
				}
				// The original RRset will be deleted in the same patch and must not
				// be treated as a coexistence conflict with its replacement.
				if !(currentName == originalName && currentType == originalType) {
					existingTypesAtTarget = append(existingTypesAtTarget, currentType)
				}
			}
		}
		if !oldFound {
			return nil, errors.New("the original record no longer exists")
		}
		if targetFound {
			return nil, errors.New("a record with the new name and type already exists")
		}
		if err := records.ConflictsWithExisting(ctx, recordType, existingTypesAtTarget); err != nil {
			return nil, err
		}
	}

	changeType := "REPLACE"
	var values []powerdns.Record
	if req.OriginalContent != nil {
		values, req.TTL, err = replaceTXTValue(
			ctx, client, zone.Name, fullName, *req.OriginalContent, req.Contents,
		)
		if err != nil {
			return nil, err
		}
	} else {
		values = make([]powerdns.Record, 0, len(req.Contents))
		for _, content := range req.Contents {
			content = records.ContentForPowerDNS(recordType, content)
			if content == "" {
				continue
			}
			values = append(values, powerdns.Record{Content: content})
		}
	}
	if len(values) == 0 {
		changeType = "DELETE"
	}

	changes := make([]powerdns.RRset, 0, 2)
	if identityChanged && len(values) == 0 {
		changes = append(changes, powerdns.RRset{
			Name: originalName, Type: originalType, TTL: normalize.TTL(req.TTL, 3600), ChangeType: "DELETE",
		})
	} else {
		changes = append(changes, powerdns.RRset{
			Name: fullName, Type: recordType, TTL: normalize.TTL(req.TTL, 3600),
			ChangeType: changeType, Records: values,
		})
		if identityChanged {
			changes = append(changes, powerdns.RRset{
				Name: originalName, Type: originalType, TTL: normalize.TTL(req.TTL, 3600), ChangeType: "DELETE",
			})
		}
	}

	if err := client.PatchRRsets(ctx, zone.Name, changes); err != nil {
		return nil, err
	}
	if err := client.Notify(ctx, zone.Name); err != nil {
		s.log.Debug("notify after federated record change failed",
			slog.String("zone", zone.Display()), slog.String("error", err.Error()))
	}
	result := map[string]any{
		"status": strings.ToLower(changeType),
		"rrset": map[string]any{
			"name": normalize.Display(fullName), "type": recordType,
			"ttl": normalize.TTL(req.TTL, 3600),
		},
	}
	if identityChanged {
		result["moved_from"] = map[string]any{
			"name": normalize.Display(originalName), "type": originalType,
		}
	}
	return result, nil
}

func (s *Server) validateFederatedActor(credential *federation.Credential, actor federation.Actor) error {
	if credential == nil || credential.PeerInstanceUUID == "" || len(actor.Path) == 0 {
		return federation.ErrAccessDenied
	}
	if actor.Path[0] != actor.OriginInstanceUUID || actor.Path[len(actor.Path)-1] != credential.PeerInstanceUUID {
		return federation.ErrAccessDenied
	}
	if len(actor.Path) > federation.MaxHops {
		return federation.ErrHopLimit
	}
	seen := map[string]bool{}
	for _, hop := range actor.Path {
		if hop == "" || seen[hop] {
			return federation.ErrLoop
		}
		seen[hop] = true
	}
	return nil
}

func (s *Server) federationRelay(ctx context.Context, actor federation.Actor, route []string) (*federation.Connection, federation.Actor, []string, error) {
	local, err := s.deps.Federation.Meta(ctx)
	if err != nil {
		return nil, federation.Actor{}, nil, err
	}
	if len(route) == 0 || route[0] != local.InstanceUUID || len(route) > federation.MaxHops {
		return nil, federation.Actor{}, nil, errors.New("invalid federation resource route")
	}
	seen := map[string]bool{}
	for _, hop := range route {
		if strings.TrimSpace(hop) == "" || seen[hop] {
			return nil, federation.Actor{}, nil, federation.ErrLoop
		}
		seen[hop] = true
	}
	if len(route) == 1 {
		return nil, actor, route, nil
	}
	nextActor, err := actor.NextHop(local.InstanceUUID)
	if err != nil {
		return nil, federation.Actor{}, nil, err
	}
	if containsString(nextActor.Path, route[1]) {
		return nil, federation.Actor{}, nil, federation.ErrLoop
	}
	conn, err := s.deps.Federation.ConnectionByRemoteUUID(ctx, route[1])
	if err != nil {
		return nil, federation.Actor{}, nil, err
	}
	if !conn.AllowCascade {
		return nil, federation.Actor{}, nil, federation.ErrAccessDenied
	}
	return conn, nextActor, route[1:], nil
}

func (s *Server) handleFederationResourceSnapshot(w http.ResponseWriter, r *http.Request) {
	var req federation.ResourceSnapshotRequest
	credential, _, ok := s.federationRequest(w, r, &req)
	if !ok {
		return
	}
	if err := s.validateFederatedActor(credential, req.Actor); err != nil {
		writeError(w, r, http.StatusForbidden, "federation_actor_invalid", i18n.TC(r.Context(), "api.error.federation_actor_invalid"))
		return
	}
	local, err := s.deps.Federation.Meta(r.Context())
	if err != nil {
		s.internal(w, r, "reading federation metadata", err)
		return
	}

	result := federation.ResourceSnapshot{FetchedAt: dbNow()}
	localZones, err := s.deps.Zones.List(r.Context())
	if err != nil {
		s.internal(w, r, "listing federated zones", err)
		return
	}
	for _, zone := range localZones {
		if _, err := s.deps.Federation.Authorize(r.Context(), credential.ID, req.Actor, zone.ID, federation.AccessRead); err != nil {
			continue
		}
		view := zoneView(zone)
		if zone.ClusterID != "" {
			if cluster, err := s.deps.Clusters.ByID(r.Context(), zone.ClusterID); err == nil {
				view["cluster_name"] = cluster.Name
			}
		}
		payload, _ := json.Marshal(view)
		result.Resources = append(result.Resources, federation.Resource{
			Type: "zone", ID: zone.ID, OriginInstanceUUID: local.InstanceUUID,
			Route: []string{local.InstanceUUID}, Revision: resourceHash(view), Payload: payload,
		})
	}

	// Infrastructure is visible only to externally granted federation admins.
	if _, err := s.deps.Federation.Authorize(r.Context(), credential.ID, req.Actor, "", federation.AccessAdmin); err == nil {
		if nodes, listErr := s.deps.Nodes.List(r.Context()); listErr == nil {
			for _, node := range nodes {
				view := s.withMembership(r.Context(), toView(node))
				payload, _ := json.Marshal(view)
				result.Resources = append(result.Resources, federation.Resource{
					Type: "node", ID: node.ID, OriginInstanceUUID: local.InstanceUUID,
					Route: []string{local.InstanceUUID}, Revision: resourceHash(view), Payload: payload,
				})
			}
		}
		if clusters, listErr := s.deps.Clusters.List(r.Context()); listErr == nil {
			for i := range clusters {
				payload, _ := json.Marshal(clusters[i])
				result.Resources = append(result.Resources, federation.Resource{
					Type: "cluster", ID: clusters[i].ID, OriginInstanceUUID: local.InstanceUUID,
					Route: []string{local.InstanceUUID}, Revision: resourceHash(clusters[i]), Payload: payload,
				})
			}
		}
	}

	if len(req.Actor.Path) < federation.MaxHops {
		nextActor, hopErr := req.Actor.NextHop(local.InstanceUUID)
		if hopErr == nil {
			connections, listErr := s.deps.Federation.ListConnections(r.Context())
			if listErr == nil {
				for i := range connections {
					conn := &connections[i]
					if !conn.AllowCascade || containsString(nextActor.Path, conn.RemoteInstanceUUID) {
						continue
					}
					var downstream federation.ResourceSnapshot
					if err := s.deps.Federation.DoRemote(r.Context(), conn.ID, http.MethodPost,
						"/api/federation/v1/resources/snapshot",
						federation.ResourceSnapshotRequest{Actor: nextActor}, &downstream); err != nil {
						continue
					}
					for _, resource := range downstream.Resources {
						resource.Route = append([]string{local.InstanceUUID}, resource.Route...)
						if len(resource.Route) <= federation.MaxHops {
							result.Resources = append(result.Resources, resource)
						}
					}
				}
			}
		}
	}
	result.Resources = federation.DeduplicateResources(result.Resources)
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleFederationZoneCreate(w http.ResponseWriter, r *http.Request) {
	var req federation.ResourceRequest
	credential, _, ok := s.federationRequest(w, r, &req)
	if !ok {
		return
	}
	if err := s.validateFederatedActor(credential, req.Actor); err != nil {
		writeError(w, r, http.StatusForbidden, "federation_actor_invalid", i18n.TC(r.Context(), "api.error.federation_actor_invalid"))
		return
	}
	conn, actor, route, err := s.federationRelay(r.Context(), req.Actor, req.Route)
	if err != nil {
		writeError(w, r, http.StatusConflict, "federation_route_invalid", err.Error())
		return
	}
	if conn != nil {
		req.Actor, req.Route = actor, route
		var response federation.ResourceResponse
		if err := s.deps.Federation.DoRemote(r.Context(), conn.ID, http.MethodPost,
			"/api/federation/v1/zones/create", req, &response); err != nil {
			writeRemoteFederationError(w, r, err)
			return
		}
		local, _ := s.deps.Federation.Meta(r.Context())
		response.Resource.Route = append([]string{local.InstanceUUID}, response.Resource.Route...)
		writeJSON(w, http.StatusCreated, response)
		return
	}

	identity, err := s.deps.Federation.Authorize(r.Context(), credential.ID, req.Actor, "", federation.AccessAdmin)
	if err != nil {
		writeError(w, r, http.StatusForbidden, "federation_access_denied", i18n.TC(r.Context(), "federation.error.create_requires_admin"))
		return
	}

	raw, err := json.Marshal(req.Payload)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "federation.error.zone_unreadable"))
		return
	}
	var create createZoneRequest
	if err := json.Unmarshal(raw, &create); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "federation.error.zone_unreadable"))
		return
	}
	create.ClusterID = req.ObjectID
	if err := s.resolveCreateZoneRequest(r.Context(), &create); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "federation_zone_create_failed", err.Error())
		return
	}
	if create.PrimaryNodeID == "" {
		writeError(w, r, http.StatusUnprocessableEntity, "federation_zone_create_failed", i18n.TC(r.Context(), "api.error.federation_zone_create_failed"))
		return
	}

	operation, zone, err := s.deps.Orchestrator.CreateInCluster(r.Context(), zones.Actor{
		UserID: identity.OriginUserID, Name: identity.Username, RequestID: req.Actor.RequestID,
	}, zones.CreateZoneInput{
		Name: create.Name, Description: create.Description, ClusterID: create.ClusterID,
		PrimaryNodeID: create.PrimaryNodeID, Nameservers: create.Nameservers,
		SOA: s.zoneSOADefaults(r.Context()),
	})
	if err != nil {
		message := err.Error()
		if operation != nil && operation.Message != "" {
			message = operation.Message
		}
		writeError(w, r, http.StatusUnprocessableEntity, "federation_zone_create_failed", message)
		return
	}

	view := zoneView(zone)
	if cluster, clusterErr := s.deps.Clusters.ByID(r.Context(), zone.ClusterID); clusterErr == nil {
		view["cluster_name"] = cluster.Name
	}
	payload, _ := json.Marshal(view)
	local, _ := s.deps.Federation.Meta(r.Context())
	pathRaw, _ := json.Marshal(req.Actor.Path)
	_ = audit.Record(r.Context(), s.deps.DB, audit.Event{
		ActorType: audit.ActorFederated, ActorUserID: identity.OriginUserID, ActorName: identity.Username,
		Action: "zone.created", ObjectType: "zone", ObjectID: zone.ID, ObjectLabel: zone.Display(),
		After:     map[string]any{"cluster_id": zone.ClusterID, "primary_node_id": create.PrimaryNodeID, "nameservers": create.Nameservers},
		RequestID: req.Actor.RequestID, FederationConnectionID: credential.ID,
		FederationOriginInstanceUUID: req.Actor.OriginInstanceUUID, FederationPath: string(pathRaw),
	})
	message := i18n.TC(r.Context(), "federation.zone_created")
	if operation != nil && operation.Message != "" {
		message = operation.Message
	}
	writeJSON(w, http.StatusCreated, federation.ResourceResponse{
		Status: "created", Message: message,
		Resource: federation.Resource{
			Type: "zone", ID: zone.ID, OriginInstanceUUID: local.InstanceUUID,
			Route: []string{local.InstanceUUID}, Revision: resourceHash(view), Payload: payload,
		},
	})
}

func (s *Server) handleFederationZoneRecords(w http.ResponseWriter, r *http.Request) {
	var req federation.ResourceRequest
	credential, _, ok := s.federationRequest(w, r, &req)
	if !ok {
		return
	}
	if err := s.validateFederatedActor(credential, req.Actor); err != nil {
		writeError(w, r, http.StatusForbidden, "federation_actor_invalid", i18n.TC(r.Context(), "api.error.federation_actor_invalid"))
		return
	}
	conn, actor, route, err := s.federationRelay(r.Context(), req.Actor, req.Route)
	if err != nil {
		writeError(w, r, http.StatusConflict, "federation_route_invalid", err.Error())
		return
	}
	if conn != nil {
		req.Actor, req.Route = actor, route
		var response federation.ResourceResponse
		if err := s.deps.Federation.DoRemote(r.Context(), conn.ID, http.MethodPost,
			"/api/federation/v1/zones/records", req, &response); err != nil {
			writeRemoteFederationError(w, r, err)
			return
		}
		local, _ := s.deps.Federation.Meta(r.Context())
		response.Resource.Route = append([]string{local.InstanceUUID}, response.Resource.Route...)
		writeJSON(w, http.StatusOK, response)
		return
	}
	if _, err := s.deps.Federation.Authorize(r.Context(), credential.ID, req.Actor, req.ObjectID, federation.AccessRead); err != nil {
		writeError(w, r, http.StatusForbidden, "federation_access_denied", i18n.TC(r.Context(), "federation.error.no_read_access"))
		return
	}
	payload, revision, err := s.managedZoneRecords(r.Context(), req.ObjectID)
	if err != nil {
		writeError(w, r, http.StatusBadGateway, "federation_zone_read_failed", err.Error())
		return
	}
	raw, _ := json.Marshal(payload)
	local, _ := s.deps.Federation.Meta(r.Context())
	writeJSON(w, http.StatusOK, federation.ResourceResponse{Resource: federation.Resource{
		Type: "zone_records", ID: req.ObjectID, OriginInstanceUUID: local.InstanceUUID,
		Route: []string{local.InstanceUUID}, Revision: revision, Payload: raw,
	}})
}

func (s *Server) handleFederationZoneRRset(w http.ResponseWriter, r *http.Request) {
	var req federation.ResourceRequest
	credential, _, ok := s.federationRequest(w, r, &req)
	if !ok {
		return
	}
	if err := s.validateFederatedActor(credential, req.Actor); err != nil {
		writeError(w, r, http.StatusForbidden, "federation_actor_invalid", i18n.TC(r.Context(), "api.error.federation_actor_invalid"))
		return
	}
	conn, actor, route, err := s.federationRelay(r.Context(), req.Actor, req.Route)
	if err != nil {
		writeError(w, r, http.StatusConflict, "federation_route_invalid", err.Error())
		return
	}
	if conn != nil {
		change, decodeErr := rrsetRequestFromPayload(req.Payload)
		if decodeErr != nil {
			writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "federation.error.record_change_unreadable"))
			return
		}
		if rrsetIdentityChanged(change) && !federation.SupportsCapability(conn.Capabilities, "records.rename") {
			writeError(w, r, http.StatusConflict, "remote_record_rename_unsupported",
				i18n.TC(r.Context(), "federation.error.downstream_rename_unsupported"))
			return
		}
		if change.OriginalContent != nil && !federation.SupportsCapability(conn.Capabilities, "records.txt_value_edit") {
			writeError(w, r, http.StatusConflict, "remote_txt_value_edit_unsupported",
				i18n.TC(r.Context(), "federation.error.downstream_txt_edit_unsupported"))
			return
		}
		req.Actor, req.Route = actor, route
		var response federation.ResourceResponse
		if err := s.deps.Federation.DoRemote(r.Context(), conn.ID, http.MethodPut,
			"/api/federation/v1/zones/rrset", req, &response); err != nil {
			writeRemoteFederationError(w, r, err)
			return
		}
		local, _ := s.deps.Federation.Meta(r.Context())
		response.Resource.Route = append([]string{local.InstanceUUID}, response.Resource.Route...)
		writeJSON(w, http.StatusOK, response)
		return
	}
	identity, err := s.deps.Federation.Authorize(r.Context(), credential.ID, req.Actor, req.ObjectID, federation.AccessWrite)
	if err != nil {
		writeError(w, r, http.StatusForbidden, "federation_access_denied", i18n.TC(r.Context(), "federation.error.no_write_access"))
		return
	}
	_, currentRevision, err := s.managedZoneRecords(r.Context(), req.ObjectID)
	if err != nil {
		writeError(w, r, http.StatusBadGateway, "federation_zone_read_failed", err.Error())
		return
	}
	if req.BaseRevision != "" && req.BaseRevision != currentRevision {
		writeError(w, r, http.StatusConflict, "federation_revision_conflict",
			i18n.TC(r.Context(), "federation.error.revision_conflict"))
		return
	}
	change, err := rrsetRequestFromPayload(req.Payload)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "federation.error.record_change_unreadable"))
		return
	}
	result, err := s.replaceManagedZoneRRset(r.Context(), req.ObjectID, change)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "federation_record_write_failed", err.Error())
		return
	}
	payload, revision, err := s.managedZoneRecords(r.Context(), req.ObjectID)
	if err != nil {
		writeError(w, r, http.StatusBadGateway, "federation_zone_read_failed", err.Error())
		return
	}
	payloadRaw, _ := json.Marshal(payload)
	local, _ := s.deps.Federation.Meta(r.Context())
	pathRaw, _ := json.Marshal(req.Actor.Path)
	_ = audit.Record(r.Context(), s.deps.DB, audit.Event{
		ActorType: audit.ActorFederated, ActorUserID: identity.OriginUserID,
		ActorName: identity.Username, Action: "record.replaced", ObjectType: "zone",
		ObjectID: req.ObjectID, ObjectLabel: payload.Name, After: result,
		RequestID: req.Actor.RequestID, FederationConnectionID: credential.ID,
		FederationOriginInstanceUUID: req.Actor.OriginInstanceUUID, FederationPath: string(pathRaw),
	})
	writeJSON(w, http.StatusOK, federation.ResourceResponse{
		Status: fmt.Sprint(result["status"]), Resource: federation.Resource{
			Type: "zone_records", ID: req.ObjectID, OriginInstanceUUID: local.InstanceUUID,
			Route: []string{local.InstanceUUID}, Revision: revision, Payload: payloadRaw,
		},
	})
}

func (s *Server) handleFederationZonePush(w http.ResponseWriter, r *http.Request) {
	var req federation.ResourceRequest
	credential, _, ok := s.federationRequest(w, r, &req)
	if !ok {
		return
	}
	if err := s.validateFederatedActor(credential, req.Actor); err != nil {
		writeError(w, r, http.StatusForbidden, "federation_actor_invalid", i18n.TC(r.Context(), "api.error.federation_actor_invalid"))
		return
	}
	conn, actor, route, err := s.federationRelay(r.Context(), req.Actor, req.Route)
	if err != nil {
		writeError(w, r, http.StatusConflict, "federation_route_invalid", err.Error())
		return
	}
	if conn != nil {
		req.Actor, req.Route = actor, route
		var response federation.ResourceResponse
		if err := s.deps.Federation.DoRemote(r.Context(), conn.ID, http.MethodPost,
			"/api/federation/v1/zones/push", req, &response); err != nil {
			writeRemoteFederationError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, response)
		return
	}
	identity, err := s.deps.Federation.Authorize(r.Context(), credential.ID, req.Actor, req.ObjectID, federation.AccessWrite)
	if err != nil {
		writeError(w, r, http.StatusForbidden, "federation_access_denied", i18n.TC(r.Context(), "federation.error.no_write_access"))
		return
	}
	zone, err := s.deps.Zones.ByID(r.Context(), req.ObjectID)
	if err != nil {
		writeError(w, r, http.StatusNotFound, "zone_not_found", i18n.TC(r.Context(), "api.error.zone_not_found"))
		return
	}
	message := i18n.TC(r.Context(), "federation.zone_updated")
	if zone.ClusterID != "" {
		op, syncErr := s.deps.Orchestrator.SynchroniseCluster(r.Context(), zones.Actor{
			UserID: identity.OriginUserID, Name: identity.Username,
		}, zone.ClusterID)
		if syncErr != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "federation_zone_push_failed", syncErr.Error())
			return
		}
		if op != nil && op.Message != "" {
			message = op.Message
		}
	} else {
		primary, primaryErr := s.deps.Zones.PrimaryPlacement(r.Context(), zone.ID)
		if primaryErr != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "federation_zone_push_failed", primaryErr.Error())
			return
		}
		node, nodeErr := s.deps.Nodes.ByID(r.Context(), primary.NodeID)
		if nodeErr != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "federation_zone_push_failed", nodeErr.Error())
			return
		}
		client, clientErr := s.deps.Nodes.Client(node)
		if clientErr != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "federation_zone_push_failed", clientErr.Error())
			return
		}
		if notifyErr := client.Notify(r.Context(), zone.Name); notifyErr != nil {
			writeError(w, r, http.StatusBadGateway, "federation_zone_push_failed", notifyErr.Error())
			return
		}
		_ = s.deps.Orchestrator.Refresh(r.Context(), zone)
	}
	pathRaw, _ := json.Marshal(req.Actor.Path)
	_ = audit.Record(r.Context(), s.deps.DB, audit.Event{
		ActorType: audit.ActorFederated, ActorUserID: identity.OriginUserID, ActorName: identity.Username,
		Action: "zone.push", ObjectType: "zone", ObjectID: zone.ID, ObjectLabel: zone.Display(),
		RequestID: req.Actor.RequestID, FederationConnectionID: credential.ID,
		FederationOriginInstanceUUID: req.Actor.OriginInstanceUUID, FederationPath: string(pathRaw),
	})
	writeJSON(w, http.StatusOK, federation.ResourceResponse{Status: "pushed", Message: message})
}

func writeRemoteFederationError(w http.ResponseWriter, r *http.Request, err error) {
	var remote *federation.RemoteError
	if errors.As(err, &remote) {
		status := remote.StatusCode
		if status < 400 || status > 599 {
			status = http.StatusBadGateway
		}
		writeError(w, r, status, remote.Code, remote.Message)
		return
	}
	writeError(w, r, http.StatusBadGateway, "federation_remote_unreachable", err.Error())
}

func containsString(values []string, needle string) bool {
	for _, value := range values {
		if value == needle {
			return true
		}
	}
	return false
}

func dbNow() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}
