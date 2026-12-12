package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"zoneforge/internal/audit"
	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/federation"
	"zoneforge/internal/i18n"
	"zoneforge/internal/records"
	"zoneforge/internal/zones"
)

type soaUpdateRequest struct {
	TTL         int `json:"ttl"`
	Refresh     int `json:"refresh"`
	Retry       int `json:"retry"`
	Expire      int `json:"expire"`
	NegativeTTL int `json:"negative_ttl"`
}

func (r soaUpdateRequest) settings() records.SOASettings {
	return records.SOASettings{
		TTL:         r.TTL,
		Refresh:     r.Refresh,
		Retry:       r.Retry,
		Expire:      r.Expire,
		NegativeTTL: r.NegativeTTL,
	}
}

func soaUpdateRequestFromPayload(payload any) (soaUpdateRequest, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return soaUpdateRequest{}, err
	}
	var request soaUpdateRequest
	if err := json.Unmarshal(raw, &request); err != nil {
		return soaUpdateRequest{}, err
	}
	return request, nil
}

func soaView(record records.SOARecord) map[string]any {
	return map[string]any{
		"primary":      record.Primary,
		"rname":        record.RName,
		"serial":       record.Serial,
		"ttl":          record.TTL,
		"refresh":      record.Refresh,
		"retry":        record.Retry,
		"expire":       record.Expire,
		"negative_ttl": record.NegativeTTL,
	}
}

func findSOA(remote *powerdns.Zone) (*powerdns.RRset, records.SOARecord, error) {
	if remote == nil {
		return nil, records.SOARecord{}, errors.New("zone response is empty")
	}
	for i := range remote.RRsets {
		set := &remote.RRsets[i]
		if normalize.RecordType(set.Type) != "SOA" {
			continue
		}
		if len(set.Records) != 1 {
			return nil, records.SOARecord{}, fmt.Errorf("SOA RRset contains %d records instead of one", len(set.Records))
		}
		if set.Records[0].Disabled {
			return nil, records.SOARecord{}, errors.New("SOA record is disabled")
		}
		parsed, err := records.ParseSOARecord(set.Records[0].Content, set.TTL)
		if err != nil {
			return nil, records.SOARecord{}, err
		}
		return set, parsed, nil
	}
	return nil, records.SOARecord{}, errors.New("zone has no SOA record")
}

func (s *Server) updateManagedZoneSOA(ctx context.Context, zoneID string, request soaUpdateRequest) (map[string]any, error) {
	settings := request.settings()
	if err := records.ValidateSOASettings(settings); err != nil {
		return nil, err
	}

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
	client, err := s.deps.Nodes.Client(node)
	if err != nil {
		return nil, err
	}

	currentZone, err := client.Zone(ctx, zone.Name)
	if err != nil {
		return nil, err
	}
	_, current, err := findSOA(currentZone)
	if err != nil {
		return nil, err
	}

	serial := records.NextSOASerial(current.Serial)
	content, err := records.SOAContentWithSettings(current, settings, serial)
	if err != nil {
		return nil, err
	}
	change := powerdns.RRset{
		Name:       normalize.FQDN(zone.Name),
		Type:       "SOA",
		TTL:        settings.TTL,
		ChangeType: "REPLACE",
		Records:    []powerdns.Record{{Content: content}},
	}
	if err := client.PatchRRsets(ctx, zone.Name, []powerdns.RRset{change}); err != nil {
		return nil, err
	}
	if err := client.Notify(ctx, zone.Name); err != nil {
		s.log.Debug("notify after SOA change failed",
			slog.String("zone", zone.Display()), slog.String("error", err.Error()))
	}

	// Read back the authoritative value because PowerDNS may apply its own SOA
	// edit policy while processing an API change.
	updatedZone, err := client.Zone(ctx, zone.Name)
	if err != nil {
		return nil, err
	}
	_, updated, err := findSOA(updatedZone)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"status": "updated",
		"before": soaView(current),
		"after":  soaView(updated),
	}, nil
}

// handleManagedZoneSOA updates an existing zone locally or delegates the same
// operation to the authoritative remote Zoneforge instance.
func (s *Server) handleManagedZoneSOA(w http.ResponseWriter, r *http.Request) {
	var request soaUpdateRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "soa.error.unreadable"))
		return
	}
	if err := records.ValidateSOASettings(request.settings()); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "invalid_soa", err.Error())
		return
	}

	ref, remote, err := federation.DecodeRemoteRef(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_remote_reference", err.Error())
		return
	}
	if !remote {
		result, err := s.updateManagedZoneSOA(r.Context(), r.PathValue("id"), request)
		if err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "soa_update_failed", err.Error())
			return
		}
		s.audit(r, audit.Event{
			Action: "zone.soa_updated", ObjectType: "zone", ObjectID: r.PathValue("id"),
			Before: result["before"], After: result["after"],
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
	if !federation.SupportsCapability(connection.Capabilities, "soa.update") {
		writeError(w, r, http.StatusConflict, "remote_soa_update_unsupported",
			i18n.TC(r.Context(), "remote.error.soa_unsupported"))
		return
	}

	cached, cacheErr := s.deps.Federation.CachedResource(r.Context(), ref.ConnectionID, actor,
		"zone_records", ref.ObjectID, ref.Route)
	if cacheErr != nil {
		var read federation.ResourceResponse
		readErr := s.deps.Federation.DoRemote(r.Context(), ref.ConnectionID, http.MethodPost,
			"/api/federation/v1/zones/records", federation.ResourceRequest{
				Actor: actor, Route: ref.Route, ObjectID: ref.ObjectID,
			}, &read)
		if readErr != nil {
			writeRemoteFederationError(w, r, readErr)
			return
		}
		_ = s.deps.Federation.UpsertCachedResource(r.Context(), ref.ConnectionID, actor, read.Resource, "", false)
		cached = &federation.CachedResource{Resource: read.Resource, ConnectionID: ref.ConnectionID}
	}

	remoteRequest := federation.ResourceRequest{
		Actor: actor, Route: ref.Route, ObjectID: ref.ObjectID,
		BaseRevision: cached.Revision, Operation: "soa.update", Payload: request,
	}
	var response federation.ResourceResponse
	err = s.deps.Federation.DoRemote(r.Context(), ref.ConnectionID, http.MethodPut,
		"/api/federation/v1/zones/soa", remoteRequest, &response)
	if err != nil {
		if federation.IsConflictRemoteError(err) {
			s.refreshRemoteZoneRecords(r.Context(), ref.ConnectionID, actor, ref)
			writeError(w, r, http.StatusConflict, "remote_revision_conflict",
				i18n.TC(r.Context(), "remote.error.soa_revision_conflict"))
			return
		}
		writeRemoteFederationError(w, r, err)
		return
	}
	_ = s.deps.Federation.UpsertCachedResource(r.Context(), ref.ConnectionID, actor, response.Resource, "", false)
	s.audit(r, audit.Event{
		Action: "remote.soa_updated", ObjectType: "remote_zone", ObjectID: ref.ObjectID,
		FederationConnectionID:       ref.ConnectionID,
		FederationOriginInstanceUUID: response.Resource.OriginInstanceUUID,
		After:                        request,
	})
	writeJSON(w, http.StatusOK, map[string]any{"status": response.Status})
}

func (s *Server) handleFederationZoneSOA(w http.ResponseWriter, r *http.Request) {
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
		if !federation.SupportsCapability(conn.Capabilities, "soa.update") {
			writeError(w, r, http.StatusConflict, "remote_soa_update_unsupported",
				i18n.TC(r.Context(), "federation.error.downstream_soa_unsupported"))
			return
		}
		req.Actor, req.Route = actor, route
		var response federation.ResourceResponse
		if err := s.deps.Federation.DoRemote(r.Context(), conn.ID, http.MethodPut,
			"/api/federation/v1/zones/soa", req, &response); err != nil {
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
			i18n.TC(r.Context(), "federation.error.soa_revision_conflict"))
		return
	}
	request, err := soaUpdateRequestFromPayload(req.Payload)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "soa.error.unreadable"))
		return
	}
	result, err := s.updateManagedZoneSOA(r.Context(), req.ObjectID, request)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "federation_soa_update_failed", err.Error())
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
		ActorName: identity.Username, Action: "zone.soa_updated", ObjectType: "zone",
		ObjectID: req.ObjectID, ObjectLabel: payload.Name,
		Before: result["before"], After: result["after"],
		RequestID: req.Actor.RequestID, FederationConnectionID: credential.ID,
		FederationOriginInstanceUUID: req.Actor.OriginInstanceUUID, FederationPath: string(pathRaw),
	})
	writeJSON(w, http.StatusOK, federation.ResourceResponse{
		Status: "updated",
		Resource: federation.Resource{
			Type: "zone_records", ID: req.ObjectID, OriginInstanceUUID: local.InstanceUUID,
			Route: []string{local.InstanceUUID}, Revision: revision, Payload: payloadRaw,
		},
	})
}
