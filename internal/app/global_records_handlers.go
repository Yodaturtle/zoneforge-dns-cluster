package app

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"zoneforge/internal/federation"
)

type globalRecordHit struct {
	ZoneID         string   `json:"zone_id"`
	Zone           string   `json:"zone"`
	Remote         bool     `json:"remote"`
	RemoteInstance string   `json:"remote_instance,omitempty"`
	Name           string   `json:"name"`
	Type           string   `json:"type"`
	TTL            int      `json:"ttl"`
	Value          string   `json:"value"`
	Values         []string `json:"values"`
	CanManage      bool     `json:"can_manage"`
}

func recordMatches(hit globalRecordHit, query, recordType string) bool {
	if recordType != "" && !strings.EqualFold(hit.Type, recordType) {
		return false
	}
	if query == "" {
		return true
	}
	haystack := strings.ToLower(strings.Join([]string{hit.Name, hit.Zone, hit.Type, hit.Value}, "\n"))
	return strings.Contains(haystack, query)
}

func appendRecordPayload(hits []globalRecordHit, payload zoneRecordsPayload, zoneID string, remote bool, instance string, canManage bool, query, recordType string) []globalRecordHit {
	for _, rrset := range payload.RRsets {
		values := append([]string(nil), rrset.Contents...)
		hit := globalRecordHit{
			ZoneID: zoneID, Zone: payload.Name, Remote: remote, RemoteInstance: instance,
			Name: rrset.Relative, Type: rrset.Type, TTL: rrset.TTL,
			Value: strings.Join(values, " · "), Values: values, CanManage: canManage,
		}
		if recordMatches(hit, query, recordType) {
			hits = append(hits, hit)
		}
	}
	return hits
}

func (s *Server) handleGlobalRecords(w http.ResponseWriter, r *http.Request) {
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	recordType := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("type")))
	hits := make([]globalRecordHit, 0, 128)
	unreadable := []string{}

	localZones, err := s.deps.Zones.List(r.Context())
	if err != nil {
		s.internal(w, r, "listing zones for record search", err)
		return
	}
	for _, zone := range localZones {
		if !s.canAccessLocalZone(r, zone.ID) {
			continue
		}
		payload, _, err := s.managedZoneRecords(r.Context(), zone.ID)
		if err != nil {
			unreadable = append(unreadable, zone.Display())
			continue
		}
		canManage := zone.ManagementMode == "managed" && s.canManageLocalZone(r, zone.ID)
		hits = appendRecordPayload(hits, payload, zone.ID, false, "", canManage, query, recordType)
	}

	if s.deps.Federation != nil {
		actor, actorErr := s.federationActorForRequest(r)
		if actorErr == nil {
			connections, listErr := s.deps.Federation.ListConnections(r.Context())
			if listErr == nil {
				for i := range connections {
					connection := &connections[i]
					resources, cacheErr := s.deps.Federation.CachedResources(r.Context(), connection.ID, actor, "zone")
					if fresh, refreshErr := s.refreshRemoteSnapshot(r.Context(), connection, actor); refreshErr == nil {
						resources = resources[:0]
						for _, resource := range fresh.Resources {
							if resource.Type == "zone" {
								resources = append(resources, federation.CachedResource{
									Resource: resource, ConnectionID: connection.ID, FetchedAt: fresh.FetchedAt,
								})
							}
						}
					} else if cacheErr != nil {
						continue
					}

					for _, resource := range resources {
						ref := federation.RemoteRef{
							ConnectionID: connection.ID, Route: resource.Route,
							Type: "zone", ObjectID: resource.ID,
						}
						encoded, encodeErr := federation.EncodeRemoteRef(ref)
						if encodeErr != nil {
							continue
						}

						var response federation.ResourceResponse
						remoteErr := s.deps.Federation.DoRemote(r.Context(), connection.ID, http.MethodPost,
							"/api/federation/v1/zones/records", federation.ResourceRequest{
								Actor: actor, Route: resource.Route, ObjectID: resource.ID,
							}, &response)
						var payload zoneRecordsPayload
						if remoteErr == nil {
							_ = s.deps.Federation.UpsertCachedResource(r.Context(), connection.ID, actor, response.Resource, "", false)
							if err := json.Unmarshal(response.Resource.Payload, &payload); err != nil {
								continue
							}
						} else {
							cached, cachedErr := s.deps.Federation.CachedResource(r.Context(), connection.ID, actor,
								"zone_records", resource.ID, resource.Route)
							if cachedErr != nil || json.Unmarshal(cached.Payload, &payload) != nil {
								unreadable = append(unreadable, remoteZoneLabel(resource))
								continue
							}
						}
						canManage := false
						if remoteErr == nil {
							canManage, _ = s.deps.Federation.LocalRemoteAllowed(r.Context(), connection.ID,
								UserFrom(r.Context()).ID, resource.ID, federation.AccessWrite)
						}
						hits = appendRecordPayload(hits, payload, encoded, true, connection.DisplayName, canManage, query, recordType)
					}
				}
			}
		}
	}

	sort.SliceStable(hits, func(i, j int) bool {
		leftName := strings.ToLower(hits[i].Name)
		rightName := strings.ToLower(hits[j].Name)
		if leftName != rightName {
			return leftName < rightName
		}
		if hits[i].Type != hits[j].Type {
			return hits[i].Type < hits[j].Type
		}
		if hits[i].Value != hits[j].Value {
			return hits[i].Value < hits[j].Value
		}
		return strings.ToLower(hits[i].Zone) < strings.ToLower(hits[j].Zone)
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"records": hits, "unreadable_zones": unreadable,
	})
}

func remoteZoneLabel(resource federation.CachedResource) string {
	var view map[string]any
	if json.Unmarshal(resource.Payload, &view) == nil {
		if name, ok := view["name"].(string); ok && strings.TrimSpace(name) != "" {
			return strings.TrimSpace(name)
		}
	}
	return resource.ID
}
