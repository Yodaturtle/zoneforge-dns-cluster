package app

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/i18n"
	"zoneforge/internal/operations"
	"zoneforge/internal/permissions"
	"zoneforge/internal/records"
	"zoneforge/internal/zones"
)

// searchHit is one matching record set.
type searchHit struct {
	ZoneID   string   `json:"zone_id"`
	Zone     string   `json:"zone"`
	NodeID   string   `json:"node_id"`
	NodeName string   `json:"node_name"`
	Name     string   `json:"name"`
	Relative string   `json:"relative"`
	Type     string   `json:"type"`
	TTL      int      `json:"ttl"`
	Contents []string `json:"contents"`
}

// handleSearch looks for a string across every managed zone.
//
// The question this answers comes up constantly in practice: "where is this IP
// still referenced" before a server is decommissioned, or "which zone has this
// hostname". Without it an operator opens zones one by one.
//
// Deliberately live rather than from an index: Zoneforge holds no copy of the
// records, and an index would be a second truth that can drift from PowerDNS.
func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if len(query) < 2 {
		writeError(w, r, http.StatusUnprocessableEntity, "query_too_short",
			i18n.TC(r.Context(), "search.error.term_too_short"))
		return
	}

	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 1000 {
			limit = parsed
		}
	}

	recordType := normalize.RecordType(r.URL.Query().Get("type"))

	list, err := s.deps.Zones.List(r.Context())
	if err != nil {
		s.internal(w, r, "searching", err)
		return
	}

	hits := make([]searchHit, 0, 32)
	var unreachable []string
	searched := 0

	for _, zone := range list {
		if !s.canAccessLocalZone(r, zone.ID) {
			continue
		}
		if len(hits) >= limit {
			break
		}

		zoneHits, nodeName, err := s.searchZone(r.Context(), zone, query, recordType, limit-len(hits))
		if err != nil {
			unreachable = append(unreachable, zone.Display())
			continue
		}

		searched++
		_ = nodeName
		if !s.requestCanReadInfrastructure(r) {
			for i := range zoneHits {
				zoneHits[i].NodeID = ""
				zoneHits[i].NodeName = ""
			}
		}
		hits = append(hits, zoneHits...)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"query":            query,
		"hits":             hits,
		"zones_searched":   searched,
		"zones_unreadable": unreachable,
		"truncated":        len(hits) >= limit,
	})
}

func (s *Server) requestCanReadInfrastructure(r *http.Request) bool {
	if set, isToken := r.Context().Value(ctxTokenPermissions).(permissions.Set); isToken {
		return set.Has(permissions.NodeRead)
	}
	actor := UserFrom(r.Context())
	return actor != nil && actor.SystemAdmin
}

func (s *Server) searchZone(ctx context.Context, zone *zones.Zone, query, recordType string, remaining int) ([]searchHit, string, error) {
	placement, err := s.deps.Zones.PrimaryPlacement(ctx, zone.ID)
	if err != nil {
		return nil, "", err
	}

	node, err := s.deps.Nodes.ByID(ctx, placement.NodeID)
	if err != nil {
		return nil, "", err
	}

	client, err := s.deps.Nodes.Client(node)
	if err != nil {
		return nil, node.Name, err
	}

	remote, err := client.Zone(ctx, zone.Name)
	if err != nil {
		return nil, node.Name, err
	}

	hits := make([]searchHit, 0, 8)

	for _, rrset := range remote.RRsets {
		if len(hits) >= remaining {
			break
		}
		if recordType != "" && rrset.Type != recordType {
			continue
		}

		// The name matches, or any of the record contents does. Both are what
		// somebody means when they type an address or a hostname.
		matched := strings.Contains(strings.ToLower(rrset.Name), query)

		contents := make([]string, 0, len(rrset.Records))
		for _, record := range rrset.Records {
			content := records.ContentFromPowerDNS(rrset.Type, record.Content)
			contents = append(contents, content)
			if strings.Contains(strings.ToLower(content), query) {
				matched = true
			}
		}

		if !matched {
			continue
		}

		hits = append(hits, searchHit{
			ZoneID: zone.ID, Zone: zone.Display(),
			NodeID: node.ID, NodeName: node.Name,
			Name:     normalize.Display(rrset.Name),
			Relative: normalize.RelativeName(rrset.Name, zone.Name),
			Type:     rrset.Type, TTL: rrset.TTL, Contents: contents,
		})
	}

	return hits, node.Name, nil
}

// --- Bulk operations ------------------------------------------------------

type bulkRequest struct {
	ZoneIDs []string `json:"zone_ids"`
	Action  string   `json:"action"`
}

// handleBulkZones applies one action to several zones.
//
// Only actions that are safe to repeat are offered: checking state, taking a
// snapshot, restoring. Anything destructive stays a single decision per zone -
// a checkbox is too little deliberation for deleting DNS data.
func (s *Server) handleBulkZones(w http.ResponseWriter, r *http.Request) {
	var req bulkRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	if len(req.ZoneIDs) == 0 {
		writeError(w, r, http.StatusUnprocessableEntity, "no_zones", i18n.TC(r.Context(), "api.error.no_zones"))
		return
	}
	if len(req.ZoneIDs) > 100 {
		writeError(w, r, http.StatusUnprocessableEntity, "too_many",
			i18n.TC(r.Context(), "api.error.too_many"))
		return
	}

	type result struct {
		ZoneID  string `json:"zone_id"`
		Zone    string `json:"zone"`
		OK      bool   `json:"ok"`
		Message string `json:"message"`
	}

	// Up to five zones run in the foreground: that is fast enough, and the
	// interface can show the result directly. Above that the work moves to
	// the background, because otherwise the browser waits.
	if len(req.ZoneIDs) > 5 {
		s.bulkInBackground(w, r, req)
		return
	}

	results := make([]result, 0, len(req.ZoneIDs))
	succeeded := 0

	for _, zoneID := range req.ZoneIDs {
		zone, err := s.deps.Zones.ByID(r.Context(), zoneID)
		if err != nil {
			results = append(results, result{ZoneID: zoneID, OK: false,
				Message: i18n.TC(r.Context(), "search.state.not_found")})
			continue
		}

		entry := result{ZoneID: zoneID, Zone: zone.Display(), OK: true}

		switch req.Action {
		case "refresh":
			if err := s.deps.Orchestrator.Refresh(r.Context(), zone); err != nil {
				entry.OK, entry.Message = false, err.Error()
			} else {
				entry.Message = i18n.TC(r.Context(), "search.state.checked")
			}

		case "snapshot":
			snapshot, err := s.deps.Orchestrator.TakeSnapshot(r.Context(), zone, true)
			if err != nil {
				entry.OK, entry.Message = false, err.Error()
			} else {
				entry.Message = "Serial " + strconv.FormatUint(uint64(snapshot.Serial), 10)
			}

		case "restore":
			operation, err := s.deps.Orchestrator.Restore(r.Context(), s.actor(r), zoneID)
			if err != nil {
				entry.OK, entry.Message = false, err.Error()
			} else {
				entry.Message = operation.Message
			}

		default:
			writeError(w, r, http.StatusUnprocessableEntity, "unknown_action",
				i18n.TC(r.Context(), "search.error.unknown_action", i18n.P{"action": req.Action}))
			return
		}

		if entry.OK {
			succeeded++
		}
		results = append(results, entry)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"action": req.Action, "succeeded": succeeded,
		"total": len(req.ZoneIDs), "results": results,
	})
}

// bulkInBackground runs a bulk action as a background operation.
func (s *Server) bulkInBackground(w http.ResponseWriter, r *http.Request, req bulkRequest) {
	actor := s.actor(r)

	operation, err := s.deps.Runner.Go(r.Context(), operations.StartInput{
		Type: "zone.bulk_" + req.Action, ObjectType: "instance", ObjectID: "default",
		ObjectLabel: i18n.TC(r.Context(), "search.zone_count", i18n.P{"count": len(req.ZoneIDs)}),
		ActorUserID: actor.UserID, ActorName: actor.Name, RequestID: actor.RequestID,
	}, func(ctx context.Context, rec *operations.Recorder) {
		succeeded := 0

		for _, zoneID := range req.ZoneIDs {
			zone, err := s.deps.Zones.ByID(ctx, zoneID)
			if err != nil {
				rec.Note(ctx, zoneID, i18n.TC(ctx, "search.state.not_found"))
				continue
			}

			var actionErr error
			switch req.Action {
			case "refresh":
				actionErr = s.deps.Orchestrator.Refresh(ctx, zone)
			case "snapshot":
				_, actionErr = s.deps.Orchestrator.TakeSnapshot(ctx, zone, true)
			case "restore":
				_, actionErr = s.deps.Orchestrator.Restore(ctx, actor, zoneID)
			}

			rec.Step(ctx, zone.Display(), "", "", actionErr)
			if actionErr == nil {
				succeeded++
			}
		}

		rec.Finish(ctx, i18n.TC(ctx, "search.bulk.done", i18n.P{"done": succeeded, "total": len(req.ZoneIDs)}))
	})
	if err != nil {
		s.internal(w, r, "starting bulk action", err)
		return
	}

	writeJSON(w, http.StatusAccepted, map[string]any{
		"operation": operation,
		"note":      i18n.TC(r.Context(), "search.bulk.background", i18n.P{"count": len(req.ZoneIDs)}),
	})
}
