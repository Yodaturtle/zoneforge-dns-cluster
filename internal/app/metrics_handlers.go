package app

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"zoneforge/internal/metrics"
	"zoneforge/internal/nodes"
	"zoneforge/internal/permissions"
)

// handleMetrics serves the history behind the dashboard charts.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if s.deps.Metrics == nil {
		writeJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}

	hours := 24
	if raw := r.URL.Query().Get("hours"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 720 {
			hours = parsed
		}
	}

	buckets := 48
	if hours > 48 {
		buckets = 60
	}

	actor := UserFrom(r.Context())
	showInfrastructure := actor != nil

	var err error
	nodeSeries := []metrics.Bucket{}
	if showInfrastructure {
		nodeSeries, err = s.deps.Metrics.Series(r.Context(), metrics.KindNode, "", hours, buckets)
		if err != nil {
			s.internal(w, r, "reading node history", err)
			return
		}
	}
	globalZoneMetrics := false
	if tokenSet, isToken := r.Context().Value(ctxTokenPermissions).(permissions.Set); isToken {
		globalZoneMetrics = tokenSet.Has(permissions.ZoneRead)
	} else if actor := UserFrom(r.Context()); actor != nil {
		globalZoneMetrics = actor.GlobalZoneAccess
	}

	zoneSeries := []metrics.Bucket{}
	if globalZoneMetrics {
		zoneSeries, err = s.deps.Metrics.Series(r.Context(), metrics.KindZone, "", hours, buckets)
		if err != nil {
			s.internal(w, r, "reading zone history", err)
			return
		}
	}

	nodeSummaries := []metrics.SubjectSummary{}
	var currentNodeNames map[string]string
	var currentNodeList []*nodes.Node
	if showInfrastructure {
		currentNodeNames = map[string]string{}
		if s.deps.Nodes != nil {
			if listed, listErr := s.deps.Nodes.List(r.Context()); listErr == nil {
				currentNodeList = listed
				for _, node := range listed {
					currentNodeNames[node.ID] = node.Name
				}
			}
		}

		nodeSummaries, err = s.deps.Metrics.Summaries(r.Context(), metrics.KindNode, hours)
		if err != nil {
			s.internal(w, r, "summarising nodes", err)
			return
		}
		applyCurrentNodeNames(nodeSummaries, currentNodeNames)
		for i := range nodeSummaries {
			strip, err := s.deps.Metrics.RecentStrip(r.Context(), metrics.KindNode,
				nodeSummaries[i].SubjectID, 40)
			if err == nil {
				nodeSummaries[i].Strip = strip
			}
		}
	}

	powerDNSStats := []map[string]any{}
	if showInfrastructure && currentNodeList != nil {
		powerDNSStats = make([]map[string]any, len(currentNodeList))
		var statsWG sync.WaitGroup
		for index, node := range currentNodeList {
			index, node := index, node
			statsWG.Add(1)
			go func() {
				defer statsWG.Done()
				entry := map[string]any{
					"subject_id": node.ID, "subject_name": node.Name, "available": false,
				}
				client, clientErr := s.deps.Nodes.Client(node)
				if clientErr != nil {
					entry["error"] = clientErr.Error()
					powerDNSStats[index] = entry
					return
				}

				stats, statsErr := client.Statistics(r.Context())
				if statsErr != nil {
					entry["error"] = statsErr.Error()
					powerDNSStats[index] = entry
					return
				}

				values := map[string]int64{}
				for _, stat := range stats {
					if value, parseErr := strconv.ParseInt(strings.TrimSpace(stat.Value), 10, 64); parseErr == nil {
						values[stat.Name] = value
					}
				}
				entry["available"] = true
				entry["udp_queries"] = values["udp-queries"]
				entry["tcp_queries"] = values["tcp-queries"]
				entry["servfail_packets"] = values["servfail-packets"]
				entry["timedout_packets"] = values["timedout-packets"]
				entry["latency_us"] = values["latency"]
				entry["packetcache_hit"] = values["packetcache-hit"]
				entry["packetcache_miss"] = values["packetcache-miss"]
				entry["query_cache_hit"] = values["query-cache-hit"]
				entry["query_cache_miss"] = values["query-cache-miss"]
				powerDNSStats[index] = entry
			}()
		}
		statsWG.Wait()
	}

	trafficSeries := []metrics.TrafficBucket{}
	if showInfrastructure && currentNodeList != nil {
		nodeIDs := make([]string, 0, len(currentNodeList))
		for _, node := range currentNodeList {
			nodeIDs = append(nodeIDs, node.ID)
		}
		trafficSeries, err = s.deps.Metrics.TrafficSeries(r.Context(), nodeIDs, hours, buckets)
		if err != nil {
			s.internal(w, r, "reading PowerDNS traffic history", err)
			return
		}
	}

	zoneSummaries, err := s.deps.Metrics.Summaries(r.Context(), metrics.KindZone, hours)
	if err != nil {
		s.internal(w, r, "summarising zones", err)
		return
	}

	// Only the zones that actually had a problem: a list of everything that
	// works is not information.
	troubled := make([]metrics.SubjectSummary, 0, 5)
	for _, summary := range zoneSummaries {
		if !globalZoneMetrics && !s.canAccessLocalZone(r, summary.SubjectID) {
			continue
		}
		if summary.Failures > 0 && len(troubled) < 5 {
			troubled = append(troubled, summary)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"available":      true,
		"hours":          hours,
		"node_series":    nodeSeries,
		"powerdns_stats": powerDNSStats,
		"traffic_series": trafficSeries,
		"zone_series":    zoneSeries,
		"nodes":          nodeSummaries,
		"zones_at_risk":  troubled,
		"operations":     s.visibleOperationStats(r),
	})
}

func applyCurrentNodeNames(summaries []metrics.SubjectSummary, currentNames map[string]string) {
	for i := range summaries {
		if name := strings.TrimSpace(currentNames[summaries[i].SubjectID]); name != "" {
			summaries[i].SubjectName = name
		}
	}
}

func (s *Server) visibleOperationStats(r *http.Request) map[string]int {
	if actor := UserFrom(r.Context()); actor != nil && actor.SystemAdmin {
		return s.operationStats(r)
	}
	return map[string]int{"succeeded": 0, "partial": 0, "failed": 0, "running": 0}
}

// operationStats counts how the recent operations ended. Partial is reported
// separately from failed on purpose: "some nodes took the change" is a
// different situation to "nothing happened".
func (s *Server) operationStats(r *http.Request) map[string]int {
	stats := map[string]int{"succeeded": 0, "partial": 0, "failed": 0, "running": 0}
	if s.deps.DB == nil {
		return stats
	}

	since := time.Now().UTC().Add(-7 * 24 * time.Hour).Format("2006-01-02T15:04:05.000Z")

	rows, err := s.deps.DB.QueryContext(r.Context(),
		"SELECT status, COUNT(*) FROM operations WHERE started_at >= ? GROUP BY status", since)
	if err != nil {
		return stats
	}
	defer rows.Close()

	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			continue
		}
		stats[strings.ToLower(status)] = count
	}
	return stats
}
