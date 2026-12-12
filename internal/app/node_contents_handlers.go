package app

import (
	"net/http"
	"sort"
	"strings"
	"sync"

	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/records"
)

type nodeContentZone struct {
	Name    string              `json:"name"`
	Role    string              `json:"role"`
	Serial  uint32              `json:"serial"`
	DNSSEC  bool                `json:"dnssec"`
	Masters []string            `json:"masters"`
	Managed bool                `json:"managed"`
	RRsets  []managedRecordView `json:"rrsets"`
	Error   string              `json:"error,omitempty"`
}

func nodeRecordViews(zone *powerdns.Zone) []managedRecordView {
	result := make([]managedRecordView, 0, len(zone.RRsets))
	for _, rrset := range zone.RRsets {
		contents := make([]string, 0, len(rrset.Records))
		disabled := len(rrset.Records) > 0
		for _, record := range rrset.Records {
			contents = append(contents, records.ContentFromPowerDNS(rrset.Type, record.Content))
			if !record.Disabled {
				disabled = false
			}
		}
		result = append(result, managedRecordView{
			Name: normalize.Display(rrset.Name), Relative: normalize.RelativeName(rrset.Name, zone.Name),
			Type: rrset.Type, TTL: rrset.TTL, Contents: contents, Disabled: disabled,
		})
	}
	sortManagedRecordViews(result)
	return result
}

func (s *Server) handleNodeContents(w http.ResponseWriter, r *http.Request) {
	node, ok := s.lookupNode(w, r)
	if !ok {
		return
	}
	client, err := s.deps.Nodes.Client(node)
	if err != nil {
		s.internal(w, r, "building node client", err)
		return
	}
	listed, err := client.Zones(r.Context())
	if err != nil {
		s.nodeError(w, r, node.Name, err)
		return
	}

	managedNames := map[string]bool{}
	if known, listErr := s.deps.Zones.List(r.Context()); listErr == nil {
		for _, zone := range known {
			placements, placementErr := s.deps.Zones.Placements(r.Context(), zone.ID)
			if placementErr != nil {
				continue
			}
			for _, placement := range placements {
				if placement.NodeID == node.ID {
					managedNames[strings.ToLower(normalize.FQDN(zone.Name))] = true
					break
				}
			}
		}
	}

	result := make([]nodeContentZone, len(listed))
	semaphore := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for index := range listed {
		index := index
		summary := listed[index]
		wg.Add(1)
		go func() {
			defer wg.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			entry := nodeContentZone{
				Name: normalize.Display(summary.Name), Role: summary.PrimaryRole(), Serial: summary.Serial,
				DNSSEC: summary.DNSSEC, Masters: append([]string(nil), summary.Masters...),
				Managed: managedNames[strings.ToLower(normalize.FQDN(summary.Name))],
			}
			detail, detailErr := client.Zone(r.Context(), summary.Name)
			if detailErr != nil {
				entry.Error = detailErr.Error()
				result[index] = entry
				return
			}
			entry.Role = detail.PrimaryRole()
			entry.Serial = detail.Serial
			entry.DNSSEC = detail.DNSSEC
			entry.Masters = append([]string(nil), detail.Masters...)
			entry.RRsets = nodeRecordViews(detail)
			result[index] = entry
		}()
	}
	wg.Wait()

	sort.SliceStable(result, func(i, j int) bool {
		return strings.ToLower(result[i].Name) < strings.ToLower(result[j].Name)
	})
	totalRecords := 0
	unmanagedZones := 0
	unreadableZones := 0
	for _, zone := range result {
		if !zone.Managed {
			unmanagedZones++
		}
		if zone.Error != "" {
			unreadableZones++
		}
		for _, rrset := range zone.RRsets {
			totalRecords += len(rrset.Contents)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"node": toView(node), "zones": result,
		"zone_count": len(result), "record_count": totalRecords,
		"unmanaged_zone_count": unmanagedZones, "unreadable_zone_count": unreadableZones,
	})
}
