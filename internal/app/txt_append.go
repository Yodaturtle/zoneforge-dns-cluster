package app

import (
	"context"

	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/records"
)

// appendTXTValues reads the current TXT RRset and merges new logical values
// into it. PowerDNS stores all records with the same owner name and type as one
// RRset, so blindly sending REPLACE for a second TXT value would delete values
// that are already present (for example an SPF policy at the zone apex).
//
// The existing RRset TTL wins because DNS permits only one TTL for the whole
// set. A newly created TXT RRset uses requestedTTL.
func appendTXTValues(ctx context.Context, client *powerdns.Client, zoneName, fullName string, added []string, requestedTTL int) ([]string, int, error) {
	zone, err := client.Zone(ctx, zoneName)
	if err != nil {
		return nil, 0, err
	}

	for _, rrset := range zone.RRsets {
		if normalize.FQDN(rrset.Name) != normalize.FQDN(fullName) || normalize.RecordType(rrset.Type) != "TXT" {
			continue
		}

		existing := make([]string, 0, len(rrset.Records))
		for _, record := range rrset.Records {
			existing = append(existing, records.ContentFromPowerDNS("TXT", record.Content))
		}

		ttl := rrset.TTL
		if ttl <= 0 {
			ttl = normalize.TTL(requestedTTL, 3600)
		}
		return mergeTXTValues(existing, added), ttl, nil
	}

	return mergeTXTValues(nil, added), normalize.TTL(requestedTTL, 3600), nil
}

func mergeTXTValues(existing, added []string) []string {
	merged := append([]string(nil), existing...)
	seen := make(map[string]struct{}, len(existing))
	for _, value := range existing {
		seen[value] = struct{}{}
	}
	for _, value := range added {
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		merged = append(merged, value)
	}
	return merged
}
