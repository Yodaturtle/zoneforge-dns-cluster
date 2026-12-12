package zones

import (
	"context"
	"fmt"
	"strings"

	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/records"
)

// restoreSource is one place the content of a lost zone can be taken from.
type restoreSource struct {
	// label names the source in the operation log and in the result.
	label string
	// live is true for a secondary that still holds the zone, false for a
	// stored state.
	live        bool
	serial      uint32
	sets        []powerdns.RRset
	nameservers []string
	// soa is the SOA of the source, nil when it could not be read.
	soa *records.SOARecord
}

// usable reports whether a zone can be rebuilt from this source at all.
func (s restoreSource) usable() bool { return len(s.nameservers) > 0 }

// chooseRestoreSource picks the source with the newest content.
//
// A secondary that still holds the zone is not automatically the most current
// copy: it may have missed the last transfers before the primary lost the zone.
// The serial decides. On equal serials the live copy wins, because it is what
// the name servers answered with a moment ago.
func chooseRestoreSource(candidates []restoreSource) *restoreSource {
	var best *restoreSource
	for i := range candidates {
		candidate := &candidates[i]
		if !candidate.usable() {
			continue
		}
		switch {
		case best == nil,
			candidate.serial > best.serial,
			candidate.serial == best.serial && candidate.live && !best.live:
			best = candidate
		}
	}
	return best
}

// highestSerial returns the largest of the given serials.
func highestSerial(serials ...uint32) uint32 {
	var highest uint32
	for _, serial := range serials {
		if serial > highest {
			highest = serial
		}
	}
	return highest
}

// sourceFromRemote reads a live copy of the zone.
func sourceFromRemote(ctx context.Context, remote *powerdns.Zone, zoneName, label string) restoreSource {
	sets, ttl := toRecordSets(remote)
	source := sourceFromZoneFile(ctx, records.WriteZoneFile(zoneName, ttl, sets), zoneName, label)
	source.live = true
	source.serial = remote.Serial
	return source
}

// sourceFromZoneFile reads a stored state. A file that cannot be parsed yields
// a source without name servers, which is never chosen.
func sourceFromZoneFile(ctx context.Context, content, zoneName, label string) restoreSource {
	source := restoreSource{label: label}

	sets, nameservers, err := rrsetsFromZoneFile(ctx, content, zoneName)
	if err != nil {
		return source
	}
	source.sets, source.nameservers = sets, nameservers

	apex := normalize.FQDN(zoneName)
	for _, set := range records.ParseZoneFile(ctx, content, zoneName).RRsets {
		if set.Type != "SOA" || normalize.FQDN(set.Name) != apex || len(set.Contents) == 0 {
			continue
		}
		soa, err := records.ParseSOARecord(set.Contents[0], normalize.TTL(set.TTL, 3600))
		if err == nil {
			source.soa = &soa
			if source.serial == 0 {
				source.serial = soa.Serial
			}
		}
		break
	}
	return source
}

// restoredSOA builds the SOA of the rebuilt zone.
//
// Identity and timers come from the source, so the zone answers as it did
// before. The serial is set above every serial that is still known anywhere:
// a secondary holding a copy only accepts a transfer with a higher serial, and
// a rebuilt zone that starts below it would never reach that secondary.
//
// Without a readable SOA the same defaults apply as for a new zone. Leaving
// the record out is not an option - PowerDNS would then invent one that names
// a placeholder host as the primary.
func restoredSOA(zoneName string, source *restoreSource, floor uint32) powerdns.RRset {
	defaults := records.RecommendedSOADefaults()
	serial := records.NextSOASerial(floor)
	ttl := defaults.TTL

	var content string
	if source.soa != nil && usableSOAIdentity(*source.soa) {
		soa := *source.soa
		ttl = soa.TTL
		content = fmt.Sprintf("%s %s %d %d %d %d %d",
			normalize.FQDN(soa.Primary), normalize.FQDN(soa.RName), serial,
			soa.Refresh, soa.Retry, soa.Expire, soa.NegativeTTL)
	} else {
		fields := strings.Fields(records.DefaultSOAWithTimings(zoneName, source.nameservers[0], defaults))
		fields[2] = fmt.Sprint(serial)
		content = strings.Join(fields, " ")
	}

	return powerdns.RRset{
		Name: normalize.FQDN(zoneName), Type: "SOA", TTL: ttl,
		Records: []powerdns.Record{{Content: content}},
	}
}

// usableSOAIdentity rejects the placeholder PowerDNS writes when a zone was
// created without an SOA. Carrying it over would preserve a mistake.
func usableSOAIdentity(soa records.SOARecord) bool {
	primary := strings.ToLower(strings.TrimSpace(soa.Primary))
	if primary == "" || strings.TrimSpace(soa.RName) == "" {
		return false
	}
	return !strings.HasSuffix(strings.TrimSuffix(primary, "."), ".invalid")
}

// forCreation returns the record sets in the form a zone creation expects.
func forCreation(sets []powerdns.RRset) []powerdns.RRset {
	result := make([]powerdns.RRset, 0, len(sets))
	for _, set := range sets {
		set.ChangeType = ""
		result = append(result, set)
	}
	return result
}

// carriesSignatures reports whether a copy of the zone was signed. A secondary
// receives the keys and signatures of a signed zone as ordinary records.
func carriesSignatures(remote *powerdns.Zone) bool {
	if remote.DNSSEC {
		return true
	}
	for _, rrset := range remote.RRsets {
		switch rrset.Type {
		case "DNSKEY", "RRSIG", "NSEC3PARAM":
			return true
		}
	}
	return false
}
