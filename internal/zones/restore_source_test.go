package zones

import (
	"context"
	"strings"
	"testing"

	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/records"
)

// liveZone is a zone the way a node reports it.
func liveZone(serial uint32, soa string, extra ...powerdns.RRset) *powerdns.Zone {
	rrsets := []powerdns.RRset{
		{Name: "example.org.", Type: "SOA", TTL: 1800,
			Records: []powerdns.Record{{Content: soa}}},
		{Name: "example.org.", Type: "NS", TTL: 3600,
			Records: []powerdns.Record{{Content: "ns1.example.org."}, {Content: "ns2.example.org."}}},
	}
	return &powerdns.Zone{Name: "example.org.", Serial: serial, RRsets: append(rrsets, extra...)}
}

func address(name, ip string) powerdns.RRset {
	return powerdns.RRset{Name: name, Type: "A", TTL: 300,
		Records: []powerdns.Record{{Content: ip}}}
}

const goodSOA = "ns1.example.org. hostmaster.example.org. 2026010112 7200 900 1209600 600"

// The case from the lab: the secondary missed the last transfers and only
// knows NS and SOA, the stored snapshot is newer and complete. The secondary
// must not win just because it answered.
func TestRestorePrefersTheNewerStoredStateOverAStaleSecondary(t *testing.T) {
	stale := sourceFromRemote(context.Background(), liveZone(2026010112, goodSOA), "example.org.", "Secondary ns2")

	newer := liveZone(2026010114,
		strings.Replace(goodSOA, "2026010112", "2026010114", 1),
		address("www.example.org.", "192.0.2.10"),
		address("mail.example.org.", "192.0.2.20"))
	sets, ttl := toRecordSets(newer)
	stored := sourceFromZoneFile(context.Background(), records.WriteZoneFile("example.org.", ttl, sets),
		"example.org.", "Snapshot from 2026-01-01")
	stored.serial = 2026010114

	chosen := chooseRestoreSource([]restoreSource{stale, stored})
	if chosen == nil || chosen.live {
		t.Fatalf("want the stored snapshot, chosen: %+v", chosen)
	}
	if len(chosen.sets) != 2 {
		t.Errorf("the chosen snapshot contains %d record sets, want 2", len(chosen.sets))
	}
}

func TestRestorePrefersTheSecondaryWhenItIsNotOlder(t *testing.T) {
	live := sourceFromRemote(context.Background(), liveZone(2026010114, goodSOA, address("www.example.org.", "192.0.2.10")),
		"example.org.", "Secondary ns2")

	stored := restoreSource{label: "Stand", serial: 2026010114,
		nameservers: []string{"ns1.example.org."}}
	if chosen := chooseRestoreSource([]restoreSource{stored, live}); chosen == nil || !chosen.live {
		t.Errorf("with the same serial the copy on the name server counts, chosen: %+v", chosen)
	}

	stored.serial = 2026010101
	if chosen := chooseRestoreSource([]restoreSource{stored, live}); chosen == nil || !chosen.live {
		t.Errorf("a newer secondary must win, chosen: %+v", chosen)
	}
}

// A source without name servers would produce a zone that cannot be
// delegated. It is never chosen, not even with the highest serial.
func TestRestoreNeverChoosesASourceWithoutNameservers(t *testing.T) {
	broken := restoreSource{label: "broken", live: true, serial: 4000000000}
	usable := restoreSource{label: "Stand", serial: 5, nameservers: []string{"ns1.example.org."}}

	if chosen := chooseRestoreSource([]restoreSource{broken, usable}); chosen == nil || chosen.label != "Stand" {
		t.Errorf("chosen: %+v", chosen)
	}
	if chosen := chooseRestoreSource([]restoreSource{broken}); chosen != nil {
		t.Errorf("without a usable source nothing may be chosen, chosen: %+v", chosen)
	}
	if chosen := chooseRestoreSource(nil); chosen != nil {
		t.Errorf("without a source nothing may be chosen, chosen: %+v", chosen)
	}
}

// An unreadable snapshot must not abort the restore while another source
// exists.
func TestRestoreIgnoresAnUnreadableStoredState(t *testing.T) {
	unreadable := sourceFromZoneFile(context.Background(), "$ORIGIN example.org.\nwww IN A not-an-address\n",
		"example.org.", "Stand")
	if unreadable.usable() {
		t.Fatalf("an unreadable snapshot counts as usable: %+v", unreadable)
	}
}

// Identity and timers of the SOA are kept, the serial is above everything
// still known anywhere. Otherwise a secondary with an older copy would not
// accept the transfer.
func TestRestoredSOAKeepsIdentityAndRaisesTheSerial(t *testing.T) {
	source := sourceFromRemote(context.Background(), liveZone(2026010112, goodSOA), "example.org.", "Secondary ns2")
	if source.soa == nil {
		t.Fatal("the SOA of the source was not read")
	}

	rrset := restoredSOA("example.org.", &source, highestSerial(2026010112, 2026010114, 0))
	if rrset.Type != "SOA" || rrset.Name != "example.org." || len(rrset.Records) != 1 {
		t.Fatalf("unexpected record set: %+v", rrset)
	}
	if rrset.TTL != 1800 {
		t.Errorf("TTL = %d, want that of the source (1800)", rrset.TTL)
	}

	soa, err := records.ParseSOARecord(rrset.Records[0].Content, rrset.TTL)
	if err != nil {
		t.Fatalf("the generated SOA is invalid: %v", err)
	}
	if soa.Primary != "ns1.example.org." || soa.RName != "hostmaster.example.org." {
		t.Errorf("identity changed: %s %s", soa.Primary, soa.RName)
	}
	if soa.Refresh != 7200 || soa.Retry != 900 || soa.Expire != 1209600 || soa.NegativeTTL != 600 {
		t.Errorf("timers changed: %+v", soa)
	}
	if soa.Serial <= 2026010114 {
		t.Errorf("serial %d is not above the highest known one (2026010114)", soa.Serial)
	}
}

// The placeholder PowerDNS records without an SOA is not carried over.
func TestRestoredSOAReplacesThePlaceholder(t *testing.T) {
	placeholder := "a.misconfigured.dns.server.invalid. hostmaster.example.org. 2026010101 10800 3600 604800 3600"
	source := sourceFromRemote(context.Background(), liveZone(2026010101, placeholder), "example.org.", "Secondary ns2")

	rrset := restoredSOA("example.org.", &source, 2026010101)
	content := rrset.Records[0].Content
	if strings.Contains(content, "invalid") {
		t.Errorf("the placeholder was taken over: %s", content)
	}
	if !strings.HasPrefix(content, "ns1.example.org. hostmaster.example.org. ") {
		t.Errorf("want the first name server as primary: %s", content)
	}

	// The same applies without a readable SOA.
	source.soa = nil
	rrset = restoredSOA("example.org.", &source, 41)
	soa, err := records.ParseSOARecord(rrset.Records[0].Content, rrset.TTL)
	if err != nil {
		t.Fatalf("the generated SOA is invalid: %v", err)
	}
	if soa.Serial != 42 || soa.Primary != "ns1.example.org." {
		t.Errorf("unexpected SOA: %+v", soa)
	}
}

// When creating a zone PowerDNS expects record sets without a change type.
func TestForCreationDropsTheChangeType(t *testing.T) {
	sets := []powerdns.RRset{{Name: "www.example.org.", Type: "A", ChangeType: "REPLACE"}}

	created := forCreation(sets)
	if created[0].ChangeType != "" {
		t.Errorf("change type not removed: %+v", created[0])
	}
	if sets[0].ChangeType != "REPLACE" {
		t.Errorf("the input was changed: %+v", sets[0])
	}
}

// A signed zone loses its keys with the primary. This is recognised from the
// copy on a secondary.
func TestCarriesSignaturesRecognisesASignedCopy(t *testing.T) {
	if carriesSignatures(liveZone(1, goodSOA)) {
		t.Error("an unsigned zone counts as signed")
	}

	signed := liveZone(1, goodSOA, powerdns.RRset{Name: "example.org.", Type: "DNSKEY", TTL: 3600,
		Records: []powerdns.Record{{Content: "257 3 13 dGVzdA=="}}})
	if !carriesSignatures(signed) {
		t.Error("a zone with DNSKEY does not count as signed")
	}

	flagged := liveZone(1, goodSOA)
	flagged.DNSSEC = true
	if !carriesSignatures(flagged) {
		t.Error("a zone reported as signed by the node does not count as signed")
	}
}
