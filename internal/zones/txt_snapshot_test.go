package zones

import (
	"context"
	"strings"
	"testing"

	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/records"
)

func TestTXTRecordSnapshotUsesLogicalContentAndRestoresPowerDNSContent(t *testing.T) {
	logical := "v=DKIM1; p=" + strings.Repeat("A", 520)
	remote := &powerdns.Zone{
		Name: "example.org.",
		RRsets: []powerdns.RRset{{
			Name: "selector._domainkey.example.org.", Type: "TXT", TTL: 300,
			Records: []powerdns.Record{{Content: `"` + logical[:255] + `" "` + logical[255:] + `"`}},
		}},
	}

	sets, ttl := toRecordSets(remote)
	if ttl != 3600 || len(sets) != 1 || len(sets[0].Contents) != 1 {
		t.Fatalf("unexpected snapshot record sets: ttl=%d sets=%#v", ttl, sets)
	}
	if sets[0].Contents[0] != logical {
		t.Fatalf("snapshot retained PowerDNS TXT presentation: %q", sets[0].Contents[0])
	}

	content := recordsForTXTTest("example.org", sets)
	restored, _, err := rrsetsFromZoneFile(context.Background(), content, "example.org")
	if err != nil {
		t.Fatal(err)
	}
	if len(restored) != 1 || len(restored[0].Records) != 1 {
		t.Fatalf("unexpected restored RRsets: %#v", restored)
	}
	// A TXT value goes to the PowerDNS API as exactly one quoted RDATA value.
	// Restore must use the same write path: one value, not pre-split into
	// 255-byte segments, and exactly the logical content on the way back.
	got := restored[0].Records[0].Content
	if want := records.ContentForPowerDNS("TXT", logical); got != want {
		t.Fatalf("restore must hand PowerDNS one quoted TXT value: got %q", got)
	}
	if strings.Count(got, `"`) != 2 {
		t.Fatalf("restore split the TXT value into several character strings: %q", got)
	}
	if back := records.ContentFromPowerDNS("TXT", got); back != logical {
		t.Fatalf("restored TXT does not read back as the logical value: %q", back)
	}
}

func recordsForTXTTest(zone string, sets []records.RRset) string {
	return records.WriteZoneFile(zone, 3600, sets)
}
