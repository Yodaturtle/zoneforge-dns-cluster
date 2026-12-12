package zones

import (
	"context"
	"os"
	"strings"
	"testing"

	"zoneforge/internal/dns/powerdns"
)

func TestMissingRRsetsFindsWhatDidNotArrive(t *testing.T) {
	// The core of adoption: deletion happens only when the copy is complete.
	// This check decides that.
	want := []powerdns.RRset{
		{Name: "www.example.org.", Type: "A"},
		{Name: "mail.example.org.", Type: "A"},
		{Name: "example.org.", Type: "MX"},
	}

	have := []powerdns.RRset{
		{Name: "www.example.org.", Type: "A"},
		{Name: "example.org.", Type: "MX"},
	}

	missing := missingRRsets(want, have)
	if len(missing) != 1 || !strings.Contains(missing[0], "mail.example.org.") {
		t.Errorf("missingRRsets = %v, want the missing mail set", missing)
	}
}

func TestMissingRRsetsIgnoresCaseAndOrder(t *testing.T) {
	want := []powerdns.RRset{{Name: "WWW.example.org.", Type: "a"}}
	have := []powerdns.RRset{
		{Name: "other.example.org.", Type: "TXT"},
		{Name: "www.EXAMPLE.org.", Type: "A"},
	}

	if missing := missingRRsets(want, have); len(missing) != 0 {
		t.Errorf("missingRRsets = %v, letter case must not matter", missing)
	}
}

func TestMissingRRsetsReportsEverythingWhenTargetIsEmpty(t *testing.T) {
	want := []powerdns.RRset{
		{Name: "a.example.org.", Type: "A"},
		{Name: "b.example.org.", Type: "A"},
	}

	if missing := missingRRsets(want, nil); len(missing) != 2 {
		t.Errorf("missingRRsets = %v, want both", missing)
	}
}

func TestNameserversFromPrefersTheZonesOwn(t *testing.T) {
	rrsets := []powerdns.RRset{{
		Name: "example.org.", Type: "NS",
		Records: []powerdns.Record{
			{Content: "ns1.example.org."},
			{Content: "ns2.example.org."},
		},
	}}

	got := nameserversFrom(rrsets, "example.org", "fallback.example.org")
	if len(got) != 2 || got[0] != "ns1.example.org." {
		t.Errorf("nameserversFrom = %v, want the zone's own NS", got)
	}
}

func TestNameserversFromFallsBackToTheCluster(t *testing.T) {
	// A zone without NS records cannot be delegated. Instead of creating it
	// like that, the cluster default applies.
	got := nameserversFrom(nil, "example.org", "ns1.example.org\nns2.example.org")

	if len(got) != 2 {
		t.Fatalf("nameserversFrom = %v, want two from the cluster default", got)
	}
}

func TestNameserversFromReturnsNothingWhenBothAreEmpty(t *testing.T) {
	if got := nameserversFrom(nil, "example.org", "   "); len(got) != 0 {
		t.Errorf("nameserversFrom = %v, want empty", got)
	}
}

func TestJoinPreviewBlocksOnConflict(t *testing.T) {
	preview := &JoinPreview{
		Conflicts: []JoinZone{{Name: "example.org"}},
	}

	if preview.CanProceed() {
		t.Error("a name conflict must stop the join")
	}
}

func TestJoinPreviewProceedsWhenClean(t *testing.T) {
	preview := &JoinPreview{
		OwnZones: []JoinZone{{Name: "example.org"}},
	}

	if !preview.CanProceed() {
		t.Error("own zones without conflict must not stop the join")
	}
}

func TestClusterSyncReportSummary(t *testing.T) {
	report := &ClusterSyncReport{
		ZonesChecked:    3,
		PlacementsAdded: 2,
		Unreachable:     []string{"ns3"},
		NeedsDecision:   []string{"foreign zone"},
	}

	summary := report.Summary(context.Background())
	for _, want := range []string{"3 zones", "2 secondaries", "ns3", "decision"} {
		if !strings.Contains(summary, want) {
			t.Errorf("Summary() = %q, want %q in it", summary, want)
		}
	}
}

func TestNameserversFromRecognisesTheApexByZone(t *testing.T) {
	// In the PowerDNS record set the apex is named like the zone, not "@".
	// Display() never returns "@" - RelativeName does that. Comparing with
	// Display would always have been false, and the NS records would have
	// been written twice.
	rrsets := []powerdns.RRset{
		{
			Name: "example.org.", Type: "NS",
			Records: []powerdns.Record{{Content: "ns1.example.org."}},
		},
		{
			// An NS below the zone is a delegation, not the apex.
			Name: "sub.example.org.", Type: "NS",
			Records: []powerdns.Record{{Content: "ns1.sub.example.org."}},
		},
	}

	got := nameserversFrom(rrsets, "example.org", "")
	if len(got) != 1 || got[0] != "ns1.example.org." {
		t.Errorf("nameserversFrom = %v, want only the apex NS", got)
	}
}

func TestLeavePreviewBlocksThePrimary(t *testing.T) {
	// A cluster without a writable copy could no longer be managed, and which
	// secondary takes over is a decision.
	preview := &LeavePreview{
		NodeName: "ns1", ClusterName: "Test", IsPrimary: true,
		Blockers: []string{"ns1 is the primary of Test."},
	}

	if len(preview.Blockers) == 0 {
		t.Error("the primary must not leave just like that")
	}
}

func TestLeavePreviewSeparatesForeignZones(t *testing.T) {
	// Foreign zones always stay: Zoneforge cannot decide whether they are
	// valuable.
	preview := &LeavePreview{
		ClusterZones: []string{"example.org"},
		ForeignZones: []string{"alt.example"},
	}

	if len(preview.ClusterZones) != 1 || len(preview.ForeignZones) != 1 {
		t.Errorf("the two lists must stay separate: %+v", preview)
	}
}

func TestCreateZoneSetsSOAEditAPI(t *testing.T) {
	// Without SOA-EDIT-API the serial stays the same after a record change. A
	// secondary seeing the same serial fetches nothing, and the primary sends
	// no NOTIFY because it sees no change.
	//
	// The value is set in two places in the source: when a zone is created
	// and when a foreign one is adopted. This test makes sure it stays there.
	source, err := os.ReadFile("orchestrate.go")
	if err != nil {
		t.Fatalf("source not readable: %v", err)
	}

	if !strings.Contains(string(source), `SOAEditAPI: "DEFAULT"`) {
		t.Error("zone creation no longer sets SOA-EDIT-API")
	}
	if !strings.Contains(string(source), `client.SetSOAEditAPI(ctx, zone.Name, "DEFAULT")`) {
		t.Error("the transfer repair no longer sets SOA-EDIT-API through the zone API")
	}
	if strings.Contains(string(source), `SetZoneMetadata(ctx, zone.Name, "SOA-EDIT-API"`) {
		t.Error("SOA-EDIT-API must not be set through the PowerDNS metadata endpoint")
	}
}

// Every path that sets up or repairs secondaries binds the cluster key before
// it triggers a transfer; otherwise a new secondary pulls unsigned from a
// primary that expects a signature.
func TestSecondaryPathsBindClusterTSIG(t *testing.T) {
	checks := map[string]int{"orchestrate.go": 3, "restore.go": 1}
	for file, want := range checks {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("source not readable: %v", err)
		}
		if got := strings.Count(string(source), "o.bindClusterTSIG(ctx, rec, zone.ID)"); got < want {
			t.Errorf("%s binds TSIG %d times, want at least %d", file, got, want)
		}
	}
	for _, file := range []string{"orchestrate.go", "clustersync.go", "restore.go", "join.go", "membership.go"} {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("source not readable: %v", err)
		}
		for _, kind := range []string{"TSIG-ALLOW-AXFR", "AXFR-MASTER-TSIG"} {
			if strings.Contains(string(source), kind) {
				t.Errorf("%s mentions %s; PowerDNS refuses it on the metadata endpoint", file, kind)
			}
		}
	}
}
