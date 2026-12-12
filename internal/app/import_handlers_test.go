package app

import (
	"context"
	"strings"
	"testing"

	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/records"
)

func TestImportProtectsApexInfrastructureRecords(t *testing.T) {
	zone := "example.org."
	for _, set := range []records.RRset{
		{Name: zone, Type: "SOA"},
		{Name: zone, Type: "NS"},
		{Name: zone, Type: "DS"},
		{Name: zone, Type: "RRSIG"},
	} {
		if reason := importSkipReason(context.Background(), set, zone); reason == "" {
			t.Fatalf("%s at the apex must be protected during import", set.Type)
		}
	}

	for _, delegation := range []records.RRset{
		{Name: "child.example.org.", Type: "NS"},
		{Name: "child.example.org.", Type: "DS"},
	} {
		if reason := importSkipReason(context.Background(), delegation, zone); reason != "" {
			t.Fatalf("delegated subzone %s must remain importable, got %q", delegation.Type, reason)
		}
	}
}

func TestReplaceAllNeverDeletesApexInfrastructureRecords(t *testing.T) {
	current := &powerdns.Zone{RRsets: []powerdns.RRset{
		{Name: "example.org.", Type: "SOA", TTL: 3600, Records: []powerdns.Record{{Content: "ns1.example.org. hostmaster.example.org. 1 2 3 4 5"}}},
		{Name: "example.org.", Type: "NS", TTL: 3600, Records: []powerdns.Record{{Content: "ns1.example.org."}}},
		{Name: "example.org.", Type: "DS", TTL: 3600, Records: []powerdns.Record{{Content: "12345 13 2 ABCD"}}},
		{Name: "old.example.org.", Type: "A", TTL: 300, Records: []powerdns.Record{{Content: "192.0.2.1"}}},
	}}

	diff, counts := buildImportDiff(current, "example.org.", nil, true, importCounts{})
	if counts.Delete != 1 {
		t.Fatalf("expected exactly one deletable RRset, got %d: %+v", counts.Delete, diff)
	}
	if len(diff) != 1 || diff[0].Name != "old.example.org." || diff[0].Action != "delete" {
		t.Fatalf("apex infrastructure records leaked into replace-all deletions: %+v", diff)
	}
}

func TestImportDiffSeparatesCreateUpdateAndUnchanged(t *testing.T) {
	current := &powerdns.Zone{RRsets: []powerdns.RRset{
		{Name: "same.example.org.", Type: "A", TTL: 300, Records: []powerdns.Record{{Content: "192.0.2.1"}}},
		{Name: "changed.example.org.", Type: "A", TTL: 300, Records: []powerdns.Record{{Content: "192.0.2.2"}}},
	}}
	planned := []records.RRset{
		{Name: "same.example.org.", Type: "A", TTL: 300, Contents: []string{"192.0.2.1"}},
		{Name: "changed.example.org.", Type: "A", TTL: 600, Contents: []string{"192.0.2.2"}},
		{Name: "new.example.org.", Type: "A", TTL: 300, Contents: []string{"192.0.2.3"}},
	}

	_, counts := buildImportDiff(current, "example.org.", planned, false, importCounts{})
	if counts.Create != 1 || counts.Update != 1 || counts.Unchanged != 1 || counts.Delete != 0 {
		t.Fatalf("unexpected import diff counts: %+v", counts)
	}
}

func TestImportPreviewTokenChangesWithZoneStateAndOptions(t *testing.T) {
	current := &powerdns.Zone{RRsets: []powerdns.RRset{{
		Name: "www.example.org.", Type: "A", TTL: 300,
		Records: []powerdns.Record{{Content: "192.0.2.1"}},
	}}}

	base := importPreviewToken("www 300 IN A 192.0.2.1", false, current)
	if base == importPreviewToken("www 300 IN A 192.0.2.1", true, current) {
		t.Fatal("replace-all option must be bound into the preview token")
	}
	current.RRsets[0].Records[0].Content = "192.0.2.2"
	if base == importPreviewToken("www 300 IN A 192.0.2.1", false, current) {
		t.Fatal("current primary state must be bound into the preview token")
	}
}

func TestMergeImportDetectsCNAMEConflictWithExistingRRset(t *testing.T) {
	current := &powerdns.Zone{RRsets: []powerdns.RRset{
		{Name: "www.example.org.", Type: "A", TTL: 300, Records: []powerdns.Record{{Content: "192.0.2.1"}}},
	}}
	planned := []records.RRset{
		{Name: "www.example.org.", Type: "CNAME", TTL: 300, Contents: []string{"target.example.org."}},
	}

	problems := importCNAMEConflictErrors(context.Background(), current, "example.org.", planned, false)
	if len(problems) != 1 {
		t.Fatalf("expected one CNAME coexistence problem, got %v", problems)
	}
	problems = importCNAMEConflictErrors(context.Background(), current, "example.org.", planned, true)
	if len(problems) != 0 {
		t.Fatalf("replace-all removes the old A RRset, so CNAME should be valid: %v", problems)
	}
}

func TestImportBlockingReasonsExplainEveryGate(t *testing.T) {
	reasons := importBlockingReasons(context.Background(), false, []string{"bad record"}, 0)
	if len(reasons) != 3 {
		t.Fatalf("expected error, empty import, and comparison reasons, got %v", reasons)
	}

	ready := importBlockingReasons(context.Background(), true, nil, 1)
	if len(ready) != 0 {
		t.Fatalf("ready preview must not report blocking reasons, got %v", ready)
	}
}

func TestImportLineCountNormalizesLineEndings(t *testing.T) {
	for input, want := range map[string]int{
		"":            0,
		"one":         1,
		"one\ntwo":    2,
		"one\r\ntwo":  2,
		"one\rtwo\r3": 3,
	} {
		if got := importLineCount(input); got != want {
			t.Fatalf("importLineCount(%q) = %d, want %d", input, got, want)
		}
	}
}

func TestImportChangesWritesOneLogicalTXTValueToPowerDNS(t *testing.T) {
	logical := "v=DKIM1; k=rsa; p=" + strings.Repeat("A", 600)
	changes := importChanges([]importDiffItem{{
		Action: "create", Name: "selector._domainkey.example.org.", Type: "TXT", TTL: 300,
		Contents: []string{logical},
	}})
	if len(changes) != 1 || len(changes[0].Records) != 1 {
		t.Fatalf("unexpected TXT import change: %#v", changes)
	}
	want := `"` + logical + `"`
	if changes[0].Records[0].Content != want {
		t.Fatalf("Zoneforge must quote but not split long TXT before PowerDNS: %q", changes[0].Records[0].Content)
	}
}

func TestImportDiffTreatsQuotedPowerDNSTXTAsSameLogicalValue(t *testing.T) {
	current := &powerdns.Zone{RRsets: []powerdns.RRset{{
		Name: "selector._domainkey.example.org.", Type: "TXT", TTL: 300,
		Records: []powerdns.Record{{Content: `"v=DKIM1; p=ABC" "DEF"`}},
	}}}
	planned := []records.RRset{{
		Name: "selector._domainkey.example.org.", Type: "TXT", TTL: 300,
		Contents: []string{"v=DKIM1; p=ABCDEF"},
	}}

	_, counts := buildImportDiff(current, "example.org.", planned, false, importCounts{})
	if counts.Unchanged != 1 || counts.Update != 0 {
		t.Fatalf("presentation-only TXT differences must not trigger rewrites: %+v", counts)
	}
}
