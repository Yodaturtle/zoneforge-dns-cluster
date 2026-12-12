package app

import (
	"testing"

	"zoneforge/internal/dns/powerdns"
)

func TestNodeRecordViewsKeepsEveryPowerDNSValue(t *testing.T) {
	zone := &powerdns.Zone{
		Name: "example.org.",
		RRsets: []powerdns.RRset{
			{
				Name: "www.example.org.", Type: "A", TTL: 300,
				Records: []powerdns.Record{{Content: "192.0.2.10"}, {Content: "192.0.2.11"}},
			},
		},
	}

	views := nodeRecordViews(zone)
	if len(views) != 1 {
		t.Fatalf("nodeRecordViews() returned %d RRsets, want 1", len(views))
	}
	if views[0].Relative != "www" {
		t.Fatalf("relative name = %q, want www", views[0].Relative)
	}
	if len(views[0].Contents) != 2 {
		t.Fatalf("contents = %#v, want both PowerDNS values", views[0].Contents)
	}
}

func TestNodeRecordViewsShowsLogicalTXTContent(t *testing.T) {
	zone := &powerdns.Zone{
		Name: "example.org.",
		RRsets: []powerdns.RRset{{
			Name: "selector._domainkey.example.org.", Type: "TXT", TTL: 300,
			Records: []powerdns.Record{{Content: `"v=DKIM1; p=ABC" "DEF"`}},
		}},
	}

	views := nodeRecordViews(zone)
	if len(views) != 1 || len(views[0].Contents) != 1 {
		t.Fatalf("unexpected TXT record view: %#v", views)
	}
	if views[0].Contents[0] != "v=DKIM1; p=ABCDEF" {
		t.Fatalf("technical TXT quotes/chunks leaked into UI content: %q", views[0].Contents[0])
	}
}
