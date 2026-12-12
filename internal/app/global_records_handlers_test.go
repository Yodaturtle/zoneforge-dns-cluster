package app

import "testing"

func TestAppendRecordPayloadKeepsRRsetValuesTogether(t *testing.T) {
	payload := zoneRecordsPayload{
		Name: "example.test",
		RRsets: []managedRecordView{{
			Relative: "www", Type: "A", TTL: 300,
			Contents: []string{"192.0.2.10", "192.0.2.11"},
		}},
	}

	hits := appendRecordPayload(nil, payload, "zone-1", false, "", true, "", "")
	if len(hits) != 1 {
		t.Fatalf("expected one global-search row per RRset, got %d", len(hits))
	}
	if len(hits[0].Values) != 2 || hits[0].Values[1] != "192.0.2.11" {
		t.Fatalf("RRset values were not preserved: %#v", hits[0].Values)
	}
	if !hits[0].CanManage {
		t.Fatal("expected write capability to be exposed to the UI")
	}
}
