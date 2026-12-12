package app

import (
	"encoding/json"
	"testing"

	"zoneforge/internal/federation"
)

func TestRemoteInfrastructureViewEncodesClusterNodeReferences(t *testing.T) {
	payload, err := json.Marshal(map[string]any{
		"id":              "cluster-1",
		"name":            "Remote Cluster",
		"primary_node_id": "node-primary",
		"node_ids":        []string{"node-primary", "node-secondary"},
	})
	if err != nil {
		t.Fatalf("marshalling fixture: %v", err)
	}

	connection := &federation.Connection{ID: "connection-1", DisplayName: "Remote One"}
	cached := federation.CachedResource{
		Resource: federation.Resource{
			Type:               "cluster",
			ID:                 "cluster-1",
			OriginInstanceUUID: "remote-instance",
			Route:              []string{"remote-instance"},
			Payload:            payload,
		},
		ConnectionID: "connection-1",
		FetchedAt:    "2026-09-16T12:00:00Z",
	}

	view, err := remoteInfrastructureView(connection, cached)
	if err != nil {
		t.Fatalf("remoteInfrastructureView returned an error: %v", err)
	}
	if view["remote"] != true || view["remote_instance_name"] != "Remote One" {
		t.Fatalf("remote metadata missing from view: %#v", view)
	}

	primaryRef, remote, err := federation.DecodeRemoteRef(view["primary_node_id"].(string))
	if err != nil || !remote {
		t.Fatalf("primary node reference was not encoded: ref=%#v remote=%v err=%v", primaryRef, remote, err)
	}
	if primaryRef.Type != "node" || primaryRef.ObjectID != "node-primary" || primaryRef.ConnectionID != "connection-1" {
		t.Fatalf("unexpected primary node reference: %#v", primaryRef)
	}

	nodeIDs, ok := view["node_ids"].([]string)
	if !ok || len(nodeIDs) != 2 {
		t.Fatalf("unexpected node_ids projection: %#v", view["node_ids"])
	}
	for index, expectedID := range []string{"node-primary", "node-secondary"} {
		ref, isRemote, decodeErr := federation.DecodeRemoteRef(nodeIDs[index])
		if decodeErr != nil || !isRemote || ref.ObjectID != expectedID || ref.Type != "node" {
			t.Fatalf("unexpected node reference at %d: %#v remote=%v err=%v", index, ref, isRemote, decodeErr)
		}
	}
}

func TestRemoteInfrastructureViewMarksOfflineConnectionUnavailable(t *testing.T) {
	payload, err := json.Marshal(map[string]any{
		"id":   "node-1",
		"name": "Remote Node",
	})
	if err != nil {
		t.Fatalf("marshalling fixture: %v", err)
	}

	connection := &federation.Connection{
		ID: "connection-1", DisplayName: "Remote One", Status: "offline",
	}
	cached := federation.CachedResource{
		Resource: federation.Resource{
			Type: "node", ID: "node-1", OriginInstanceUUID: "remote-instance",
			Route: []string{"remote-instance"}, Payload: payload,
		},
		ConnectionID: "connection-1", FetchedAt: "2026-09-18T10:00:00Z",
	}

	view, err := remoteInfrastructureView(connection, cached)
	if err != nil {
		t.Fatalf("remoteInfrastructureView returned an error: %v", err)
	}
	if view["remote_available"] != false {
		t.Fatalf("offline remote was reported as available: %#v", view)
	}
	if view["remote_stale"] != true {
		t.Fatalf("offline remote was not marked stale: %#v", view)
	}
	if view["remote_connection_status"] != "offline" {
		t.Fatalf("unexpected connection status: %#v", view["remote_connection_status"])
	}
}

func TestRemoteInfrastructureViewMarksFreshConnectedResourceAvailable(t *testing.T) {
	payload, err := json.Marshal(map[string]any{
		"id":   "node-1",
		"name": "Remote Node",
	})
	if err != nil {
		t.Fatalf("marshalling fixture: %v", err)
	}

	connection := &federation.Connection{
		ID: "connection-1", DisplayName: "Remote One", Status: "connected",
	}
	cached := federation.CachedResource{
		Resource: federation.Resource{
			Type: "node", ID: "node-1", OriginInstanceUUID: "remote-instance",
			Route: []string{"remote-instance"}, Payload: payload,
		},
		ConnectionID: "connection-1", FetchedAt: "2026-09-18T10:00:00Z",
	}

	view, err := remoteInfrastructureView(connection, cached)
	if err != nil {
		t.Fatalf("remoteInfrastructureView returned an error: %v", err)
	}
	if view["remote_available"] != true {
		t.Fatalf("fresh connected remote was not reported as available: %#v", view)
	}
	if view["remote_stale"] != false {
		t.Fatalf("fresh connected remote was unexpectedly stale: %#v", view)
	}
}
