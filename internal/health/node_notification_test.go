package health

import (
	"context"
	"testing"
	"time"

	"zoneforge/internal/zones"
)

func TestNodeNotificationWaitsForConfiguredFailureThreshold(t *testing.T) {
	scheduler := NewScheduler(nil, nil, nil, nil, nil, nil)
	scheduler.SetNodeFailureThreshold(3)

	for attempt := 1; attempt < 3; attempt++ {
		if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", false, "down"); ok {
			t.Fatalf("failure %d must not notify before threshold", attempt)
		}
	}

	event, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", false, "down")
	if !ok {
		t.Fatal("third consecutive failure must notify")
	}
	if event.Kind != "node.down" {
		t.Fatalf("event kind = %q, want node.down", event.Kind)
	}
}

func TestNodeNotificationSuccessfulCheckResetsFailureStreak(t *testing.T) {
	scheduler := NewScheduler(nil, nil, nil, nil, nil, nil)
	scheduler.SetNodeFailureThreshold(3)

	if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", false, "down"); ok {
		t.Fatal("first failure must not notify")
	}
	if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", false, "down"); ok {
		t.Fatal("second failure must not notify")
	}
	if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", true, "ok"); ok {
		t.Fatal("recovery before a down notification must stay silent")
	}
	if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", false, "down"); ok {
		t.Fatal("failure streak must restart after a successful check")
	}
}

func TestNodeNotificationRecoveryAfterConfirmedFailure(t *testing.T) {
	scheduler := NewScheduler(nil, nil, nil, nil, nil, nil)
	scheduler.SetNodeFailureThreshold(2)

	if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", false, "down"); ok {
		t.Fatal("first failure must not notify")
	}
	if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", false, "down"); !ok {
		t.Fatal("second failure must notify")
	}

	event, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", true, "ok")
	if !ok {
		t.Fatal("recovery after a confirmed failure must notify")
	}
	if event.Kind != "node.recovered" {
		t.Fatalf("event kind = %q, want node.recovered", event.Kind)
	}
}

func TestNodeFailureThresholdCountsDuringMaintenance(t *testing.T) {
	scheduler := NewScheduler(nil, nil, nil, nil, nil, nil)
	scheduler.SetNodeFailureThreshold(3)
	scheduler.SetMaintenance(time.UTC, nil, time.Now().Add(time.Hour))

	for attempt := 1; attempt <= 3; attempt++ {
		if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", false, "down"); ok {
			t.Fatalf("failure %d during maintenance must not notify", attempt)
		}
	}

	scheduler.SetMaintenance(time.UTC, nil, time.Time{})
	if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", false, "down"); !ok {
		t.Fatal("persistent failure must notify immediately after maintenance once threshold was reached")
	}
}

func TestZoneNotificationWaitsForConfirmedUnreachableNode(t *testing.T) {
	scheduler := NewScheduler(nil, nil, nil, nil, nil, nil)
	scheduler.SetNodeFailureThreshold(3)

	for attempt := 1; attempt <= 2; attempt++ {
		if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", false, "down"); ok {
			t.Fatalf("failure %d must not notify before threshold", attempt)
		}
	}

	zone := &zones.Zone{Placements: []zones.Placement{{
		NodeID: "node-1", ObservedState: zones.ObservedUnreachable, Role: zones.RoleSecondary,
	}}}
	if !scheduler.zoneFailureIsOnlyUnconfirmedNodes(zone) {
		t.Fatal("unreachable placement must stay notification-silent before the node threshold")
	}

	if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", false, "down"); !ok {
		t.Fatal("third failure must confirm the node outage")
	}
	if scheduler.zoneFailureIsOnlyUnconfirmedNodes(zone) {
		t.Fatal("zone failure must no longer be treated as transient after the node threshold")
	}
}

func TestZoneNotificationDoesNotHideNonReachabilityProblems(t *testing.T) {
	scheduler := NewScheduler(nil, nil, nil, nil, nil, nil)
	zone := &zones.Zone{Placements: []zones.Placement{{
		NodeID: "node-1", ObservedState: zones.ObservedPresent, ObservedRole: zones.RolePrimary, Role: zones.RoleSecondary,
	}}}
	if scheduler.zoneFailureIsOnlyUnconfirmedNodes(zone) {
		t.Fatal("role mismatch must not be suppressed by the node failure threshold")
	}
}
