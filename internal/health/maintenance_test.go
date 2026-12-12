package health

import (
	"context"
	"testing"
	"time"
)

func TestNodeNotificationAfterMaintenanceIfFailurePersists(t *testing.T) {
	scheduler := NewScheduler(nil, nil, nil, nil, nil, nil)
	scheduler.SetNodeFailureThreshold(1)
	scheduler.SetMaintenance(time.UTC, nil, time.Now().Add(time.Hour))

	if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", false, "down"); ok {
		t.Fatal("failure during maintenance must be suppressed")
	}

	scheduler.SetMaintenance(time.UTC, nil, time.Time{})
	event, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", false, "down")
	if !ok {
		t.Fatal("persistent failure must be reported after maintenance")
	}
	if event.Kind != "node.down" {
		t.Fatalf("event kind = %q, want node.down", event.Kind)
	}
}

func TestNodeFailureAndRecoveryInsideMaintenanceStaySilent(t *testing.T) {
	scheduler := NewScheduler(nil, nil, nil, nil, nil, nil)
	scheduler.SetNodeFailureThreshold(1)

	if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", true, "ok"); ok {
		t.Fatal("initial healthy state must not notify")
	}

	scheduler.SetMaintenance(time.UTC, nil, time.Now().Add(time.Hour))
	if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", false, "down"); ok {
		t.Fatal("failure during maintenance must be suppressed")
	}
	if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", true, "ok"); ok {
		t.Fatal("recovery during maintenance must be suppressed")
	}

	scheduler.SetMaintenance(time.UTC, nil, time.Time{})
	if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", true, "ok"); ok {
		t.Fatal("incident fully contained in maintenance must stay silent")
	}
}

func TestRecoveryAfterMaintenanceIsReportedWhenDownWasAlreadyNotified(t *testing.T) {
	scheduler := NewScheduler(nil, nil, nil, nil, nil, nil)
	scheduler.SetNodeFailureThreshold(1)

	if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", false, "down"); !ok {
		t.Fatal("initial failure must notify")
	}

	scheduler.SetMaintenance(time.UTC, nil, time.Now().Add(time.Hour))
	if _, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", true, "ok"); ok {
		t.Fatal("recovery during maintenance must be suppressed")
	}

	scheduler.SetMaintenance(time.UTC, nil, time.Time{})
	event, ok := scheduler.nodeNotification(context.Background(), "node-1", "Node 1", true, "ok")
	if !ok {
		t.Fatal("recovery must be reported after maintenance")
	}
	if event.Kind != "node.recovered" {
		t.Fatalf("event kind = %q, want node.recovered", event.Kind)
	}
}
