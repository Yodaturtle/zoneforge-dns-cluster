package notify

import (
	"context"
	"strings"
	"testing"
)

func TestNormalizeRecipientsDeduplicatesAddresses(t *testing.T) {
	got, err := normalizeRecipients(context.Background(), []string{" ops@example.org ", "OPS@example.org", "", "dns@example.org"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "ops@example.org" || got[1] != "dns@example.org" {
		t.Fatalf("unexpected recipients %v", got)
	}
}

func TestNormalizeRecipientsRejectsInvalidAddress(t *testing.T) {
	if _, err := normalizeRecipients(context.Background(), []string{"not an address"}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestNormalizeEventsRejectsUnknownKind(t *testing.T) {
	if _, err := normalizeEvents(context.Background(), []string{"node.exploded"}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestRenderEventContainsInstanceAndEvent(t *testing.T) {
	rendered := renderEvent(context.Background(), Event{
		Kind: EventNodeDown, Severity: "critical", Subject: "ns1 down", Message: "ns1 does not answer.",
		Instance: "Lab", Timestamp: "2026-11-24T00:00:00Z", Details: map[string]any{"node": "ns1"},
	})
	if !strings.Contains(rendered.subject, "Lab") || !strings.Contains(rendered.subject, "ns1 down") {
		t.Fatalf("subject %q", rendered.subject)
	}
	for _, want := range []string{"ns1 does not answer.", "Lab", EventNodeDown, "critical", `"node": "ns1"`} {
		if !strings.Contains(rendered.body, want) {
			t.Fatalf("body misses %q:\n%s", want, rendered.body)
		}
	}
}

func TestCombinedStatusNamesTheWorstOutcome(t *testing.T) {
	if got := combinedStatus(map[string]bool{"sent": true, "failed": true}); got != "failed" {
		t.Fatalf("got %s", got)
	}
	if got := combinedStatus(map[string]bool{"sent": true, "pending": true}); got != "pending" {
		t.Fatalf("got %s", got)
	}
}
