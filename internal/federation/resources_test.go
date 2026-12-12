package federation

import (
	"errors"
	"testing"
)

func TestDeduplicateResourcesPrefersShortestRoute(t *testing.T) {
	resources := []Resource{
		{Type: "zone", ID: "zone-1", OriginInstanceUUID: "c", Route: []string{"a", "b", "c"}},
		{Type: "zone", ID: "zone-1", OriginInstanceUUID: "c", Route: []string{"b", "c"}},
		{Type: "zone", ID: "zone-2", OriginInstanceUUID: "c", Route: []string{"b", "c"}},
	}
	got := DeduplicateResources(resources)
	if len(got) != 2 {
		t.Fatalf("expected 2 resources, got %d", len(got))
	}
	if len(got[0].Route) != 2 || got[0].Route[0] != "b" {
		t.Fatalf("shortest route was not retained: %#v", got[0].Route)
	}
}

func TestValidateResourceRouteRejectsLoops(t *testing.T) {
	if err := validateResourceRoute(Resource{
		Type: "zone", ID: "zone-1", OriginInstanceUUID: "b",
		Route: []string{"a", "b", "a", "b"},
	}); err != ErrLoop {
		t.Fatalf("expected ErrLoop, got %v", err)
	}
}

func TestValidateProjectedResourceRouteRejectsVisitedInstance(t *testing.T) {
	resource := Resource{
		Type: "zone", ID: "zone-1", OriginInstanceUUID: "instance-a",
		Route: []string{"instance-b", "instance-a"},
	}
	if err := validateProjectedResourceRoute(resource, "instance-a", []string{"instance-a"}); !errors.Is(err, ErrLoop) {
		t.Fatalf("expected loop error when a projection returns to the local instance, got %v", err)
	}
}

func TestValidateProjectedResourceRouteAcceptsFreshPath(t *testing.T) {
	resource := Resource{
		Type: "zone", ID: "zone-1", OriginInstanceUUID: "instance-c",
		Route: []string{"instance-b", "instance-c"},
	}
	if err := validateProjectedResourceRoute(resource, "instance-a", []string{"instance-a"}); err != nil {
		t.Fatalf("expected fresh route to be accepted, got %v", err)
	}
}

func TestSupportsCapability(t *testing.T) {
	capabilities := []string{"zones.read", "records.rename", "templates.read"}
	if !SupportsCapability(capabilities, "records.rename") {
		t.Fatal("expected advertised capability to be found")
	}
	if SupportsCapability(capabilities, "records.bulk") {
		t.Fatal("unexpected capability match")
	}
}
