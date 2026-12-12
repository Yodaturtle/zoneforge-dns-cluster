package health

import (
	"testing"

	"zoneforge/internal/zones"
)

func placement(role string, serial uint32, state string) zones.Placement {
	return zones.Placement{
		Role: role, ObservedRole: role,
		ObservedSerial: serial, ObservedState: state,
	}
}

func TestZonePendingWhenSerialsDiffer(t *testing.T) {
	// The case that matters: a transfer is running. As long as that is so,
	// Zoneforge should look more often than once a minute.
	zone := &zones.Zone{Placements: []zones.Placement{
		placement(zones.RolePrimary, 2026091502, zones.ObservedPresent),
		placement(zones.RoleSecondary, 2026091501, zones.ObservedPresent),
	}}

	if !zonePending(zone) {
		t.Error("differing serials must count as waiting")
	}
}

func TestZoneNotPendingWhenEverythingMatches(t *testing.T) {
	zone := &zones.Zone{Placements: []zones.Placement{
		placement(zones.RolePrimary, 2026091502, zones.ObservedPresent),
		placement(zones.RoleSecondary, 2026091502, zones.ObservedPresent),
	}}

	if zonePending(zone) {
		t.Error("a zone in sync must not keep the fast loop busy")
	}
}

func TestZonePendingWhenAPlacementIsOff(t *testing.T) {
	zone := &zones.Zone{Placements: []zones.Placement{
		placement(zones.RolePrimary, 2026091502, zones.ObservedPresent),
		placement(zones.RoleSecondary, 0, zones.ObservedMissing),
	}}

	if !zonePending(zone) {
		t.Error("a zone missing on a node must count as waiting")
	}
}

func TestSingleNodeZoneIsNeverPending(t *testing.T) {
	// Without a secondary there is no transfer to wait for.
	zone := &zones.Zone{Placements: []zones.Placement{
		placement(zones.RolePrimary, 2026091502, zones.ObservedPresent),
	}}

	if zonePending(zone) {
		t.Error("a standalone zone waits for nothing")
	}
}
