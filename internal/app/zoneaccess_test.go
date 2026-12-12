package app

import (
	"testing"

	"zoneforge/internal/permissions"
)

func TestAccessSufficientUsesSingleHumanZoneLevel(t *testing.T) {
	for _, access := range []string{permissions.AccessManage, permissions.AccessWrite, permissions.AccessRead} {
		if !accessSufficient(access, permissions.AccessRead) {
			t.Errorf("%q should allow reading a managed zone", access)
		}
		if !accessSufficient(access, permissions.AccessWrite) {
			t.Errorf("%q should allow writing a managed zone", access)
		}
	}

	if accessSufficient(permissions.AccessNone, permissions.AccessRead) {
		t.Fatal("empty access must not allow reading")
	}
	if accessSufficient(permissions.AccessNone, permissions.AccessWrite) {
		t.Fatal("empty access must not allow writing")
	}
}
