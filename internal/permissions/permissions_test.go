package permissions

import "testing"

func TestHumanScopesAreIndependent(t *testing.T) {
	system := ForHumanScope(true, false)
	if !system.Has(UserManage) || !system.Has(NodeManage) {
		t.Fatal("system administrator must receive instance-management permissions")
	}
	if system.Has(ZoneWrite) || system.Has(ZoneCreate) {
		t.Fatal("system administration must not implicitly grant DNS-zone access")
	}

	zones := ForHumanScope(false, true)
	if !zones.Has(ZoneWrite) || !zones.Has(ZoneCreate) || !zones.Has(DNSSECManage) {
		t.Fatal("global zone access must grant the complete operational zone capability set")
	}
	if zones.Has(UserManage) || zones.Has(NodeManage) || zones.Has(NodeRead) || zones.Has(ClusterRead) {
		t.Fatal("global zone access must not grant instance infrastructure access")
	}
}

func TestLegacyTokenRolesRemainAvailable(t *testing.T) {
	for _, role := range Roles() {
		if !KnownRole(role) {
			t.Fatalf("legacy API-token role %q must remain known", role)
		}
	}
	if !ForRoles(RoleAdmin).Has(UserManage) {
		t.Fatal("admin API token must retain administration permission")
	}
}

func TestHumanZoneGrantHasOneLevel(t *testing.T) {
	for _, value := range []string{AccessManage, AccessWrite, AccessRead} {
		if !HasZoneAccess(value) {
			t.Fatalf("%q should count as zone access", value)
		}
	}
	if HasZoneAccess(AccessNone) {
		t.Fatal("empty access must not grant a zone")
	}
}
