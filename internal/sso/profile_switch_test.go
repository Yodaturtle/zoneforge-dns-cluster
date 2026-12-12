package sso

import (
	"context"
	"testing"
)

// The settings form sends every field back. Switching the profile there must
// still move the role claims to the new profile.
func TestProfileSwitchFromFormMovesRoleClaims(t *testing.T) {
	s := &Service{}
	current := defaultConfig()
	cfg, err := s.apply(context.Background(), SaveInput{
		Provider: ptr(ProviderEntra), Tenant: ptr("t1"),
		GroupsClaim: ptr(current.GroupsClaim), RolesClaim: ptr(current.RolesClaim),
		ClientRolesClaim: ptr(current.ClientRolesClaim),
	}, current)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RolesClaim != "" || cfg.ClientRolesClaim != "roles" || cfg.GroupsClaim != "groups" {
		t.Fatalf("claims after switch: groups=%q roles=%q client=%q", cfg.GroupsClaim, cfg.RolesClaim, cfg.ClientRolesClaim)
	}

	back, err := s.apply(context.Background(), SaveInput{
		Provider: ptr(ProviderKeycloak), ServerURL: ptr("https://id.example.org"), Realm: ptr("r"),
		RolesClaim: ptr(cfg.RolesClaim), ClientRolesClaim: ptr(cfg.ClientRolesClaim),
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if back.RolesClaim != "realm_access.roles" || back.ClientRolesClaim != "resource_access.{client}.roles" {
		t.Fatalf("claims after switching back: roles=%q client=%q", back.RolesClaim, back.ClientRolesClaim)
	}
}

// A claim the administrator types together with the switch is kept.
func TestProfileSwitchKeepsChosenClaim(t *testing.T) {
	s := &Service{}
	current := defaultConfig()
	cfg, err := s.apply(context.Background(), SaveInput{
		Provider: ptr(ProviderGeneric), Issuer: ptr("https://idp.example.org"),
		RolesClaim: ptr("app_roles"), ClientRolesClaim: ptr(current.ClientRolesClaim),
	}, current)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RolesClaim != "app_roles" || cfg.ClientRolesClaim != "" {
		t.Fatalf("roles=%q client=%q", cfg.RolesClaim, cfg.ClientRolesClaim)
	}
}

// Without a profile switch an emptied role claim stays empty.
func TestRoleClaimCanBeClearedWithoutSwitch(t *testing.T) {
	s := &Service{}
	current := defaultConfig()
	cfg, err := s.apply(context.Background(), SaveInput{Provider: ptr(ProviderKeycloak), RolesClaim: ptr("")}, current)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RolesClaim != "" {
		t.Fatalf("roles=%q", cfg.RolesClaim)
	}
}
