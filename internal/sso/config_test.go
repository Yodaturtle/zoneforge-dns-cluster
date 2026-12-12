package sso

import (
	"context"
	"testing"
)

func TestValidateIssuer(t *testing.T) {
	valid := map[string]string{
		"https://idp.example.org/realms/main/": "https://idp.example.org/realms/main",
		"https://idp.example.org":              "https://idp.example.org",
		"http://127.0.0.1:8081/realms/test":    "http://127.0.0.1:8081/realms/test",
		"http://localhost:9000":                "http://localhost:9000",
	}
	for raw, want := range valid {
		got, err := ValidateIssuer(context.Background(), raw)
		if err != nil || got != want {
			t.Errorf("ValidateIssuer(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}

	for _, raw := range []string{
		"",
		"idp.example.org",
		"http://idp.example.org/realms/main", // tokens would travel unprotected
		"ftp://idp.example.org",
		"https://user:secret@idp.example.org",
		"https://idp.example.org/?x=1",
	} {
		if _, err := ValidateIssuer(context.Background(), raw); err == nil {
			t.Errorf("ValidateIssuer(%q) was accepted", raw)
		}
	}
}

func TestScopesAlwaysContainOpenID(t *testing.T) {
	for raw, want := range map[string]string{
		"":                     "openid",
		"profile email":        "openid profile email",
		"openid, profile":      "openid profile",
		"email openid  email ": "openid email",
	} {
		if got := normalizeScopes(raw); got != want {
			t.Errorf("normalizeScopes(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestGroupClaimLookup(t *testing.T) {
	all := map[string]any{
		"groups":    []any{"/A", "/B", 7, ""},
		"my.groups": []any{"/Literal"},
		"resource_access": map[string]any{
			"dns": map[string]any{"roles": []any{"admin"}},
		},
		"single": "/Only",
	}

	check := func(name string, want ...string) {
		t.Helper()
		raw, ok := lookupClaim(all, name)
		if !ok {
			t.Errorf("claim %q not found", name)
			return
		}
		got := stringList(raw)
		if len(got) != len(want) {
			t.Errorf("claim %q = %v, want %v", name, got, want)
			return
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("claim %q = %v, want %v", name, got, want)
			}
		}
	}
	check("groups", "/A", "/B")
	check("my.groups", "/Literal")
	check("resource_access.dns.roles", "admin")
	check("single", "/Only")

	if _, ok := lookupClaim(all, "resource_access.mail.roles"); ok {
		t.Error("a missing nested claim was reported as present")
	}
	if _, ok := lookupClaim(all, ""); ok {
		t.Error("an empty claim name was reported as present")
	}
}

func TestConfigurationDefaultsAreTheCautiousOnes(t *testing.T) {
	cfg := defaultConfig()
	if cfg.Enabled() {
		t.Error("single sign-on must be off until somebody switches it on")
	}
	if cfg.AccessPolicy != AccessMappedGroups {
		t.Error("by default only members of linked groups may sign in")
	}
	if cfg.LocalLoginLinked {
		t.Error("by default a provider account has no local way in")
	}
}

// The client ID is looked up as one key. It may contain dots; as part of a
// dotted path it would be split.
func TestClientRoleClaimLookup(t *testing.T) {
	claims := map[string]any{
		"realm_access": map[string]any{"roles": []any{"Managers"}},
		"resource_access": map[string]any{
			"dns.example.org": map[string]any{"roles": []any{"SystemAdministrator"}},
			"account":         map[string]any{"roles": []any{"view-profile"}},
		},
		"roles": []any{"flat"},
	}

	raw, ok := lookupClientClaim(claims, "resource_access.{client}.roles", "dns.example.org")
	if got := stringList(raw); !ok || len(got) != 1 || got[0] != "SystemAdministrator" {
		t.Errorf("client roles for a client ID with dots: %v %v", got, ok)
	}
	if _, ok := lookupClientClaim(claims, "resource_access.{client}.roles", "unknown"); ok {
		t.Error("something was found for a client without an entry")
	}
	// Roles of another client do not count.
	raw, _ = lookupClientClaim(claims, "resource_access.{client}.roles", "dns.example.org")
	for _, role := range stringList(raw) {
		if role == "view-profile" {
			t.Error("roles of a foreign client were read")
		}
	}
	// Without a placeholder it is an ordinary claim.
	raw, ok = lookupClientClaim(claims, "roles", "dns.example.org")
	if got := stringList(raw); !ok || len(got) != 1 || got[0] != "flat" {
		t.Errorf("flat claim: %v %v", got, ok)
	}
	raw, ok = lookupClientClaim(claims, "realm_access.roles", "dns.example.org")
	if got := stringList(raw); !ok || len(got) != 1 || got[0] != "Managers" {
		t.Errorf("nested claim: %v %v", got, ok)
	}
	if _, ok := lookupClientClaim(claims, "", "dns.example.org"); ok {
		t.Error("an empty claim name found something")
	}
}

func TestDirectoryAddressIsDerivedFromTheIssuer(t *testing.T) {
	cases := map[string]string{
		"https://idp.example.org/realms/example":      "https://idp.example.org/admin/realms/example",
		"https://idp.example.org/realms/example/":     "https://idp.example.org/admin/realms/example",
		"https://idp.example.org/auth/realms/example": "https://idp.example.org/auth/admin/realms/example",
		"https://login.example.org":                   "",
		"https://login.example.org/realms/":           "",
		"https://login.example.org/realms/a/b":        "",
	}
	for issuer, want := range cases {
		got, ok := keycloakAdminBase(issuer)
		if got != want || ok != (want != "") {
			t.Errorf("keycloakAdminBase(%q) = %q, %v; want %q", issuer, got, ok, want)
		}
	}
}

func TestRoleDefaults(t *testing.T) {
	cfg := defaultConfig()
	if cfg.RolesClaim != "realm_access.roles" || cfg.ClientRolesClaim != "resource_access.{client}.roles" {
		t.Errorf("default of the role claims: %q %q", cfg.RolesClaim, cfg.ClientRolesClaim)
	}
	if !cfg.UsesGroups() || !cfg.UsesRoles() {
		t.Error("by default groups and roles count")
	}
	// The directory needs rights at the provider and is therefore off at
	// first.
	if cfg.DirectoryEnabled {
		t.Error("reading the directory is switched on without anybody doing so")
	}
}
