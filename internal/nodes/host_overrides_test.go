package nodes

import "testing"

func TestConnectionAddressUsesInstanceHostOverride(t *testing.T) {
	store := NewStore(nil, nil)
	store.SetHostOverrides(map[string]string{
		"pdns-node1.internal.example": "203.0.113.10",
	})

	node := &Node{APIURL: "https://PDNS-NODE1.Internal.Example:8443"}
	if got := store.ConnectionAddress(node); got != "203.0.113.10" {
		t.Fatalf("expected host override, got %q", got)
	}
	if got := store.EndpointAddress(node); got != "203.0.113.10" {
		t.Fatalf("expected effective endpoint address, got %q", got)
	}
}

func TestConnectionAddressPrefersLegacyNodeOverride(t *testing.T) {
	store := NewStore(nil, nil)
	store.SetHostOverrides(map[string]string{
		"pdns-node1.internal.example": "203.0.113.10",
	})

	node := &Node{
		APIURL:      "https://pdns-node1.internal.example:8443",
		DialAddress: "203.0.113.20",
	}
	if got := store.ConnectionAddress(node); got != "203.0.113.20" {
		t.Fatalf("legacy per-node override must win, got %q", got)
	}
}

func TestEndpointAddressFallsBackToAPIHostname(t *testing.T) {
	store := NewStore(nil, nil)
	node := &Node{APIURL: "https://203.0.113.10:8443"}

	if got := store.ConnectionAddress(node); got != "" {
		t.Fatalf("unexpected connection override %q", got)
	}
	if got := store.EndpointAddress(node); got != "203.0.113.10" {
		t.Fatalf("expected API hostname fallback, got %q", got)
	}
}
