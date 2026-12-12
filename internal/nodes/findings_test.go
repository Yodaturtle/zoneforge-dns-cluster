package nodes

import (
	"context"
	"testing"
)

func TestConfigFindingsFlagsNonEmptyAxfrIPs(t *testing.T) {
	// The case seen in practice: the access list is still in the file, and
	// nobody understands why the metadata has no effect.
	findings := configFindings(context.Background(), map[string]string{
		"allow-axfr-ips": "198.51.100.0/24",
	})

	if len(findings) != 1 {
		t.Fatalf("findings = %v, want exactly one finding", findings)
	}
}

func TestConfigFindingsAcceptsEmptyAxfrIPs(t *testing.T) {
	findings := configFindings(context.Background(), map[string]string{
		"allow-axfr-ips":    "",
		"allow-notify-from": "0.0.0.0/0",
		"primary":           "yes",
		"secondary":         "yes",
	})

	if len(findings) != 0 {
		t.Errorf("findings = %v, want no finding", findings)
	}
}

func TestConfigFindingsFlagsEmptyNotifyFrom(t *testing.T) {
	findings := configFindings(context.Background(), map[string]string{
		"allow-notify-from": "",
	})

	if len(findings) != 1 {
		t.Fatalf("findings = %v, an empty allow-notify-from discards every NOTIFY", findings)
	}
}

func TestConfigFindingsFlagsDisabledRoles(t *testing.T) {
	findings := configFindings(context.Background(), map[string]string{
		"primary":   "no",
		"secondary": "no",
	})

	if len(findings) != 2 {
		t.Errorf("findings = %v, want one finding each for primary and secondary", findings)
	}
}

func TestIsYesAcceptsTheUsualSpellings(t *testing.T) {
	for _, value := range []string{"yes", "YES", "true", "1", "on", " yes "} {
		if !isYes(value) {
			t.Errorf("isYes(%q) = false", value)
		}
	}
	for _, value := range []string{"no", "", "0", "off"} {
		if isYes(value) {
			t.Errorf("isYes(%q) = true", value)
		}
	}
}
