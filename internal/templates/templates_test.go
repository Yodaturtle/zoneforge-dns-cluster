package templates

import (
	"context"
	"reflect"
	"testing"
)

func TestVariablesReturnsUniqueSortedNames(t *testing.T) {
	set := RecordSet{Items: []RecordSetItem{
		{Name: "{{subdomain}}", Type: "A", Values: []string{"{{address}}"}},
		{Name: "mail", Type: "MX", Values: []string{"10 {{hostname}}.{{zone}}", "20 {{hostname}}.{{zone}}"}},
	}}

	want := []string{"address", "hostname", "subdomain", "zone"}
	if got := Variables(set); !reflect.DeepEqual(got, want) {
		t.Fatalf("Variables() = %#v, want %#v", got, want)
	}
}

func TestNormalizeValueValidatesReusableTargets(t *testing.T) {
	tests := []struct {
		typ   string
		value string
		ok    bool
	}{
		{typ: "A", value: "192.0.2.10", ok: true},
		{typ: "A", value: "not-an-ip", ok: false},
		{typ: "MX", value: "mail.example.org", ok: true},
		{typ: "MX", value: "10 mail.example.org", ok: false},
		{typ: "CAA", value: `0 issue "ca.example.net"`, ok: true},
	}

	for _, test := range tests {
		t.Run(test.typ+"/"+test.value, func(t *testing.T) {
			_, _, err := normalizeValue(context.Background(), test.typ, test.value)
			if (err == nil) != test.ok {
				t.Fatalf("normalizeValue(%q, %q) error = %v, want ok=%v", test.typ, test.value, err, test.ok)
			}
		})
	}
}

func TestNormalizeSetItemsRejectsDuplicateRRsets(t *testing.T) {
	_, err := normalizeSetItems([]RecordSetItem{
		{Name: "www", Type: "A", TTL: 300, Values: []string{"192.0.2.10"}, Enabled: true},
		{Name: "www", Type: "A", TTL: 300, Values: []string{"192.0.2.11"}, Enabled: true},
	})
	if err == nil {
		t.Fatal("normalizeSetItems() accepted duplicate name/type RRsets")
	}
}
