package hostmap

import (
	"context"
	"reflect"
	"testing"
)

func TestEncodeNormalizesAndSortsEntries(t *testing.T) {
	raw := []Entry{
		{Hostname: "PDNS-Node1.Internal.Example.", Address: "203.0.113.10"},
		{Hostname: "pdns-backup.internal.example", Address: "2001:db8::10"},
	}

	encoded, entries, err := Encode(context.Background(), raw)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	want := []Entry{
		{Hostname: "pdns-backup.internal.example", Address: "2001:db8::10"},
		{Hostname: "pdns-node1.internal.example", Address: "203.0.113.10"},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("unexpected normalized entries: %#v", entries)
	}

	parsed, err := Parse(context.Background(), encoded)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !reflect.DeepEqual(parsed, want) {
		t.Fatalf("round trip mismatch: %#v", parsed)
	}
}

func TestNormalizeRejectsDuplicateHostnames(t *testing.T) {
	_, err := Normalize(context.Background(), []Entry{
		{Hostname: "pdns-node1.internal.example", Address: "203.0.113.10"},
		{Hostname: "PDNS-NODE1.INTERNAL.EXAMPLE", Address: "203.0.113.11"},
	})
	if err == nil {
		t.Fatal("duplicate hostnames must be rejected")
	}
}

func TestNormalizeRejectsUnsafeAddresses(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "169.254.169.254", "0.0.0.0", "not-an-ip"} {
		_, err := Normalize(context.Background(), []Entry{{Hostname: "pdns.internal.example", Address: address}})
		if err == nil {
			t.Errorf("address %q should be rejected", address)
		}
	}
}
