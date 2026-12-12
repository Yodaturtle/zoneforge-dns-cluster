package records

import "testing"

func TestParseSOARecord(t *testing.T) {
	got, err := ParseSOARecord("ns1.example.org. hostmaster.example.org. 2026100101 3600 900 1209600 600", 3600)
	if err != nil {
		t.Fatalf("ParseSOARecord: %v", err)
	}
	if got.Primary != "ns1.example.org." || got.RName != "hostmaster.example.org." {
		t.Fatalf("unexpected identity fields: %#v", got)
	}
	if got.Serial != 2026100101 || got.Refresh != 3600 || got.Retry != 900 || got.Expire != 1209600 || got.NegativeTTL != 600 || got.TTL != 3600 {
		t.Fatalf("unexpected SOA values: %#v", got)
	}
}

func TestSOAContentWithSettingsPreservesIdentity(t *testing.T) {
	current := SOARecord{Primary: "ns1.example.org.", RName: "hostmaster.example.org.", Serial: 41}
	settings := SOASettings{TTL: 3600, Refresh: 3600, Retry: 900, Expire: 1209600, NegativeTTL: 600}
	got, err := SOAContentWithSettings(current, settings, 42)
	if err != nil {
		t.Fatalf("SOAContentWithSettings: %v", err)
	}
	want := "ns1.example.org. hostmaster.example.org. 42 3600 900 1209600 600"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestNextSOASerialWrapsWithoutReturningZero(t *testing.T) {
	if got := NextSOASerial(^uint32(0)); got != 1 {
		t.Fatalf("wrapped serial = %d, want 1", got)
	}
}
