package records

import (
	"context"
	"strings"
	"testing"
)

func TestAddressRecordsRejectTheWrongFamily(t *testing.T) {
	if err := ValidateContent(context.Background(), "A", "192.0.2.1"); err != nil {
		t.Errorf("a valid IPv4 address was rejected: %v", err)
	}
	// The classic typo: an IPv6 address in an A record. PowerDNS would refuse
	// it too, but with a far less helpful message.
	if err := ValidateContent(context.Background(), "A", "2001:db8::1"); err == nil {
		t.Error("an IPv6 address must not be accepted as A")
	}
	if err := ValidateContent(context.Background(), "AAAA", "192.0.2.1"); err == nil {
		t.Error("an IPv4 address must not be accepted as AAAA")
	}
	if err := ValidateContent(context.Background(), "AAAA", "2001:db8::1"); err != nil {
		t.Errorf("a valid IPv6 address was rejected: %v", err)
	}
}

func TestTargetNamesMustBeAbsolute(t *testing.T) {
	if err := ValidateContent(context.Background(), "CNAME", "target.example.org."); err != nil {
		t.Errorf("an absolute target was rejected: %v", err)
	}
	// Relative targets are legal in a zone file but ambiguous through an API.
	if err := ValidateContent(context.Background(), "CNAME", "target.example.org"); err == nil {
		t.Error("a relative target should be rejected")
	}
}

func TestMXNeedsPriorityAndTarget(t *testing.T) {
	if err := ValidateContent(context.Background(), "MX", "10 mail.example.org."); err != nil {
		t.Errorf("a valid MX was rejected: %v", err)
	}
	for _, content := range []string{"mail.example.org.", "10", "abc mail.example.org.", "99999 mail.example.org."} {
		if err := ValidateContent(context.Background(), "MX", content); err == nil {
			t.Errorf("MX %q should be rejected", content)
		}
	}
}

func TestSRVNeedsFourFields(t *testing.T) {
	if err := ValidateContent(context.Background(), "SRV", "10 5 5060 sip.example.org."); err != nil {
		t.Errorf("a valid SRV was rejected: %v", err)
	}
	if err := ValidateContent(context.Background(), "SRV", "10 5 sip.example.org."); err == nil {
		t.Error("an SRV with a missing field should be rejected")
	}
	if err := ValidateContent(context.Background(), "SRV", "10 5 70000 sip.example.org."); err == nil {
		t.Error("a port above 65535 should be rejected")
	}
}

func TestCAATagIsChecked(t *testing.T) {
	if err := ValidateContent(context.Background(), "CAA", `0 issue "ca.example.net"`); err != nil {
		t.Errorf("a valid CAA was rejected: %v", err)
	}
	if err := ValidateContent(context.Background(), "CAA", `0 issuance "ca.example.net"`); err == nil {
		t.Error("an unknown CAA tag should be rejected")
	}
}

// Unknown types pass through: PowerDNS supports more record types than
// Zoneforge needs to know about, and refusing them would make the product less
// capable than the server it manages.
func TestUnknownTypesArePassedThrough(t *testing.T) {
	if err := ValidateContent(context.Background(), "NAPTR", "100 10 \"u\" \"sip+E2U\" \"!.*!sip:x@y!\" ."); err != nil {
		t.Errorf("an unknown type should not be rejected: %v", err)
	}
}

func TestCNAMEIsRefusedAtTheApex(t *testing.T) {
	err := ValidateRRset(context.Background(), "CNAME", "example.org.", "example.org", []string{"other.example.net."})

	if err == nil {
		t.Fatal("a CNAME at the apex must be refused")
	}
	if !strings.Contains(err.Error(), "ALIAS") {
		t.Errorf("the message should point at the alternative: %v", err)
	}
}

func TestSingleValueTypesRejectMultipleEntries(t *testing.T) {
	err := ValidateRRset(context.Background(), "CNAME", "www.example.org.", "example.org",
		[]string{"a.example.net.", "b.example.net."})

	if err == nil {
		t.Fatal("two CNAMEs at one name must be refused")
	}
}

// A CNAME beside other records breaks resolution on some resolvers and works
// on others, which makes it a particularly nasty bug to chase.
func TestCNAMEMayNotCoexistWithOtherRecords(t *testing.T) {
	if err := ConflictsWithExisting(context.Background(), "CNAME", []string{"A", "TXT"}); err == nil {
		t.Error("a CNAME beside an A record must be refused")
	}
	if err := ConflictsWithExisting(context.Background(), "A", []string{"CNAME"}); err == nil {
		t.Error("an A record beside a CNAME must be refused")
	}
	if err := ConflictsWithExisting(context.Background(), "A", []string{"A", "TXT"}); err != nil {
		t.Errorf("replacing an existing type should be fine: %v", err)
	}
	// The server manages its own signature records.
	if err := ConflictsWithExisting(context.Background(), "CNAME", []string{"RRSIG", "NSEC"}); err != nil {
		t.Errorf("DNSSEC records should not count as a conflict: %v", err)
	}
}

func TestSOAIsNotEditableThroughThisPath(t *testing.T) {
	if err := ValidateRRset(context.Background(), "SOA", "example.org.", "example.org", []string{"..."}); err == nil {
		t.Fatal("the SOA carries the serial and must not be edited here")
	}
}

func TestErrorMessagesNameTheRecord(t *testing.T) {
	err := ValidateContent(context.Background(), "MX", "mail.example.org.")

	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "MX") || !strings.Contains(err.Error(), "priority") {
		t.Errorf("the message should name type and problem: %v", err)
	}
}

func TestSupportedTypeLookupIsCaseInsensitive(t *testing.T) {
	if _, ok := SupportedType("aaaa"); !ok {
		t.Error("lower case type names should resolve")
	}
	if _, ok := SupportedType("NOPE"); ok {
		t.Error("an unknown type should not resolve")
	}
}

// An IP in the NS field is the mistake that happens in practice: a
// syntactically valid name, and PowerDNS then tries to resolve "192.0.2.55".
func TestNameserverRejectsIPAddresses(t *testing.T) {
	for _, input := range []string{"192.0.2.55", "192.0.2.55.", "2001:db8::1"} {
		err := ValidateNameserver(context.Background(), input)
		if err == nil {
			t.Errorf("%q should be rejected as a name server", input)
			continue
		}
		if !strings.Contains(err.Error(), "IP address") {
			t.Errorf("the message should name the problem: %v", err)
		}
	}
}

func TestNameserverRejectsSingleLabels(t *testing.T) {
	if err := ValidateNameserver(context.Background(), "ns1"); err == nil {
		t.Fatal("a single label cannot be delegated")
	}
}

func TestNameserverAcceptsProperNames(t *testing.T) {
	for _, input := range []string{"ns1.example.org", "ns1.example.org.", "a.ns.example.co.uk"} {
		if err := ValidateNameserver(context.Background(), input); err != nil {
			t.Errorf("%q should be valid: %v", input, err)
		}
	}
}

func TestDefaultSOAUsesThePrimaryNameserver(t *testing.T) {
	soa := DefaultSOA("example.org", "ns1.example.org")

	if !strings.HasPrefix(soa, "ns1.example.org. hostmaster.example.org. ") {
		t.Fatalf("unexpected SOA content: %s", soa)
	}
	// The PowerDNS placeholder must never be produced.
	if strings.Contains(soa, "misconfigured") {
		t.Fatal("the SOA contains the PowerDNS placeholder")
	}
	if len(strings.Fields(soa)) != 7 {
		t.Fatalf("an SOA has seven fields, here there are %d: %s", len(strings.Fields(soa)), soa)
	}
}

func TestDefaultSOAWithTimingsUsesConfiguredValues(t *testing.T) {
	soa := DefaultSOAWithTimings("example.org", "ns1.example.org", SOADefaults{
		TTL: 1800, Refresh: 7200, Retry: 300, Expire: 864000, NegativeTTL: 120,
	})
	fields := strings.Fields(soa)
	if len(fields) != 7 {
		t.Fatalf("an SOA has seven fields, here there are %d: %s", len(fields), soa)
	}
	want := []string{"7200", "300", "864000", "120"}
	for i, value := range want {
		if fields[i+3] != value {
			t.Fatalf("SOA timer %d = %q, want %q: %s", i, fields[i+3], value, soa)
		}
	}
}

func TestRecommendedSOADefaults(t *testing.T) {
	got := RecommendedSOADefaults()
	if got.TTL != 3600 || got.Refresh != 3600 || got.Retry != 900 || got.Expire != 1209600 || got.NegativeTTL != 600 {
		t.Fatalf("unexpected recommended SOA defaults: %+v", got)
	}
}

func TestCanonicalContentsAddsRootDotsToDNSTargets(t *testing.T) {
	cases := []struct {
		recordType string
		input      string
		want       string
	}{
		{"CNAME", "target.example.org", "target.example.org."},
		{"CNAME", "target.example.org.", "target.example.org."},
		{"NS", "ns1.example.org", "ns1.example.org."},
		{"PTR", "host.example.org", "host.example.org."},
		{"MX", "10 mail.example.org", "10 mail.example.org."},
		{"SRV", "10 5 5060 sip.example.org", "10 5 5060 sip.example.org."},
		{"SRV", "0 0 0 .", "0 0 0 ."},
		{"A", "192.0.2.10", "192.0.2.10"},
	}

	for _, tc := range cases {
		got := CanonicalContents(tc.recordType, []string{tc.input})
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("CanonicalContents(%q, %q) = %q, want %q", tc.recordType, tc.input, got, tc.want)
		}
	}
}

func TestNormalizeInputContentsKeepsDomainPunctuation(t *testing.T) {
	contents, err := NormalizeInputContents(context.Background(), "CNAME", []string{"mail.example.org"})
	if err != nil {
		t.Fatalf("domain target should be accepted: %v", err)
	}
	if len(contents) != 1 || contents[0] != "mail.example.org." {
		t.Fatalf("unexpected canonical content: %#v", contents)
	}
}

func TestNormalizeInputContentsDoesNotHideWhitespaceErrors(t *testing.T) {
	if _, err := NormalizeInputContents(context.Background(), "CNAME", []string{"mail .example.org"}); err == nil {
		t.Fatal("embedded whitespace must be rejected")
	}

	contents, err := NormalizeInputContents(context.Background(), "A", []string{"192.0.2.10\n"})
	if err != nil {
		t.Fatalf("a copied trailing line ending should be harmless: %v", err)
	}
	if len(contents) != 1 || contents[0] != "192.0.2.10" {
		t.Fatalf("unexpected normalized address: %#v", contents)
	}
}

func TestNormalizeInputContentsPreservesTXTSpaces(t *testing.T) {
	contents, err := NormalizeInputContents(context.Background(), "TXT", []string{" leading and trailing "})
	if err != nil {
		t.Fatalf("TXT spaces should be preserved: %v", err)
	}
	if len(contents) != 1 || contents[0] != " leading and trailing " {
		t.Fatalf("TXT data was changed: %#v", contents)
	}
}

func TestNormalizeInputContentsRejectsHiddenMXWhitespace(t *testing.T) {
	if _, err := NormalizeInputContents(context.Background(), "MX", []string{" 10 mail.example.org"}); err == nil {
		t.Fatal("leading MX whitespace must not be silently trimmed")
	}
}

func TestMXAndCNAMEDomainSyntax(t *testing.T) {
	if err := ValidateContent(context.Background(), "CNAME", "mail.example.org."); err != nil {
		t.Fatalf("CNAME target containing dots should be valid: %v", err)
	}
	if err := ValidateContent(context.Background(), "MX", "10 mail.example.org."); err != nil {
		t.Fatalf("MX target containing dots should be valid: %v", err)
	}
	if err := ValidateContent(context.Background(), "CNAME", "mail,example.org."); err == nil {
		t.Fatal("CNAME target containing a comma must be rejected")
	}
	if err := ValidateContent(context.Background(), "MX", "10 mail,example.org."); err == nil {
		t.Fatal("MX target containing a comma must be rejected")
	}
}

func TestTXTContentConversionForPowerDNS(t *testing.T) {
	logical := ` v=DKIM1; p=ABC"DEF\GHI `
	stored := ContentForPowerDNS("TXT", logical)
	wantStored := `" v=DKIM1; p=ABC\"DEF\\GHI "`
	if stored != wantStored {
		t.Fatalf("PowerDNS TXT content = %q, want %q", stored, wantStored)
	}
	if got := ContentFromPowerDNS("TXT", stored); got != logical {
		t.Fatalf("PowerDNS TXT round trip = %q, want %q", got, logical)
	}
}

func TestLongTXTContentIsQuotedButNotSplitBeforePowerDNS(t *testing.T) {
	logical := "v=DKIM1; p=" + strings.Repeat("A", 600)
	stored := ContentForPowerDNS("TXT", logical)
	want := `"` + logical + `"`
	if stored != want {
		t.Fatalf("long TXT value must be quoted once for the PowerDNS API: length %d -> %d", len(logical), len(stored))
	}
	if strings.Contains(stored, `" "`) {
		t.Fatal("Zoneforge must not create TXT chunks before calling PowerDNS")
	}
	if got := ContentFromPowerDNS("TXT", stored); got != logical {
		t.Fatalf("long PowerDNS TXT round trip = %q, want %q", got, logical)
	}
}
