package normalize

import (
	"strings"
	"testing"
)

func TestFQDNAndDisplay(t *testing.T) {
	cases := map[string]struct{ fqdn, display string }{
		"example.org":    {"example.org.", "example.org"},
		"example.org.":   {"example.org.", "example.org"},
		"EXAMPLE.ORG":    {"example.org.", "example.org"},
		"  example.org ": {"example.org.", "example.org"},
		".":              {".", "."},
		"":               {"", ""},
	}

	for input, want := range cases {
		if got := FQDN(input); got != want.fqdn {
			t.Errorf("FQDN(%q) = %q, want %q", input, got, want.fqdn)
		}
		if got := Display(input); got != want.display {
			t.Errorf("Display(%q) = %q, want %q", input, got, want.display)
		}
	}
}

func TestValidateName(t *testing.T) {
	valid := []string{"example.org", "sub.example.org.", "*.example.org", "_dmarc.example.org", "xn--bcher-kva.example"}
	for _, name := range valid {
		if err := ValidateName(name); err != nil {
			t.Errorf("%q should be valid: %v", name, err)
		}
	}

	invalid := []string{"", "exam ple.org", "example..org", "exa#mple.org", "a*b.example.org"}
	for _, name := range invalid {
		if err := ValidateName(name); err == nil {
			t.Errorf("%q should be rejected", name)
		}
	}
}

func TestInZone(t *testing.T) {
	if !InZone("www.example.org", "example.org.") {
		t.Error("a subdomain must be recognised as part of its zone")
	}
	if !InZone("example.org.", "EXAMPLE.ORG") {
		t.Error("the apex belongs to its own zone")
	}
	if InZone("notexample.org", "example.org") {
		t.Error("a name that merely ends similarly must not count as inside")
	}
}

func TestRelativeAndAbsoluteNamesRoundTrip(t *testing.T) {
	cases := map[string]string{
		"example.org.":     "@",
		"www.example.org.": "www",
		"a.b.example.org.": "a.b",
	}

	for absolute, relative := range cases {
		if got := RelativeName(absolute, "example.org"); got != relative {
			t.Errorf("RelativeName(%q) = %q, want %q", absolute, got, relative)
		}
		if got := AbsoluteName(relative, "example.org"); got != absolute {
			t.Errorf("AbsoluteName(%q) = %q, want %q", relative, got, absolute)
		}
	}

	if got := AbsoluteName("", "example.org"); got != "example.org." {
		t.Errorf("an empty name should mean the apex, got %q", got)
	}
	if got := AbsoluteName("other.tld.", "example.org"); got != "other.tld." {
		t.Errorf("an already absolute name must be kept, got %q", got)
	}
}

func TestTTLClamping(t *testing.T) {
	if got := TTL(0, 3600); got != 3600 {
		t.Errorf("zero should fall back to the default, got %d", got)
	}
	if got := TTL(-5, 3600); got != 3600 {
		t.Errorf("negative should fall back to the default, got %d", got)
	}
	if got := TTL(60, 3600); got != 60 {
		t.Errorf("a valid value should be kept, got %d", got)
	}
}

func TestTXTToPowerDNSKeepsLongValueInOneQuotedRDATA(t *testing.T) {
	value := strings.Repeat("A", 600)
	got := TXTToPowerDNS(value)
	want := `"` + value + `"`
	if got != want {
		t.Fatalf("PowerDNS API content must be one quoted RDATA value, got length %d", len(got))
	}
	if strings.Contains(got, `" "`) {
		t.Fatal("Zoneforge must not pre-split TXT content for PowerDNS")
	}
}

func TestTXTToPowerDNSQuotesAndEscapesPresentationCharacters(t *testing.T) {
	got := TXTToPowerDNS(`say "hi" at C:\tmp`)
	want := `"say \"hi\" at C:\\tmp"`
	if got != want {
		t.Fatalf("TXTToPowerDNS() = %q, want %q", got, want)
	}
}

func TestTXTFromPowerDNSHidesTechnicalQuotesAndJoinsChunks(t *testing.T) {
	got := TXTFromPowerDNS(`"v=DKIM1; p=ABC" "DEF"`)
	if got != `v=DKIM1; p=ABCDEF` {
		t.Fatalf("unexpected logical TXT value: %q", got)
	}
}

func TestTXTFromPowerDNSDecodesEscapedLiteralQuote(t *testing.T) {
	got := TXTFromPowerDNS(`say \"hello\"`)
	if got != `say "hello"` {
		t.Fatalf("unexpected logical TXT value: %q", got)
	}
}

func TestTXTFromZoneFilePreservesQuotedWhitespace(t *testing.T) {
	got, err := TXTFromZoneFile(`"hello   world"`)
	if err != nil {
		t.Fatal(err)
	}
	if got != "hello   world" {
		t.Fatalf("quoted whitespace changed: %q", got)
	}
}

func TestTXTFromZoneFileConcatenatesCharacterStringsWithoutSpace(t *testing.T) {
	got, err := TXTFromZoneFile(`"string1" "string2"`)
	if err != nil {
		t.Fatal(err)
	}
	if got != "string1string2" {
		t.Fatalf("character strings must concatenate without synthetic whitespace: %q", got)
	}
}

func TestTXTRoundTripWithLiteralQuoteBackslashAndLongDKIM(t *testing.T) {
	logical := `prefix "quoted" C:\path ` + strings.Repeat("A", 560)
	pdns := TXTToPowerDNS(logical)
	if got := TXTFromPowerDNS(pdns); got != logical {
		t.Fatalf("PowerDNS round trip changed TXT data\n got: %q\nwant: %q", got, logical)
	}

	zone := TXTToZoneFile(logical)
	got, err := TXTFromZoneFile(zone)
	if err != nil {
		t.Fatal(err)
	}
	if got != logical {
		t.Fatalf("zone-file round trip changed TXT data\n got: %q\nwant: %q", got, logical)
	}
	if strings.Count(zone, `" "`) < 2 {
		t.Fatalf("long zone-file TXT should be split into legal character strings: %s", zone[:80])
	}
}

func TestCanonicalZoneNameRejectsSurroundingWhitespace(t *testing.T) {
	for _, name := range []string{" example.org", "example.org ", "example.org\n"} {
		if _, err := CanonicalZoneName(name); err == nil {
			t.Errorf("%q should be rejected instead of silently trimmed", name)
		}
	}
}

func TestCanonicalZoneNameConvertsUnicodeToPunycode(t *testing.T) {
	got, err := CanonicalZoneName("Bücher.example")
	if err != nil {
		t.Fatalf("unicode zone should be accepted: %v", err)
	}
	if got != "xn--bcher-kva.example." {
		t.Fatalf("unexpected punycode result: %q", got)
	}
}

func TestCanonicalZoneNameRejectsInvalidDomainLabels(t *testing.T) {
	invalid := []string{"_dmarc.example", "*.example", "-example.org", "example-.org", "example/org"}
	for _, name := range invalid {
		if _, err := CanonicalZoneName(name); err == nil {
			t.Errorf("%q should be rejected as a zone name", name)
		}
	}
}
