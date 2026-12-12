package records

import (
	"context"
	"strings"
	"testing"
)

const sample = `
$ORIGIN example.org.
$TTL 3600

@	IN	SOA	ns1.example.org. hostmaster.example.org. (
		2026091201 ; serial
		10800      ; refresh
		3600       ; retry
		604800     ; expire
		3600 )     ; minimum

	IN	NS	ns1.example.org.
	IN	NS	ns2.example.org.

@		IN	A	192.0.2.10
www		IN	A	192.0.2.10
www		IN	A	192.0.2.11
mail	1h	IN	A	192.0.2.20
@		IN	MX	10 mail
shop		IN	CNAME	www
_dmarc		IN	TXT	"v=DMARC1; p=none; rua=mailto:dmarc@example.org"
`

func parseSample(t *testing.T) *ImportResult {
	t.Helper()
	result := ParseZoneFile(context.Background(), sample, "example.org")
	if len(result.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", result.Errors)
	}
	return result
}

func find(result *ImportResult, name, recordType string) *RRset {
	for i := range result.RRsets {
		if result.RRsets[i].Name == name && result.RRsets[i].Type == recordType {
			return &result.RRsets[i]
		}
	}
	return nil
}

// The SOA spans five lines in parentheses, which is how every real export
// writes it.
func TestParsesMultiLineSOA(t *testing.T) {
	result := parseSample(t)

	soa := find(result, "example.org.", "SOA")
	if soa == nil {
		t.Fatal("the SOA was not parsed")
	}
	if !strings.Contains(soa.Contents[0], "2026091201") {
		t.Errorf("the serial was lost: %q", soa.Contents[0])
	}
	if strings.Contains(soa.Contents[0], ";") {
		t.Errorf("comments inside the parentheses were not stripped: %q", soa.Contents[0])
	}
}

// A blank owner means "same name as the line before" - dropping that would
// silently attach the NS records to the wrong name.
func TestBlankOwnerContinuesThePreviousName(t *testing.T) {
	result := parseSample(t)

	ns := find(result, "example.org.", "NS")
	if ns == nil {
		t.Fatal("the apex NS records were not parsed")
	}
	if len(ns.Contents) != 2 {
		t.Fatalf("expected two NS records, got %d", len(ns.Contents))
	}
}

func TestRecordsOfTheSameNameAndTypeAreGrouped(t *testing.T) {
	result := parseSample(t)

	www := find(result, "www.example.org.", "A")
	if www == nil || len(www.Contents) != 2 {
		t.Fatalf("the two A records at www were not grouped: %+v", www)
	}
}

// A relative target that stays relative is the classic import bug: it looks
// fine in the file and resolves to nonsense afterwards.
func TestRelativeTargetsBecomeAbsolute(t *testing.T) {
	result := parseSample(t)

	mx := find(result, "example.org.", "MX")
	if mx == nil {
		t.Fatal("the MX record was not parsed")
	}
	if mx.Contents[0] != "10 mail.example.org." {
		t.Errorf("the MX target was not made absolute: %q", mx.Contents[0])
	}

	cname := find(result, "shop.example.org.", "CNAME")
	if cname == nil || cname.Contents[0] != "www.example.org." {
		t.Errorf("the CNAME target was not made absolute: %+v", cname)
	}
}

func TestPerRecordTTLOverridesTheDefault(t *testing.T) {
	result := parseSample(t)

	mail := find(result, "mail.example.org.", "A")
	if mail == nil {
		t.Fatal("the mail record was not parsed")
	}
	if mail.TTL != 3600 {
		t.Errorf("1h should be 3600 seconds, got %d", mail.TTL)
	}
}

func TestSemicolonInsideQuotesIsNotAComment(t *testing.T) {
	result := parseSample(t)

	txt := find(result, "_dmarc.example.org.", "TXT")
	if txt == nil {
		t.Fatal("the TXT record was not parsed")
	}
	if !strings.Contains(txt.Contents[0], "p=none") {
		t.Errorf("the quoted content was cut at the semicolon: %q", txt.Contents[0])
	}
}

func TestParseTTLAcceptsBothNotations(t *testing.T) {
	cases := map[string]int{
		"3600": 3600, "1h": 3600, "30m": 1800, "1d": 86400,
		"1w": 604800, "1h30m": 5400,
	}
	for input, want := range cases {
		got, err := parseTTL(input)
		if err != nil || got != want {
			t.Errorf("parseTTL(%q) = %d, %v; want %d", input, got, err, want)
		}
	}
	for _, input := range []string{"", "abc", "-5"} {
		if _, err := parseTTL(input); err == nil {
			t.Errorf("parseTTL(%q) should fail", input)
		}
	}
}

// Broken lines must be reported individually rather than aborting the import:
// an operator wants to know which three lines are wrong.
func TestBadLinesAreReportedWithoutLosingTheRest(t *testing.T) {
	result := ParseZoneFile(context.Background(), `
$ORIGIN example.org.
good	IN	A	192.0.2.1
bad		IN	A	nonsense
alsogood	IN	A	192.0.2.2
`, "example.org")

	if len(result.Errors) != 1 {
		t.Fatalf("expected exactly one error, got %v", result.Errors)
	}
	if !strings.Contains(result.Errors[0], "Line 4") {
		t.Errorf("the error should name the line: %v", result.Errors[0])
	}
	if len(result.RRsets) != 2 {
		t.Errorf("the valid records should survive, got %d sets", len(result.RRsets))
	}
}

func TestUnsupportedDirectiveIsAWarningNotAnError(t *testing.T) {
	result := ParseZoneFile(context.Background(), "$INCLUDE other.zone\n", "example.org")

	if len(result.Errors) != 0 {
		t.Errorf("an unsupported directive should not be an error: %v", result.Errors)
	}
	if len(result.Warnings) != 1 {
		t.Errorf("expected a warning, got %v", result.Warnings)
	}
}

func TestExportRoundTripsThroughTheParser(t *testing.T) {
	original := parseSample(t)

	rendered := WriteZoneFile("example.org", 3600, original.RRsets)
	reparsed := ParseZoneFile(context.Background(), rendered, "example.org")

	if len(reparsed.Errors) != 0 {
		t.Fatalf("the export does not parse again: %v", reparsed.Errors)
	}
	if len(reparsed.RRsets) != len(original.RRsets) {
		t.Fatalf("round trip lost record sets: %d -> %d",
			len(original.RRsets), len(reparsed.RRsets))
	}
}

func TestExportPutsSOAAndApexNSFirst(t *testing.T) {
	rendered := WriteZoneFile("example.org", 3600, []RRset{
		{Name: "www.example.org.", Type: "A", TTL: 300, Contents: []string{"192.0.2.1"}},
		{Name: "example.org.", Type: "NS", TTL: 3600, Contents: []string{"ns1.example.org."}},
		{Name: "example.org.", Type: "SOA", TTL: 3600, Contents: []string{"ns1.example.org. hostmaster.example.org. 1 2 3 4 5"}},
	})

	soaAt := strings.Index(rendered, "SOA")
	nsAt := strings.Index(rendered, "NS")
	aAt := strings.Index(rendered, "192.0.2.1")

	if !(soaAt < nsAt && nsAt < aAt) {
		t.Errorf("unexpected order in the export:\n%s", rendered)
	}
}

func TestCloudflareExportCompatibility(t *testing.T) {
	result := ParseZoneFileWithOptions(context.Background(), `
;; Domain: example.org.
example.org 3600 IN SOA example.ns.cloudflare.com. dns.cloudflare.com. 1 10000 2400 604800 3600
www.example.org. 1 IN A 192.0.2.10 ; cf_tags=cf-proxied:false
proxy.example.org. 1 IN A 192.0.2.11 ; cf_tags=cf-proxied:true
`, ZoneFileOptions{DefaultOrigin: "example.org", DefaultTTL: 600})

	if len(result.Errors) != 0 {
		t.Fatalf("unexpected Cloudflare parse errors: %v", result.Errors)
	}
	if result.SourceFormat != ZoneFileSourceCloudflare {
		t.Fatalf("expected Cloudflare source detection, got %q", result.SourceFormat)
	}

	soa := find(result, "example.org.", "SOA")
	if soa == nil {
		t.Fatalf("Cloudflare apex owner without trailing dot was not normalized: %+v", result.RRsets)
	}
	www := find(result, "www.example.org.", "A")
	if www == nil || www.TTL != 300 {
		t.Fatalf("Cloudflare automatic TTL should become 300 seconds: %+v", www)
	}
	if !containsText(result.Normalizations, "Cloudflare TTL") {
		t.Fatalf("TTL normalization should be visible to the operator: %v", result.Normalizations)
	}
	if !containsText(result.Warnings, "proxied") {
		t.Fatalf("proxied Cloudflare records should be called out: %v", result.Warnings)
	}
}

func TestGenericBINDTTL1RemainsOneSecond(t *testing.T) {
	result := ParseZoneFileWithOptions(context.Background(), "www 1 IN A 192.0.2.10\n", ZoneFileOptions{
		DefaultOrigin: "example.org",
		DefaultTTL:    600,
	})

	www := find(result, "www.example.org.", "A")
	if www == nil || www.TTL != 1 {
		t.Fatalf("generic BIND TTL 1 must not be treated as Cloudflare Auto: %+v", www)
	}
}

func TestQuotedParenthesesStayInTXTData(t *testing.T) {
	result := ParseZoneFile(context.Background(), `
$ORIGIN example.org.
text IN TXT "value (with) parentheses"
`, "example.org")

	if len(result.Errors) != 0 {
		t.Fatalf("quoted parentheses must not affect grouping: %v", result.Errors)
	}
	txt := find(result, "text.example.org.", "TXT")
	if txt == nil || txt.Contents[0] != `value (with) parentheses` {
		t.Fatalf("quoted parentheses were modified: %+v", txt)
	}
}

func TestTXTImportConcatenatesQuotedChunksWithoutSyntheticCharacters(t *testing.T) {
	result := ParseZoneFile(context.Background(), `
$ORIGIN example.org.
selector._domainkey 300 IN TXT "v=DKIM1; k=rsa; p=ABC" "DEF" "GHI"
`, "example.org")
	if len(result.Errors) != 0 {
		t.Fatalf("unexpected TXT parse errors: %v", result.Errors)
	}
	txt := find(result, "selector._domainkey.example.org.", "TXT")
	if txt == nil || len(txt.Contents) != 1 {
		t.Fatalf("DKIM TXT record missing: %+v", txt)
	}
	want := "v=DKIM1; k=rsa; p=ABCDEFGHI"
	if txt.Contents[0] != want {
		t.Fatalf("TXT chunks were not concatenated cleanly: %q, want %q", txt.Contents[0], want)
	}
}

func TestTXTImportPreservesLiteralQuoteButRemovesPresentationQuotes(t *testing.T) {
	result := ParseZoneFile(context.Background(), `
$ORIGIN example.org.
text 300 IN TXT "say \"hello\""
`, "example.org")
	if len(result.Errors) != 0 {
		t.Fatalf("unexpected TXT parse errors: %v", result.Errors)
	}
	txt := find(result, "text.example.org.", "TXT")
	if txt == nil || txt.Contents[0] != `say "hello"` {
		t.Fatalf("literal quote was not decoded correctly: %+v", txt)
	}
}

func TestLongDKIMExportImportRoundTrip(t *testing.T) {
	key := "v=DKIM1; k=rsa; p=" + strings.Repeat("A", 500)
	rendered := WriteZoneFile("example.org", 3600, []RRset{{
		Name: "selector._domainkey.example.org.", Type: "TXT", TTL: 300,
		Contents: []string{key},
	}})
	if !strings.Contains(rendered, `" "`) {
		t.Fatalf("zone-file export should use legal TXT character-string chunks: %s", rendered)
	}
	reparsed := ParseZoneFile(context.Background(), rendered, "example.org")
	if len(reparsed.Errors) != 0 {
		t.Fatalf("round-trip import failed: %v", reparsed.Errors)
	}
	txt := find(reparsed, "selector._domainkey.example.org.", "TXT")
	if txt == nil || txt.Contents[0] != key {
		t.Fatalf("long DKIM changed during export/import: %+v", txt)
	}
}

func TestDuplicateValuesAreCollapsedAndMixedTTLIsReported(t *testing.T) {
	result := ParseZoneFile(context.Background(), `
$ORIGIN example.org.
www 600 IN A 192.0.2.10
www 300 IN A 192.0.2.10
www 300 IN A 192.0.2.11
`, "example.org")

	www := find(result, "www.example.org.", "A")
	if www == nil || len(www.Contents) != 2 {
		t.Fatalf("duplicate values should be collapsed: %+v", www)
	}
	if www.TTL != 300 {
		t.Fatalf("lowest TTL should win, got %d", www.TTL)
	}
	if !containsText(result.Warnings, "differing TTL") {
		t.Fatalf("mixed TTLs should be reported: %v", result.Warnings)
	}
	if !containsText(result.Normalizations, "duplicate") {
		t.Fatalf("deduplication should be reported: %v", result.Normalizations)
	}
}

func TestInvalidTTLDirectiveIsAnError(t *testing.T) {
	result := ParseZoneFile(context.Background(), "$TTL nonsense\nwww IN A 192.0.2.10\n", "example.org")
	if !containsText(result.Errors, "invalid $TTL") {
		t.Fatalf("invalid $TTL should be visible: %v", result.Errors)
	}
}

func TestUnsupportedGenerateMarksPreviewIncomplete(t *testing.T) {
	result := ParseZoneFile(context.Background(), "$GENERATE 1-3 host$ A 192.0.2.$\n", "example.org")
	if !result.Omitted {
		t.Fatal("unsupported record-generating directives must mark the parse as incomplete")
	}
	if !containsText(result.Warnings, "$GENERATE") {
		t.Fatalf("expected an explicit $GENERATE warning: %v", result.Warnings)
	}
}

func containsText(values []string, needle string) bool {
	for _, value := range values {
		if strings.Contains(value, needle) {
			return true
		}
	}
	return false
}

func TestCloudflareDetectionIgnoresTXTData(t *testing.T) {
	result := ParseZoneFile(context.Background(), "txt 1 IN TXT \"literal cf_tags=cf-proxied:true\"\n", "example.org")
	if result.SourceFormat != ZoneFileSourceBIND {
		t.Fatalf("TXT content must not trigger Cloudflare detection: %q", result.SourceFormat)
	}
	txt := find(result, "txt.example.org.", "TXT")
	if txt == nil || txt.TTL != 1 {
		t.Fatalf("false Cloudflare detection changed TTL semantics: %+v", txt)
	}
}

func TestUTF8BOMIsIgnored(t *testing.T) {
	result := ParseZoneFileWithOptions(context.Background(), "\ufeff$ORIGIN example.org.\nwww 300 IN A 192.0.2.10\n", ZoneFileOptions{
		DefaultOrigin: "example.org",
		DefaultTTL:    300,
	})
	if len(result.Errors) != 0 {
		t.Fatalf("BOM-prefixed zone file should parse: %v", result.Errors)
	}
	if find(result, "www.example.org.", "A") == nil {
		t.Fatalf("record after BOM was not parsed: %+v", result.RRsets)
	}
	if !containsText(result.Normalizations, "BOM") {
		t.Fatalf("BOM removal should be visible: %v", result.Normalizations)
	}
}

func TestZoneforgeExportDetection(t *testing.T) {
	result := ParseZoneFileWithOptions(context.Background(), "; Export from Zoneforge\n$ORIGIN example.org.\nwww 300 IN A 192.0.2.10\n", ZoneFileOptions{
		DefaultOrigin: "example.org",
		DefaultTTL:    300,
	})
	if result.SourceFormat != ZoneFileSourceZoneforge {
		t.Fatalf("expected Zoneforge source detection, got %q", result.SourceFormat)
	}
}

func TestAzureDNSExportDetection(t *testing.T) {
	result := ParseZoneFileWithOptions(context.Background(), "; Exported zone file from Azure DNS\n$ORIGIN example.org\nwww 300 IN A 192.0.2.10\n", ZoneFileOptions{
		DefaultOrigin: "example.org",
		DefaultTTL:    300,
	})
	if result.SourceFormat != ZoneFileSourceAzure {
		t.Fatalf("expected Azure DNS source detection, got %q", result.SourceFormat)
	}
	if find(result, "www.example.org.", "A") == nil {
		t.Fatalf("Azure-style BIND record was not parsed: %+v", result.RRsets)
	}
}

func TestRoute53JSONImport(t *testing.T) {
	result := ParseZoneFileWithOptions(context.Background(), `{
  "ResourceRecordSets": [
    {"Name":"example.org.","Type":"SOA","TTL":900,"ResourceRecords":[{"Value":"ns1.example.org. hostmaster.example.org. 1 2 3 4 5"}]},
    {"Name":"www.example.org.","Type":"A","TTL":300,"ResourceRecords":[{"Value":"192.0.2.10"},{"Value":"192.0.2.11"}]},
    {"Name":"example.org.","Type":"MX","TTL":600,"ResourceRecords":[{"Value":"10 mail.example.org."}]}
  ]
}`, ZoneFileOptions{DefaultOrigin: "example.org", DefaultTTL: 300})

	if len(result.Errors) != 0 {
		t.Fatalf("unexpected Route 53 parse errors: %v", result.Errors)
	}
	if result.SourceFormat != ZoneFileSourceRoute53 {
		t.Fatalf("expected Route 53 JSON source, got %q", result.SourceFormat)
	}
	www := find(result, "www.example.org.", "A")
	if www == nil || len(www.Contents) != 2 || www.TTL != 300 {
		t.Fatalf("Route 53 A RRset was not preserved: %+v", www)
	}
	mx := find(result, "example.org.", "MX")
	if mx == nil || mx.Contents[0] != "10 mail.example.org." {
		t.Fatalf("Route 53 MX RRset was not preserved: %+v", mx)
	}
}

func TestRoute53PoliciesAreNeverFlattenedSilently(t *testing.T) {
	result := ParseZoneFileWithOptions(context.Background(), `{
  "ResourceRecordSets": [
    {"Name":"weighted.example.org.","Type":"A","TTL":60,"SetIdentifier":"blue","Weight":10,"ResourceRecords":[{"Value":"192.0.2.10"}]},
    {"Name":"alias.example.org.","Type":"A","AliasTarget":{"HostedZoneId":"Z1","DNSName":"target.amazonaws.com.","EvaluateTargetHealth":false}}
  ]
}`, ZoneFileOptions{DefaultOrigin: "example.org", DefaultTTL: 300})

	if !result.Omitted {
		t.Fatal("provider-specific Route 53 semantics must mark the preview incomplete")
	}
	if len(result.RRsets) != 0 {
		t.Fatalf("policy/alias RRsets must not be flattened silently: %+v", result.RRsets)
	}
	if !containsText(result.Warnings, "routing") || !containsText(result.Warnings, "AliasTarget") {
		t.Fatalf("expected explicit Route 53 warnings, got %v", result.Warnings)
	}
}

func TestGoogleCloudDNSYAMLImport(t *testing.T) {
	result := ParseZoneFileWithOptions(context.Background(), `---
kind: dns#resourceRecordSet
name: example.org.
rrdatas:
- ns1.example.org. hostmaster.example.org. 1 2 3 4 5
ttl: 21600
type: SOA
---
kind: dns#resourceRecordSet
name: www.example.org.
rrdatas:
- 192.0.2.10
- 192.0.2.11
ttl: 300
type: A
---
kind: dns#resourceRecordSet
name: txt.example.org.
rrdatas:
- '"hello world"'
ttl: 600
type: TXT
`, ZoneFileOptions{DefaultOrigin: "example.org", DefaultTTL: 300})

	if len(result.Errors) != 0 {
		t.Fatalf("unexpected Google Cloud YAML errors: %v", result.Errors)
	}
	if result.SourceFormat != ZoneFileSourceGoogleCloud {
		t.Fatalf("expected Google Cloud YAML source, got %q", result.SourceFormat)
	}
	www := find(result, "www.example.org.", "A")
	if www == nil || len(www.Contents) != 2 {
		t.Fatalf("Google Cloud A RRset was not preserved: %+v", www)
	}
	txt := find(result, "txt.example.org.", "TXT")
	if txt == nil || txt.Contents[0] != `hello world` {
		t.Fatalf("quoted Google Cloud TXT data was not preserved: %+v", txt)
	}
}

func TestModernServiceTargetsBecomeAbsolute(t *testing.T) {
	result := ParseZoneFile(context.Background(), `
$ORIGIN example.org.
_svc 300 IN SVCB 1 service alpn="h2"
_web 300 IN HTTPS 1 web alpn="h2"
`, "example.org")
	if len(result.Errors) != 0 {
		t.Fatalf("unexpected parser errors: %v", result.Errors)
	}
	svcb := find(result, "_svc.example.org.", "SVCB")
	if svcb == nil || svcb.Contents[0] != `1 service.example.org. alpn="h2"` {
		t.Fatalf("SVCB target was not absolutized: %+v", svcb)
	}
	https := find(result, "_web.example.org.", "HTTPS")
	if https == nil || https.Contents[0] != `1 web.example.org. alpn="h2"` {
		t.Fatalf("HTTPS target was not absolutized: %+v", https)
	}
}
