package probe

import (
	"encoding/binary"
	"testing"
)

// buildResponse assembles a small answer by hand, including a compression
// pointer, because that is what real name servers send.
func buildResponse(t *testing.T) []byte {
	t.Helper()

	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:], 0x1234)
	message[2] = 0x84 // response, authoritative
	binary.BigEndian.PutUint16(message[4:], 1)
	binary.BigEndian.PutUint16(message[6:], 1)

	question, err := encodeName("example.org")
	if err != nil {
		t.Fatal(err)
	}
	nameOffset := len(message)
	message = append(message, question...)
	message = binary.BigEndian.AppendUint16(message, TypeSOA)
	message = binary.BigEndian.AppendUint16(message, classIN)

	// Answer: the owner name is a pointer back to the question.
	message = binary.BigEndian.AppendUint16(message, uint16(0xc000|nameOffset))
	message = binary.BigEndian.AppendUint16(message, TypeSOA)
	message = binary.BigEndian.AppendUint16(message, classIN)
	message = binary.BigEndian.AppendUint32(message, 3600)

	primary, _ := encodeName("ns1.example.org")
	mailbox, _ := encodeName("hostmaster.example.org")
	data := append([]byte{}, primary...)
	data = append(data, mailbox...)
	data = binary.BigEndian.AppendUint32(data, 2026091201) // serial
	data = binary.BigEndian.AppendUint32(data, 10800)
	data = binary.BigEndian.AppendUint32(data, 3600)
	data = binary.BigEndian.AppendUint32(data, 604800)
	data = binary.BigEndian.AppendUint32(data, 3600)

	message = binary.BigEndian.AppendUint16(message, uint16(len(data)))
	message = append(message, data...)
	return message
}

func TestParseSOAResponse(t *testing.T) {
	message, err := parseMessage(buildResponse(t))
	if err != nil {
		t.Fatalf("parsing: %v", err)
	}

	if !message.Authoritative {
		t.Error("the authoritative flag was lost")
	}
	if message.Rcode != RcodeSuccess {
		t.Errorf("unexpected rcode %d", message.Rcode)
	}
	if len(message.Answers) != 1 {
		t.Fatalf("expected one answer, got %d", len(message.Answers))
	}

	// The owner name arrived as a compression pointer and has to resolve.
	if message.Answers[0].Name != "example.org." {
		t.Errorf("compression pointer was not followed: %q", message.Answers[0].Name)
	}

	soa, err := message.Answers[0].SOA()
	if err != nil {
		t.Fatalf("decoding SOA: %v", err)
	}
	if soa.Serial != 2026091201 {
		t.Errorf("expected serial 2026091201, got %d", soa.Serial)
	}
	if soa.PrimaryNS != "ns1.example.org." {
		t.Errorf("unexpected primary %q", soa.PrimaryNS)
	}
}

func TestQueryRoundTripsTheName(t *testing.T) {
	query, err := buildQuery(0xabcd, "Example.ORG.", TypeSOA, false)
	if err != nil {
		t.Fatal(err)
	}

	name, next, err := decodeName(query, 12)
	if err != nil {
		t.Fatal(err)
	}
	if name != "example.org." {
		t.Errorf("name was not normalised: %q", name)
	}
	if binary.BigEndian.Uint16(query[next:]) != TypeSOA {
		t.Error("query type was not encoded correctly")
	}
	if query[2]&0x01 != 0 {
		t.Error("recursion should be off when querying an authoritative server")
	}
}

// A pointer loop must terminate rather than hang the prober.
func TestDecodeNameRefusesPointerLoops(t *testing.T) {
	raw := make([]byte, 14)
	binary.BigEndian.PutUint16(raw[12:], 0xc00c) // points at itself

	if _, _, err := decodeName(raw, 12); err == nil {
		t.Fatal("a self-referencing pointer should be rejected")
	}
}

func TestDecodeNameRejectsTruncatedInput(t *testing.T) {
	if _, _, err := decodeName([]byte{5, 'a', 'b'}, 0); err == nil {
		t.Fatal("a label longer than the buffer should be rejected")
	}
}

func TestParseMessageRejectsShortInput(t *testing.T) {
	if _, err := parseMessage([]byte{1, 2, 3}); err != ErrMalformed {
		t.Fatalf("expected ErrMalformed, got %v", err)
	}
}

func TestDSDecoding(t *testing.T) {
	record := RR{
		Type: TypeDS,
		Data: append([]byte{0x30, 0x39, 13, 2}, 0xde, 0xad, 0xbe, 0xef),
	}

	ds, err := record.DS()
	if err != nil {
		t.Fatal(err)
	}
	if ds.KeyTag != 12345 || ds.Algorithm != 13 || ds.DigestType != 2 {
		t.Fatalf("unexpected DS fields: %+v", ds)
	}
	if ds.Digest != "deadbeef" {
		t.Errorf("digest should be lower-case hex, got %q", ds.Digest)
	}
	if ds.String() != "12345 13 2 deadbeef" {
		t.Errorf("unexpected registrar form: %q", ds.String())
	}
}

func TestWithDefaultPort(t *testing.T) {
	cases := map[string]string{
		"192.0.2.100":      "192.0.2.100:53",
		"192.0.2.100:5353": "192.0.2.100:5353",
		"2001:db8::1":      "[2001:db8::1]:53",
	}
	for input, want := range cases {
		if got := withDefaultPort(input, "53"); got != want {
			t.Errorf("withDefaultPort(%q) = %q, want %q", input, got, want)
		}
	}
}
