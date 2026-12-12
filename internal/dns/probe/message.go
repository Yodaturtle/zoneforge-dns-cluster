// Package probe asks name servers directly over the DNS protocol instead of
// through the PowerDNS API.
//
// This matters: the API answers what PowerDNS believes it has in its database.
// Only a real query on port 53 proves that the server actually answers for a
// zone. The two can differ - a stopped daemon, a firewall, a listener bound to
// the wrong address - and exactly those cases are the ones worth catching.
//
// The wire format is implemented here rather than pulled in as a dependency:
// Zoneforge needs a handful of query types, not a full DNS library.
package probe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Record types used by Zoneforge.
const (
	TypeA      uint16 = 1
	TypeNS     uint16 = 2
	TypeSOA    uint16 = 6
	TypeAAAA   uint16 = 28
	TypeDS     uint16 = 43
	TypeDNSKEY uint16 = 48
)

const classIN uint16 = 1

var (
	ErrTruncated   = errors.New("dns: message is truncated")
	ErrMalformed   = errors.New("dns: malformed message")
	ErrNameTooLong = errors.New("dns: name is too long to encode")
)

// Response codes worth naming.
const (
	RcodeSuccess  = 0
	RcodeFormErr  = 1
	RcodeServFail = 2
	RcodeNXDomain = 3
	RcodeRefused  = 5
)

func RcodeName(code int) string {
	switch code {
	case RcodeSuccess:
		return "NOERROR"
	case RcodeFormErr:
		return "FORMERR"
	case RcodeServFail:
		return "SERVFAIL"
	case RcodeNXDomain:
		return "NXDOMAIN"
	case RcodeRefused:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", code)
	}
}

// Message is a decoded DNS response, reduced to what Zoneforge uses.
type Message struct {
	ID            uint16
	Authoritative bool
	Truncated     bool
	Rcode         int
	Answers       []RR
	Authority     []RR
}

// RR is one resource record. Data stays in wire form; the typed accessors
// below decode what is needed.
type RR struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	Data  []byte
	// message and offset are kept so names inside the record data can follow
	// compression pointers back into the full message.
	message []byte
	offset  int
}

// SOA carries the fields Zoneforge compares.
type SOA struct {
	PrimaryNS string
	Mailbox   string
	Serial    uint32
	Refresh   uint32
	Retry     uint32
	Expire    uint32
	Minimum   uint32
}

// DS is a delegation signer record as published by the parent zone.
type DS struct {
	KeyTag     uint16
	Algorithm  uint8
	DigestType uint8
	Digest     string
}

// String renders the DS in the form registrars expect.
func (d DS) String() string {
	return fmt.Sprintf("%d %d %d %s", d.KeyTag, d.Algorithm, d.DigestType, d.Digest)
}

// buildQuery assembles a query message. recursion should be off when asking an
// authoritative server directly and on when asking a resolver.
func buildQuery(id uint16, name string, qtype uint16, recursion bool) ([]byte, error) {
	encoded, err := encodeName(name)
	if err != nil {
		return nil, err
	}

	message := make([]byte, 12, 12+len(encoded)+4)
	binary.BigEndian.PutUint16(message[0:], id)
	if recursion {
		message[2] = 0x01 // RD
	}
	binary.BigEndian.PutUint16(message[4:], 1) // one question

	message = append(message, encoded...)
	message = binary.BigEndian.AppendUint16(message, qtype)
	message = binary.BigEndian.AppendUint16(message, classIN)
	return message, nil
}

func encodeName(name string) ([]byte, error) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if name == "" {
		return []byte{0}, nil
	}

	var out []byte
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("dns: invalid label %q", label)
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)

	if len(out) > 255 {
		return nil, ErrNameTooLong
	}
	return out, nil
}

func parseMessage(raw []byte) (*Message, error) {
	if len(raw) < 12 {
		return nil, ErrMalformed
	}

	message := &Message{
		ID:            binary.BigEndian.Uint16(raw[0:]),
		Authoritative: raw[2]&0x04 != 0,
		Truncated:     raw[2]&0x02 != 0,
		Rcode:         int(raw[3] & 0x0f),
	}

	questions := int(binary.BigEndian.Uint16(raw[4:]))
	answers := int(binary.BigEndian.Uint16(raw[6:]))
	authority := int(binary.BigEndian.Uint16(raw[8:]))

	offset := 12
	for i := 0; i < questions; i++ {
		_, next, err := decodeName(raw, offset)
		if err != nil {
			return nil, err
		}
		offset = next + 4 // qtype and qclass
		if offset > len(raw) {
			return nil, ErrMalformed
		}
	}

	var err error
	message.Answers, offset, err = parseRecords(raw, offset, answers)
	if err != nil {
		return nil, err
	}
	message.Authority, _, err = parseRecords(raw, offset, authority)
	if err != nil {
		return nil, err
	}

	return message, nil
}

func parseRecords(raw []byte, offset, count int) ([]RR, int, error) {
	var records []RR

	for i := 0; i < count; i++ {
		name, next, err := decodeName(raw, offset)
		if err != nil {
			return nil, 0, err
		}
		offset = next

		if offset+10 > len(raw) {
			return nil, 0, ErrMalformed
		}

		record := RR{
			Name:    name,
			Type:    binary.BigEndian.Uint16(raw[offset:]),
			Class:   binary.BigEndian.Uint16(raw[offset+2:]),
			TTL:     binary.BigEndian.Uint32(raw[offset+4:]),
			message: raw,
		}
		length := int(binary.BigEndian.Uint16(raw[offset+8:]))
		offset += 10

		if offset+length > len(raw) {
			return nil, 0, ErrMalformed
		}
		record.Data = raw[offset : offset+length]
		record.offset = offset
		offset += length

		records = append(records, record)
	}
	return records, offset, nil
}

// decodeName reads a name, following compression pointers. The pointer budget
// stops a crafted message from sending the parser in circles.
func decodeName(raw []byte, offset int) (string, int, error) {
	var labels []string
	jumps := 0
	next := -1

	for {
		if offset >= len(raw) {
			return "", 0, ErrMalformed
		}

		length := int(raw[offset])

		switch {
		case length == 0:
			offset++
			if next < 0 {
				next = offset
			}
			if len(labels) == 0 {
				return ".", next, nil
			}
			return strings.Join(labels, ".") + ".", next, nil

		case length&0xc0 == 0xc0:
			if offset+1 >= len(raw) {
				return "", 0, ErrMalformed
			}
			pointer := int(binary.BigEndian.Uint16(raw[offset:]) & 0x3fff)
			if next < 0 {
				next = offset + 2
			}
			jumps++
			if jumps > 16 || pointer >= len(raw) {
				return "", 0, ErrMalformed
			}
			offset = pointer

		case length > 63:
			return "", 0, ErrMalformed

		default:
			offset++
			if offset+length > len(raw) {
				return "", 0, ErrMalformed
			}
			labels = append(labels, strings.ToLower(string(raw[offset:offset+length])))
			offset += length
		}
	}
}

// SOA decodes a SOA record.
func (r RR) SOA() (*SOA, error) {
	if r.Type != TypeSOA {
		return nil, fmt.Errorf("dns: record is not a SOA")
	}

	// Names inside the record may use compression pointers into the rest of
	// the message, so decoding starts from the recorded offset.
	primary, next, err := decodeName(r.message, r.offset)
	if err != nil {
		return nil, err
	}
	mailbox, next, err := decodeName(r.message, next)
	if err != nil {
		return nil, err
	}
	if next+20 > len(r.message) {
		return nil, ErrMalformed
	}

	return &SOA{
		PrimaryNS: primary,
		Mailbox:   mailbox,
		Serial:    binary.BigEndian.Uint32(r.message[next:]),
		Refresh:   binary.BigEndian.Uint32(r.message[next+4:]),
		Retry:     binary.BigEndian.Uint32(r.message[next+8:]),
		Expire:    binary.BigEndian.Uint32(r.message[next+12:]),
		Minimum:   binary.BigEndian.Uint32(r.message[next+16:]),
	}, nil
}

// DS decodes a delegation signer record.
func (r RR) DS() (*DS, error) {
	if r.Type != TypeDS || len(r.Data) < 4 {
		return nil, fmt.Errorf("dns: record is not a usable DS")
	}

	digest := make([]byte, 0, (len(r.Data)-4)*2)
	const hexDigits = "0123456789abcdef"
	for _, b := range r.Data[4:] {
		digest = append(digest, hexDigits[b>>4], hexDigits[b&0x0f])
	}

	return &DS{
		KeyTag:     binary.BigEndian.Uint16(r.Data),
		Algorithm:  r.Data[2],
		DigestType: r.Data[3],
		Digest:     string(digest),
	}, nil
}

// NS decodes a name server record.
func (r RR) NS() (string, error) {
	if r.Type != TypeNS {
		return "", fmt.Errorf("dns: record is not an NS")
	}
	name, _, err := decodeName(r.message, r.offset)
	return name, err
}
