package probe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// Client sends queries. Zero value is usable.
type Client struct {
	// Timeout per query. Kept short: a probe that hangs is a probe that
	// delays every other check behind it.
	Timeout time.Duration
}

func (c *Client) timeout() time.Duration {
	if c.Timeout <= 0 {
		return 3 * time.Second
	}
	return c.Timeout
}

// Query sends one question to one server.
//
// UDP first, then TCP if the answer comes back truncated - which is normal for
// DNSKEY and for zones with many NS records.
func (c *Client) Query(ctx context.Context, server, name string, qtype uint16, recursion bool) (*Message, error) {
	id, err := randomID()
	if err != nil {
		return nil, err
	}

	request, err := buildQuery(id, name, qtype, recursion)
	if err != nil {
		return nil, err
	}

	server = withDefaultPort(server, "53")

	message, err := c.queryUDP(ctx, server, request, id)
	if err != nil {
		return nil, err
	}
	if !message.Truncated {
		return message, nil
	}
	return c.queryTCP(ctx, server, request, id)
}

// QueryOverTCP asks the same question over TCP only.
//
// Query uses TCP only as a fallback for truncated answers. A reachability
// check, however, wants to know whether TCP works on its own: zone transfer
// runs exclusively over it, and a server with UDP only shows up there.
func (c *Client) QueryOverTCP(ctx context.Context, server, name string, qtype uint16) (*Message, error) {
	id, err := randomID()
	if err != nil {
		return nil, err
	}

	request, err := buildQuery(id, name, qtype, false)
	if err != nil {
		return nil, err
	}

	return c.queryTCP(ctx, withDefaultPort(server, "53"), request, id)
}

func (c *Client) queryUDP(ctx context.Context, server string, request []byte, id uint16) (*Message, error) {
	dialer := net.Dialer{Timeout: c.timeout()}
	conn, err := dialer.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, fmt.Errorf("dns: connecting to %s: %w", server, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(c.timeout()))

	if _, err := conn.Write(request); err != nil {
		return nil, fmt.Errorf("dns: sending query: %w", err)
	}

	// 4096 covers an EDNS-sized answer; anything larger arrives truncated and
	// is retried over TCP.
	buffer := make([]byte, 4096)
	n, err := conn.Read(buffer)
	if err != nil {
		return nil, fmt.Errorf("dns: no answer from %s: %w", server, err)
	}

	message, err := parseMessage(buffer[:n])
	if err != nil {
		return nil, err
	}
	if message.ID != id {
		// A mismatched id means the answer belongs to a different question -
		// either a stale packet or someone else's.
		return nil, errors.New("dns: answer does not match the query")
	}
	return message, nil
}

func (c *Client) queryTCP(ctx context.Context, server string, request []byte, id uint16) (*Message, error) {
	dialer := net.Dialer{Timeout: c.timeout()}
	conn, err := dialer.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, fmt.Errorf("dns: connecting to %s over tcp: %w", server, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(c.timeout()))

	// Over TCP every message is prefixed with its length.
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(request)))
	framed = append(framed, request...)
	if _, err := conn.Write(framed); err != nil {
		return nil, fmt.Errorf("dns: sending query over tcp: %w", err)
	}

	var header [2]byte
	if _, err := readFull(conn, header[:]); err != nil {
		return nil, fmt.Errorf("dns: reading length prefix: %w", err)
	}

	size := int(binary.BigEndian.Uint16(header[:]))
	if size == 0 || size > 65535 {
		return nil, ErrMalformed
	}

	payload := make([]byte, size)
	if _, err := readFull(conn, payload); err != nil {
		return nil, fmt.Errorf("dns: reading answer: %w", err)
	}

	message, err := parseMessage(payload)
	if err != nil {
		return nil, err
	}
	if message.ID != id {
		return nil, errors.New("dns: answer does not match the query")
	}
	return message, nil
}

func readFull(conn net.Conn, buffer []byte) (int, error) {
	read := 0
	for read < len(buffer) {
		n, err := conn.Read(buffer[read:])
		if err != nil {
			return read, err
		}
		read += n
	}
	return read, nil
}

// SOAResult is what a zone check returns.
type SOAResult struct {
	Serial        uint32 `json:"serial"`
	PrimaryNS     string `json:"primary_ns"`
	Authoritative bool   `json:"authoritative"`
	Rcode         string `json:"rcode"`
}

// SOAAt asks one server directly for a zone's SOA.
//
// The authoritative flag is the interesting part: a server that answers
// without it does not consider itself responsible for the zone, however
// happily its API reports the zone as present.
func (c *Client) SOAAt(ctx context.Context, server, zone string) (*SOAResult, error) {
	message, err := c.Query(ctx, server, zone, TypeSOA, false)
	if err != nil {
		return nil, err
	}

	result := &SOAResult{
		Authoritative: message.Authoritative,
		Rcode:         RcodeName(message.Rcode),
	}
	if message.Rcode != RcodeSuccess {
		return result, nil
	}

	for _, record := range message.Answers {
		if record.Type != TypeSOA {
			continue
		}
		soa, err := record.SOA()
		if err != nil {
			return nil, err
		}
		result.Serial = soa.Serial
		result.PrimaryNS = soa.PrimaryNS
		return result, nil
	}

	return result, nil
}

// DSAt asks a resolver for the DS records the parent zone publishes.
//
// A published DS is what makes a signed zone actually validate; without it the
// zone is signed but the chain of trust stops at the parent.
func (c *Client) DSAt(ctx context.Context, resolver, zone string) ([]DS, string, error) {
	message, err := c.Query(ctx, resolver, zone, TypeDS, true)
	if err != nil {
		return nil, "", err
	}

	var result []DS
	for _, record := range message.Answers {
		if record.Type != TypeDS {
			continue
		}
		ds, err := record.DS()
		if err != nil {
			continue
		}
		result = append(result, *ds)
	}
	return result, RcodeName(message.Rcode), nil
}

// NSAt asks a resolver which name servers are delegated for a zone. This is
// the public view - what the parent zone actually hands out.
func (c *Client) NSAt(ctx context.Context, resolver, zone string) ([]string, error) {
	message, err := c.Query(ctx, resolver, zone, TypeNS, true)
	if err != nil {
		return nil, err
	}

	var servers []string
	for _, record := range append(message.Answers, message.Authority...) {
		if record.Type != TypeNS {
			continue
		}
		if name, err := record.NS(); err == nil {
			servers = append(servers, name)
		}
	}
	return servers, nil
}

func randomID() (uint16, error) {
	var raw [2]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return 0, fmt.Errorf("dns: no entropy available: %w", err)
	}
	return binary.BigEndian.Uint16(raw[:]), nil
}

// withDefaultPort accepts plain addresses as well as host:port, and handles
// bare IPv6 addresses.
func withDefaultPort(address, port string) string {
	if _, _, err := net.SplitHostPort(address); err == nil {
		return address
	}
	if ip := net.ParseIP(address); ip != nil && ip.To4() == nil {
		return "[" + address + "]:" + port
	}
	return address + ":" + port
}
