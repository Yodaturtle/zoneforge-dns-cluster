package nodes

// Reachability over port 53, separated by address family and protocol.
//
// Checking only the HTTP API is not enough: a node can look perfect there and
// still answer no DNS query at all - for example when the /udp suffix is
// missing from a Compose port mapping and Docker publishes TCP only.
//
// The API says nothing about that. It runs on another port, often on another
// path, sometimes through a proxy. Only a real query shows what a foreign
// resolver gets.

import (
	"context"
	"net"
	"strings"
	"time"

	"zoneforge/internal/dns/probe"
	"zoneforge/internal/i18n"
)

// Reachability is the result of a reachability check.
type Reachability struct {
	// Address is the checked address.
	Address string `json:"address"`
	// Family is "ipv4" or "ipv6".
	Family string `json:"family"`

	UDP        bool   `json:"udp"`
	TCP        bool   `json:"tcp"`
	UDPMessage string `json:"udp_message"`
	TCPMessage string `json:"tcp_message"`

	// LatencyMS is the response time of the UDP query, if it succeeded.
	LatencyMS int64 `json:"latency_ms"`
}

// OK is true when both protocols answer.
//
// Both, not one: DNS needs UDP for the normal case and TCP for large answers
// and zone transfer. A name server with only one of them is half broken, in a
// way that only shows under load.
func (r Reachability) OK() bool { return r.UDP && r.TCP }

// Summary describes the result in one sentence.
func (r Reachability) Summary(ctx context.Context) string {
	switch {
	case r.UDP && r.TCP:
		return i18n.TC(ctx, "nodes.reachability.both", i18n.P{"address": r.Address, "latency": r.LatencyMS})
	case r.TCP:
		return i18n.TC(ctx, "nodes.reachability.tcp_only", i18n.P{"address": r.Address})
	case r.UDP:
		return i18n.TC(ctx, "nodes.reachability.udp_only", i18n.P{"address": r.Address})
	default:
		return i18n.TC(ctx, "nodes.reachability.none", i18n.P{"address": r.Address})
	}
}

// CheckReachability asks a node over port 53 for a zone.
//
// All addresses the node knows are checked: the transfer address and, if
// set, the fixed dial address. A name in the API URL is resolved as well, so
// IPv6 is covered too.
func (s *Store) CheckReachability(ctx context.Context, node *Node, zone string) []Reachability {
	addresses := s.reachabilityTargets(ctx, node)
	if len(addresses) == 0 {
		return nil
	}

	client := &probe.Client{Timeout: 3 * time.Second}
	results := make([]Reachability, 0, len(addresses))

	for _, address := range addresses {
		result := Reachability{Address: address, Family: family(address)}

		started := time.Now()
		if _, err := client.SOAAt(ctx, joinPort(address), zone); err == nil {
			result.UDP = true
			result.LatencyMS = time.Since(started).Milliseconds()
		} else {
			result.UDPMessage = err.Error()
		}

		// The same question over TCP. A server answering only one of the two
		// is the most common mistake when publishing ports.
		if _, err := client.QueryOverTCP(ctx, joinPort(address), zone, probe.TypeSOA); err == nil {
			result.TCP = true
		} else {
			result.TCPMessage = err.Error()
		}

		results = append(results, result)
	}

	return results
}

// reachabilityTargets collects the addresses under which this node should be
// reachable for other name servers.
func (s *Store) reachabilityTargets(ctx context.Context, node *Node) []string {
	seen := map[string]bool{}
	var targets []string

	add := func(candidate string) {
		trimmed := strings.TrimSpace(candidate)
		if trimmed == "" || seen[trimmed] {
			return
		}
		if net.ParseIP(trimmed) == nil {
			return
		}
		seen[trimmed] = true
		targets = append(targets, trimmed)
	}

	add(node.TransferAddress)
	add(node.DialAddress)

	// A name in the API URL is resolved, so the IPv6 address nobody mentions
	// is checked too.
	if host := hostOf(node.APIURL); host != "" && net.ParseIP(host) == nil {
		resolver := net.Resolver{}
		if addrs, err := resolver.LookupHost(ctx, host); err == nil {
			for _, address := range addrs {
				add(address)
			}
		}
	}

	return targets
}

func family(address string) string {
	ip := net.ParseIP(address)
	switch {
	case ip == nil:
		return ""
	case ip.To4() != nil:
		return "ipv4"
	default:
		return "ipv6"
	}
}

// joinPort appends the DNS port and brackets IPv6 correctly.
func joinPort(address string) string {
	return net.JoinHostPort(address, "53")
}

// hostOf reads the host name from a URL without parsing it completely.
func hostOf(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}

	if index := strings.Index(trimmed, "://"); index >= 0 {
		trimmed = trimmed[index+3:]
	}
	if index := strings.IndexAny(trimmed, "/?#"); index >= 0 {
		trimmed = trimmed[:index]
	}

	host, _, err := net.SplitHostPort(trimmed)
	if err != nil {
		return strings.Trim(trimmed, "[]")
	}
	return host
}
