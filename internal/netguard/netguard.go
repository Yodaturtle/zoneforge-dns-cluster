// Package netguard decides which addresses an outbound request may reach.
//
// Addresses of webhooks, connected instances and identity providers are
// entered by administrators. Left unchecked, such a request could be pointed
// at services that are only reachable from the machine Zoneforge runs on.
//
// Three rules apply to every connection, to the address actually dialled and
// therefore again after a redirect or a changed DNS answer:
//
//   - The own machine, link-local addresses and unspecified addresses are
//     never contacted.
//   - Private networks are contacted only when the host or the address is on
//     the list of allowed targets.
//   - Everything else is public and allowed.
package netguard

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"zoneforge/internal/i18n"
)

// ErrBlocked reports a target that is never contacted: the own machine, a
// link-local or an unspecified address.
var ErrBlocked = i18n.NewError("network.error.blocked_target")

// ErrPrivate reports a target in a private network that is not on the list
// of allowed targets.
var ErrPrivate = i18n.NewError("network.error.private_target")

// private are the networks that need an entry in the list of allowed targets.
var private = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
}

type policy struct {
	hosts    map[string]bool
	prefixes []netip.Prefix
	entries  []string
}

// Guard holds the list of allowed private targets.
type Guard struct {
	policy   atomic.Pointer[policy]
	loopback atomic.Bool
	// proxies holds the addresses of proxies the environment names. They
	// are set by the operator and dialled as they are.
	proxies sync.Map
}

// Default is the guard every outbound client of the application uses.
var Default = New()

// New returns a guard that allows no private target.
func New() *Guard {
	g := &Guard{}
	g.policy.Store(&policy{hosts: map[string]bool{}})
	return g
}

// Normalize checks a list of allowed targets and returns it in its stored
// form: lower-case host names, addresses and networks, sorted and without
// duplicates. An entry is a host name, an IP address or a network in CIDR
// notation.
func Normalize(entries []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, raw := range entries {
		entry := strings.ToLower(strings.TrimSpace(raw))
		if entry == "" {
			continue
		}
		switch {
		case strings.Contains(entry, "/"):
			prefix, err := netip.ParsePrefix(entry)
			if err != nil {
				return nil, &EntryError{Entry: strings.TrimSpace(raw)}
			}
			entry = prefix.Masked().String()
		case isAddress(entry):
			addr, _ := netip.ParseAddr(entry)
			entry = addr.Unmap().String()
		default:
			entry = strings.TrimSuffix(entry, ".")
			if !validHost(entry) {
				return nil, &EntryError{Entry: strings.TrimSpace(raw)}
			}
		}
		if !seen[entry] {
			seen[entry] = true
			out = append(out, entry)
		}
	}
	sort.Strings(out)
	return out, nil
}

// EntryError reports an entry that is neither a host name nor an address nor
// a network.
type EntryError struct {
	Entry string
}

func (e *EntryError) Error() string {
	return fmt.Sprintf("%q is not a host name, address or network", e.Entry)
}

// IsPrivate reports whether ip lies in one of the private networks.
func IsPrivate(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range private {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func isAddress(value string) bool {
	_, err := netip.ParseAddr(value)
	return err == nil
}

func validHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

// SetAllowed replaces the list of allowed private targets.
func (g *Guard) SetAllowed(entries []string) error {
	normalized, err := Normalize(entries)
	if err != nil {
		return err
	}
	next := &policy{hosts: map[string]bool{}, entries: normalized}
	for _, entry := range normalized {
		switch {
		case strings.Contains(entry, "/"):
			next.prefixes = append(next.prefixes, netip.MustParsePrefix(entry))
		case isAddress(entry):
			addr := netip.MustParseAddr(entry)
			next.prefixes = append(next.prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		default:
			next.hosts[entry] = true
		}
	}
	g.policy.Store(next)
	return nil
}

// Allowed returns the list of allowed private targets.
func (g *Guard) Allowed() []string {
	return append([]string{}, g.policy.Load().entries...)
}

// SetLoopback lifts the ban on the own machine. It exists for tests and for
// the development build, which run every service on one machine; a released
// build never calls it.
func (g *Guard) SetLoopback(allowed bool) { g.loopback.Store(allowed) }

// LoopbackAllowed reports whether the own machine may be contacted.
func (g *Guard) LoopbackAllowed() bool { return g.loopback.Load() }

// Check reports whether ip may be contacted on behalf of host.
func (g *Guard) Check(host string, ip net.IP) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("%w: %s", ErrBlocked, host)
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		if g.loopback.Load() {
			return nil
		}
		return fmt.Errorf("%w: %s", ErrBlocked, host)
	}
	if addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return fmt.Errorf("%w: %s", ErrBlocked, host)
	}
	isPrivate := false
	for _, prefix := range private {
		if prefix.Contains(addr) {
			isPrivate = true
			break
		}
	}
	if !isPrivate {
		return nil
	}
	current := g.policy.Load()
	if current.hosts[strings.TrimSuffix(strings.ToLower(host), ".")] {
		return nil
	}
	for _, prefix := range current.prefixes {
		if prefix.Contains(addr) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrPrivate, host)
}

// DialContext returns a dial function that resolves the host itself, checks
// every address and connects only to an address that passed. The check thus
// applies to the address actually used, for every single connection.
func (g *Guard) DialContext(dialer *net.Dialer) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if _, proxy := g.proxies.Load(address); proxy {
			return dialer.DialContext(ctx, network, address)
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		var ips []net.IP
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else {
			resolved, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, entry := range resolved {
				ips = append(ips, entry.IP)
			}
		}
		var lastErr error
		for _, ip := range ips {
			if err := g.Check(host, ip); err != nil {
				lastErr = err
				continue
			}
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("no address found for %s", host)
		}
		return nil, lastErr
	}
}

// CheckHost resolves host and reports the first reason why none of its
// addresses may be contacted. It serves messages at the time an address is
// entered; the binding check happens again at every connection.
func (g *Guard) CheckHost(ctx context.Context, host string) error {
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		resolved, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			// An unresolvable name is not this package's finding.
			return nil
		}
		for _, entry := range resolved {
			ips = append(ips, entry.IP)
		}
	}
	var first error
	for _, ip := range ips {
		err := g.Check(host, ip)
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	return first
}

// Proxy is a proxy function for an http.Transport that also uses DialContext
// of this guard. A request leaves through the proxy the environment names.
// The proxy then resolves the target, so the target is checked here as far as
// its name can be resolved from this machine.
func (g *Guard) Proxy(request *http.Request) (*url.URL, error) {
	proxy, err := http.ProxyFromEnvironment(request)
	if err != nil || proxy == nil {
		return proxy, err
	}
	if err := g.CheckHost(request.Context(), request.URL.Hostname()); err != nil {
		return nil, err
	}
	port := proxy.Port()
	if port == "" {
		port = "80"
		if proxy.Scheme == "https" {
			port = "443"
		}
	}
	g.proxies.Store(net.JoinHostPort(proxy.Hostname(), port), true)
	return proxy, nil
}
