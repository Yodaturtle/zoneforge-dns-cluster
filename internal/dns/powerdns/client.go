// Package powerdns is the only place in Zoneforge that speaks HTTP to a
// PowerDNS node.
//
// Version quirks, error handling and the master/primary vocabulary are dealt
// with here once; every call to a node goes through this adapter.
package powerdns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/i18n"
)

var (
	ErrUnauthorized = errors.New("powerdns rejected the API key")
	ErrNotFound     = errors.New("not found on this node")
	ErrValidation   = errors.New("powerdns rejected the request")
	ErrUnreachable  = errors.New("node is not reachable")
)

// APIError carries what the node said, so the interface can show it verbatim.
type APIError struct {
	StatusCode int
	Message    string
	kind       error
}

func (e *APIError) Error() string {
	return fmt.Sprintf("powerdns: %s (http %d)", e.Message, e.StatusCode)
}

func (e *APIError) Unwrap() error { return e.kind }

// Client talks to one node.
type Client struct {
	baseURL  string
	serverID string
	apiKey   string
	http     *http.Client
}

// Options configure a client.
type Options struct {
	// BaseURL is the API root without the /api/v1 suffix.
	BaseURL string
	// ServerID is what PowerDNS calls this instance in its paths, normally
	// "localhost".
	ServerID string
	APIKey   string
	// VerifyTLS should stay on. It exists because a node may legitimately use
	// a private certificate on a management network.
	VerifyTLS bool
	Timeout   time.Duration
	// AllowLoopback lifts the loopback ban. Only for tests and for running a
	// PowerDNS instance on the same host during development.
	AllowLoopback bool

	// DialAddress bypasses name resolution: when set, the client connects
	// there directly and still sends the host name from the URL. Nothing
	// changes for a proxy that routes by host name - a lot changes for
	// reachability.
	DialAddress string

	// CACertificate is a PEM certificate this client trusts in addition to
	// the system roots.
	//
	// Meant for a proxy with a self-signed certificate. Better than disabling
	// VerifyTLS: without verification the client accepts any certificate,
	// including that of a third party in between. With this one it accepts
	// exactly one.
	CACertificate string
}

// ErrCertificateNotPEM reports a stored certificate that cannot be read.
var ErrCertificateNotPEM = i18n.NewError("nodes.error.ca_not_pem")

// New builds a client. The URL is validated here rather than at call time, so
// a misconfigured node fails when it is saved, not when a zone is edited.
func New(opts Options) (*Client, error) {
	parsed, err := url.Parse(strings.TrimSpace(opts.BaseURL))
	if err != nil {
		return nil, fmt.Errorf("invalid API URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("API URL must use http or https, got %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, errors.New("API URL has no host")
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	serverID := strings.TrimSpace(opts.ServerID)
	if serverID == "" {
		serverID = "localhost"
	}

	httpClient, err := newHTTPClient(opts.VerifyTLS, opts.AllowLoopback, timeout,
		strings.TrimSpace(opts.DialAddress), strings.TrimSpace(opts.CACertificate))
	if err != nil {
		return nil, err
	}

	return &Client{
		baseURL:  strings.TrimRight(parsed.String(), "/"),
		serverID: serverID,
		apiKey:   opts.APIKey,
		http:     httpClient,
	}, nil
}

func newHTTPClient(verifyTLS, allowLoopback bool, timeout time.Duration,
	dialAddress, caCertificate string) (*http.Client, error) {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
		// Reject addresses a node endpoint has no business pointing at.
		// Private ranges stay allowed: the management network is private by
		// design, so blocking RFC1918 wholesale would break normal operation.
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil {
				return fmt.Errorf("cannot resolve %q to an IP address", host)
			}
			switch {
			case ip.IsLoopback():
				if allowLoopback {
					return nil
				}
				return errors.New("refusing to connect to a loopback address")
			case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
				// Covers the cloud metadata endpoint at 169.254.169.254.
				return errors.New("refusing to connect to a link-local address")
			case ip.IsUnspecified(), ip.IsMulticast():
				return errors.New("refusing to connect to a non-unicast address")
			}
			return nil
		},
	}

	dial := dialer.DialContext

	if dialAddress != "" {
		// The host name from the URL is kept - it stays in the Host header and
		// in the TLS handshake. Only the address actually dialled comes from
		// here instead of DNS.
		dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(dialAddress, port))
		}
	}

	transport := &http.Transport{
		DialContext:         dial,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	switch {
	case caCertificate != "":
		// A stored certificate takes precedence over disabled verification:
		// exactly one is accepted instead of any.
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(caCertificate)) {
			return nil, ErrCertificateNotPEM
		}
		transport.TLSClientConfig = &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		}

	case !verifyTLS:
		transport.TLSClientConfig = insecureTLS()
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		// Redirects are not part of the PowerDNS API. Following one would be
		// a way to walk an attacker-chosen URL past the checks above.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// --- API types ------------------------------------------------------------

// Server is what /servers/{id} reports.
type Server struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	DaemonType string `json:"daemon_type"`
	Version    string `json:"version"`
	URL        string `json:"url"`
}

// StatisticItem is one scalar value from the PowerDNS statistics endpoint.
// Ring statistics are deliberately excluded by Statistics because they can be
// large and may contain operationally sensitive query data.
type StatisticItem struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// UnmarshalJSON accepts both scalar and structured statistic values. Some
// PowerDNS versions return map/ring-like entries with array or object values
// even when includerings=false. Zoneforge only consumes scalar counters and
// gauges, so structured values are deliberately ignored instead of making the
// complete statistics request fail.
func (s *StatisticItem) UnmarshalJSON(data []byte) error {
	type statisticWire struct {
		Name  string          `json:"name"`
		Type  string          `json:"type"`
		Value json.RawMessage `json:"value"`
	}

	var wire statisticWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}

	s.Name = wire.Name
	s.Type = wire.Type
	s.Value = ""

	raw := bytes.TrimSpace(wire.Value)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil
	}

	if raw[0] == '[' || raw[0] == '{' {
		return nil
	}

	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		s.Value = text
		return nil
	}

	var number json.Number
	if err := json.Unmarshal(raw, &number); err == nil {
		s.Value = number.String()
		return nil
	}

	// Unknown scalar encodings are ignored for forward compatibility.
	return nil
}

// Zone as returned by the zone list. The detail view adds RRsets.
type Zone struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Kind           string   `json:"kind"`
	Serial         uint32   `json:"serial"`
	NotifiedSerial uint32   `json:"notified_serial"`
	EditedSerial   uint32   `json:"edited_serial"`
	Masters        []string `json:"masters"`
	// LastCheck is the time of the last successful SOA query at the primary,
	// as Unix time. Set only for secondary zones; 0 means none ever succeeded.
	LastCheck int64   `json:"last_check"`
	DNSSEC    bool    `json:"dnssec"`
	Account   string  `json:"account"`
	RRsets    []RRset `json:"rrsets,omitempty"`
}

// PrimaryRole translates PowerDNS' kind into the vocabulary the interface
// uses. The API still says Master and Slave; the product does not.
func (z Zone) PrimaryRole() string {
	switch strings.ToLower(z.Kind) {
	case "master", "primary":
		return "primary"
	case "slave", "secondary":
		return "secondary"
	case "native":
		return "native"
	default:
		return strings.ToLower(z.Kind)
	}
}

type RRset struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	TTL        int      `json:"ttl"`
	ChangeType string   `json:"changetype,omitempty"`
	Records    []Record `json:"records"`
	Comments   []any    `json:"comments,omitempty"`
}

type Record struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

// --- Calls ----------------------------------------------------------------

// ServerInfo is the cheapest call that proves both reachability and a working
// API key. Used by the node selftest.
func (c *Client) ServerInfo(ctx context.Context) (*Server, error) {
	var server Server
	if err := c.do(ctx, http.MethodGet, c.path("servers", c.serverID), nil, &server); err != nil {
		return nil, err
	}
	return &server, nil
}

// Statistics returns scalar runtime counters and gauges for this authoritative
// server. Ring values are omitted because Zoneforge only needs robust,
// server-wide operating metrics for the dashboard.
func (c *Client) Statistics(ctx context.Context) ([]StatisticItem, error) {
	var items []StatisticItem
	endpoint := c.path("servers", c.serverID, "statistics") + "?includerings=false"
	if err := c.do(ctx, http.MethodGet, endpoint, nil, &items); err != nil {
		return nil, err
	}
	return items, nil
}

// Zones lists every zone the node knows, without record data.
func (c *Client) Zones(ctx context.Context) ([]Zone, error) {
	var zones []Zone
	if err := c.do(ctx, http.MethodGet, c.path("servers", c.serverID, "zones"), nil, &zones); err != nil {
		return nil, err
	}
	return zones, nil
}

// Zone fetches one zone including its RRsets.
func (c *Client) Zone(ctx context.Context, zoneName string) (*Zone, error) {
	var zone Zone
	path := c.path("servers", c.serverID, "zones", normalize.FQDN(zoneName))
	if err := c.do(ctx, http.MethodGet, path, nil, &zone); err != nil {
		return nil, err
	}
	return &zone, nil
}

// CreateZoneInput describes a new zone.
type CreateZoneInput struct {
	Name string
	// Kind is "Master", "Slave" or "Native" in PowerDNS terms.
	Kind        string
	Nameservers []string
	Masters     []string
	RRsets      []RRset

	// SOAEditAPI defines how PowerDNS advances the SOA serial on changes
	// through the API. Empty means the PowerDNS default.
	//
	// The value matters in operation. Without it the serial stays the same
	// after a record change - and a secondary that sees the same serial
	// fetches nothing. The primary then sends no NOTIFY either, because it
	// sees no change.
	SOAEditAPI string
}

func (c *Client) CreateZone(ctx context.Context, in CreateZoneInput) (*Zone, error) {
	body := map[string]any{
		"name":   normalize.FQDN(in.Name),
		"kind":   in.Kind,
		"rrsets": in.RRsets,
	}
	if len(in.Nameservers) > 0 {
		servers := make([]string, 0, len(in.Nameservers))
		for _, ns := range in.Nameservers {
			servers = append(servers, normalize.FQDN(ns))
		}
		body["nameservers"] = servers
	} else {
		// Must be present and empty, otherwise PowerDNS generates NS records
		// of its own choosing.
		body["nameservers"] = []string{}
	}
	if len(in.Masters) > 0 {
		body["masters"] = in.Masters
	}
	if in.SOAEditAPI != "" {
		body["soa_edit_api"] = in.SOAEditAPI
	}

	var zone Zone
	if err := c.do(ctx, http.MethodPost, c.path("servers", c.serverID, "zones"), body, &zone); err != nil {
		return nil, err
	}
	return &zone, nil
}

func (c *Client) DeleteZone(ctx context.Context, zoneName string) error {
	path := c.path("servers", c.serverID, "zones", normalize.FQDN(zoneName))
	return c.do(ctx, http.MethodDelete, path, nil, nil)
}

// PatchRRsets applies changes. Each RRset needs a ChangeType of REPLACE or
// DELETE; PowerDNS replaces the whole set, never a single record.
func (c *Client) PatchRRsets(ctx context.Context, zoneName string, sets []RRset) error {
	if len(sets) == 0 {
		return nil
	}
	for i := range sets {
		sets[i].Name = normalize.FQDN(sets[i].Name)
		sets[i].Type = normalize.RecordType(sets[i].Type)
		if sets[i].ChangeType == "" {
			sets[i].ChangeType = "REPLACE"
		}
	}

	path := c.path("servers", c.serverID, "zones", normalize.FQDN(zoneName))
	return c.do(ctx, http.MethodPatch, path, map[string]any{"rrsets": sets}, nil)
}

// Notify asks the node to send NOTIFY to its secondaries.
// ConfigSetting is one entry of /servers/{id}/config.
type ConfigSetting struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Config reads the running configuration of the server.
//
// Not everything can be set through the API - allow-axfr-ips and
// allow-notify-from, for example, are configuration values only. They can be
// read, though, which is enough to tell what stands in the way.
func (c *Client) Config(ctx context.Context) (map[string]string, error) {
	var settings []ConfigSetting
	path := c.path("servers", c.serverID, "config")
	if err := c.do(ctx, http.MethodGet, path, nil, &settings); err != nil {
		return nil, err
	}

	values := make(map[string]string, len(settings))
	for _, setting := range settings {
		values[setting.Name] = setting.Value
	}
	return values, nil
}

func (c *Client) Notify(ctx context.Context, zoneName string) error {
	path := c.path("servers", c.serverID, "zones", normalize.FQDN(zoneName), "notify")
	return c.do(ctx, http.MethodPut, path, nil, nil)
}

// Retrieve asks a secondary to pull the zone from its primary now.
func (c *Client) Retrieve(ctx context.Context, zoneName string) error {
	path := c.path("servers", c.serverID, "zones", normalize.FQDN(zoneName), "axfr-retrieve")
	return c.do(ctx, http.MethodPut, path, nil, nil)
}

// --- Plumbing -------------------------------------------------------------

func (c *Client) path(segments ...string) string {
	escaped := make([]string, 0, len(segments))
	for _, s := range segments {
		escaped = append(escaped, url.PathEscape(s))
	}
	return c.baseURL + "/api/v1/" + strings.Join(escaped, "/")
}

// maxResponse caps what a node can make Zoneforge read into memory. A zone
// with a very large number of records still fits comfortably.
const maxResponse = 32 << 20

func (c *Client) do(ctx context.Context, method, fullURL string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encoding request: %w", err)
		}
		reader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, reader)
	if err != nil {
		return fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("X-API-Key", c.apiKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		// The URL can contain a host the operator typed; the API key never
		// appears in it, so passing the error through is safe.
		return fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	payload, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return fmt.Errorf("%w: reading response: %v", ErrUnreachable, err)
	}

	if resp.StatusCode >= 400 {
		return apiError(resp.StatusCode, payload)
	}

	if out == nil || len(bytes.TrimSpace(payload)) == 0 {
		return nil
	}

	if err := json.Unmarshal(payload, out); err != nil {
		return fmt.Errorf("unexpected response from node: %w", err)
	}
	return nil
}

func apiError(status int, payload []byte) error {
	message := strings.TrimSpace(string(payload))

	// PowerDNS reports problems as {"error": "..."}; fall back to the raw body
	// for proxies that answer with HTML.
	var structured struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(payload, &structured); err == nil && structured.Error != "" {
		message = structured.Error
	}
	if len(message) > 500 {
		message = message[:500] + " ..."
	}
	if message == "" {
		message = http.StatusText(status)
	}

	kind := ErrValidation
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		kind = ErrUnauthorized
	case http.StatusNotFound:
		kind = ErrNotFound
	}

	return &APIError{StatusCode: status, Message: message, kind: kind}
}

// SetSOAEditAPI defines for an existing zone how the serial is advanced on
// changes through the API.
//
// Meant for zones created before this setting existed or outside Zoneforge.
func (c *Client) SetSOAEditAPI(ctx context.Context, zoneName, value string) error {
	path := c.path("servers", c.serverID, "zones", normalize.FQDN(zoneName))
	return c.do(ctx, http.MethodPut, path, map[string]any{"soa_edit_api": value}, nil)
}
