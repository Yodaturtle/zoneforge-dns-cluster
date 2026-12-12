// Package nodes owns the PowerDNS servers Zoneforge talks to: their address,
// their credentials and what the last reachability check saw.
//
// The API key is stored encrypted and never leaves this package in clear text
// except towards the adapter that needs it.
package nodes

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
)

var (
	ErrNotFound  = errors.New("node not found")
	ErrNameTaken = errors.New("a node with this name already exists")
	// ErrInactive is returned when something wants to talk to a node that is
	// saved but not switched on.
	ErrInactive = errors.New("node is not active")
)

// Status values a node can be in. Deliberately coarse - a single timeout is
// not a permanent failure, and the interface should not flap.
const (
	StatusUnknown      = "unknown"
	StatusHealthy      = "healthy"
	StatusUnreachable  = "unreachable"
	StatusUnauthorized = "unauthorized"
)

type Node struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	APIURL      string `json:"api_url"`
	ServerID    string `json:"server_id"`
	// TransferAddress is what other name servers use to reach this node for
	// AXFR and NOTIFY. Deliberately separate from the API URL: the API lives
	// on a management network, zone transfer happens between the servers.
	TransferAddress string `json:"transfer_address"`
	// DialAddress reaches the node independently of DNS. Meant for an API
	// behind a proxy that routes by host name: the name stays in the URL and
	// goes to the proxy, the connection itself goes to this address. Breaks
	// the loop when the name lives in a zone this name server holds itself.
	DialAddress string `json:"dial_address"`
	// CACertificate is the certificate Zoneforge trusts for this node. When
	// set, VerifyTLS has no effect: exactly this one is accepted instead of
	// skipping verification entirely.
	CACertificate string `json:"ca_certificate"`
	// ClusterOnly keeps this node out of the selection for standalone zones.
	// Within a cluster it is not restricted - it may also be primary there.
	ClusterOnly bool `json:"cluster_only"`
	// Active says whether Zoneforge talks to this node. Saving a node does
	// not switch it on; that happens separately after a successful check.
	Active        bool           `json:"active"`
	VerifyTLS     bool           `json:"verify_tls"`
	Color         string         `json:"color"`
	Status        string         `json:"status"`
	StatusMessage string         `json:"status_message"`
	PDNSVersion   string         `json:"pdns_version"`
	LastCheckedAt sql.NullString `json:"-"`
	CreatedAt     string         `json:"created_at"`
	UpdatedAt     string         `json:"updated_at"`

	// apiKeyCiphertext never leaves the package. The JSON tag is absent on
	// purpose: a node must not be able to leak its own credential through an
	// API response.
	apiKeyCiphertext string
}

// LastChecked exposes the nullable timestamp in a JSON friendly way.
func (n Node) LastChecked() string {
	if n.LastCheckedAt.Valid {
		return n.LastCheckedAt.String
	}
	return ""
}

type Store struct {
	db      *db.DB
	keyring *crypto.Keyring
	trust   TrustSource

	hostMu        sync.RWMutex
	hostOverrides map[string]string
}

// TrustSource returns certificates Zoneforge trusts for every node.
//
// A function rather than a value, because the set changes at runtime when a
// certificate is added or removed.
type TrustSource func() string

// SetTrustSource sets the source of trusted certificates.
func (s *Store) SetTrustSource(source TrustSource) {
	s.trust = source
}

// SetHostOverrides replaces the instance-wide hostname map used for outbound
// node API connections. A detached copy is stored so callers can safely reuse
// or mutate their map after this call returns.
func (s *Store) SetHostOverrides(overrides map[string]string) {
	copyOfOverrides := make(map[string]string, len(overrides))
	for hostname, address := range overrides {
		copyOfOverrides[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))] = strings.TrimSpace(address)
	}

	s.hostMu.Lock()
	s.hostOverrides = copyOfOverrides
	s.hostMu.Unlock()
}

func NewStore(database *db.DB, keyring *crypto.Keyring) *Store {
	return &Store{db: database, keyring: keyring, hostOverrides: map[string]string{}}
}

// encryptionContext binds a stored key to its node, so a ciphertext copied
// into another row cannot be decrypted.
func encryptionContext(nodeID string) string { return "node:" + nodeID + ":api_key" }

type CreateInput struct {
	Name            string
	Description     string
	APIURL          string
	ServerID        string
	APIKey          string
	VerifyTLS       bool
	Color           string
	TransferAddress string
	DialAddress     string
	CACertificate   string
	ClusterOnly     bool
	// Active switches the node on right away. Callers set it only after a
	// successful check; by default a new node is saved switched off.
	Active bool
}

// validateTransferAddress enforces what PowerDNS accepts.
//
// The "masters" field of a slave zone holds IP addresses only. A name there
// is not resolved but discarded - and the error only shows when the zone
// transfer does not happen.
func validateTransferAddress(ctx context.Context, address string) error {
	trimmed := strings.TrimSpace(address)
	if trimmed == "" {
		// Empty is allowed: a node without a transfer address cannot serve a
		// zone, but that is an operating decision, not an error.
		return nil
	}

	if net.ParseIP(trimmed) == nil {
		return errors.New(i18n.TC(ctx, "nodes.error.transfer_address_not_ip", i18n.P{"value": trimmed}))
	}
	return nil
}

// validateDialAddress applies to the fixed address that bypasses name
// resolution. A name there would only move the resolution elsewhere.
func validateDialAddress(ctx context.Context, address string) error {
	trimmed := strings.TrimSpace(address)
	if trimmed == "" {
		return nil
	}

	if net.ParseIP(trimmed) == nil {
		return errors.New(i18n.TC(ctx, "nodes.error.public_address_not_ip", i18n.P{"value": trimmed}))
	}
	return nil
}

func (s *Store) Create(ctx context.Context, in CreateInput) (*Node, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, errors.New("name must not be empty")
	}
	if strings.TrimSpace(in.APIKey) == "" {
		return nil, errors.New("API key must not be empty")
	}

	apiURL := strings.TrimRight(strings.TrimSpace(in.APIURL), "/")
	serverID := strings.TrimSpace(in.ServerID)
	if serverID == "" {
		serverID = "localhost"
	}

	if err := validateTransferAddress(ctx, in.TransferAddress); err != nil {
		return nil, err
	}
	if err := validateDialAddress(ctx, in.DialAddress); err != nil {
		return nil, err
	}

	// Build a client once here, so an unusable URL is rejected on save rather
	// than on first use.
	if _, err := powerdns.New(powerdns.Options{
		BaseURL:   apiURL,
		ServerID:  serverID,
		APIKey:    in.APIKey,
		VerifyTLS: in.VerifyTLS,
	}); err != nil {
		return nil, err
	}

	node := &Node{
		ID:              ids.New(),
		Name:            name,
		Description:     strings.TrimSpace(in.Description),
		APIURL:          apiURL,
		ServerID:        serverID,
		VerifyTLS:       in.VerifyTLS,
		Color:           strings.TrimSpace(in.Color),
		TransferAddress: strings.TrimSpace(in.TransferAddress),
		DialAddress:     strings.TrimSpace(in.DialAddress),
		CACertificate:   strings.TrimSpace(in.CACertificate),
		ClusterOnly:     in.ClusterOnly,
		Active:          in.Active,
		Status:          StatusUnknown,
		CreatedAt:       db.Now(),
		UpdatedAt:       db.Now(),
	}

	ciphertext, err := s.keyring.Encrypt([]byte(in.APIKey), encryptionContext(node.ID))
	if err != nil {
		return nil, fmt.Errorf("encrypting API key: %w", err)
	}
	node.apiKeyCiphertext = ciphertext

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO nodes (id, name, description, api_url, server_id,
		                   api_key_ciphertext, verify_tls, color, status,
		                   transfer_address, dial_address, ca_certificate,
		                   cluster_only, active, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		node.ID, node.Name, node.Description, node.APIURL, node.ServerID,
		ciphertext, boolToInt(node.VerifyTLS), node.Color, node.Status,
		node.TransferAddress, node.DialAddress, node.CACertificate,
		boolToInt(node.ClusterOnly), boolToInt(node.Active), node.CreatedAt, node.UpdatedAt)
	if err != nil {
		if isUnique(err) {
			return nil, ErrNameTaken
		}
		return nil, fmt.Errorf("creating node: %w", err)
	}

	return node, nil
}

const selectColumns = `id, name, description, api_url, server_id,
	api_key_ciphertext, verify_tls, color, status, status_message,
	pdns_version, transfer_address, dial_address, ca_certificate,
	cluster_only, active, last_checked_at, created_at, updated_at`

func scanNode(row interface{ Scan(...any) error }) (*Node, error) {
	var n Node
	var verifyTLS int
	var clusterOnly, active int
	err := row.Scan(&n.ID, &n.Name, &n.Description, &n.APIURL, &n.ServerID,
		&n.apiKeyCiphertext, &verifyTLS, &n.Color, &n.Status, &n.StatusMessage,
		&n.PDNSVersion, &n.TransferAddress, &n.DialAddress, &n.CACertificate,
		&clusterOnly, &active, &n.LastCheckedAt, &n.CreatedAt, &n.UpdatedAt)
	if err != nil {
		return nil, err
	}
	n.VerifyTLS = verifyTLS != 0
	n.ClusterOnly = clusterOnly != 0
	n.Active = active != 0
	return &n, nil
}

func (s *Store) List(ctx context.Context) ([]*Node, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+selectColumns+" FROM nodes ORDER BY LOWER(name)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*Node
	for rows.Next() {
		node, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, node)
	}
	return result, rows.Err()
}

func (s *Store) ByID(ctx context.Context, id string) (*Node, error) {
	if !ids.Valid(id) {
		return nil, ErrNotFound
	}

	row := s.db.QueryRowContext(ctx, "SELECT "+selectColumns+" FROM nodes WHERE id = ?", id)
	node, err := scanNode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return node, err
}

type UpdateInput struct {
	Name            *string
	Description     *string
	APIURL          *string
	ServerID        *string
	APIKey          *string
	VerifyTLS       *bool
	Color           *string
	TransferAddress *string
	DialAddress     *string
	CACertificate   *string
	ClusterOnly     *bool
}

// Update changes only the fields that were supplied. A nil API key leaves the
// stored credential untouched, which is what lets the interface show a node
// without ever holding its key.
func (s *Store) Update(ctx context.Context, id string, in UpdateInput) (*Node, error) {
	node, err := s.ByID(ctx, id)
	if err != nil {
		return nil, err
	}

	if in.Name != nil {
		if strings.TrimSpace(*in.Name) == "" {
			return nil, errors.New("name must not be empty")
		}
		node.Name = strings.TrimSpace(*in.Name)
	}
	if in.Description != nil {
		node.Description = strings.TrimSpace(*in.Description)
	}
	if in.APIURL != nil {
		node.APIURL = strings.TrimRight(strings.TrimSpace(*in.APIURL), "/")
	}
	if in.ServerID != nil && strings.TrimSpace(*in.ServerID) != "" {
		node.ServerID = strings.TrimSpace(*in.ServerID)
	}
	if in.VerifyTLS != nil {
		node.VerifyTLS = *in.VerifyTLS
	}
	if in.Color != nil {
		node.Color = strings.TrimSpace(*in.Color)
	}
	if in.DialAddress != nil {
		if err := validateDialAddress(ctx, *in.DialAddress); err != nil {
			return nil, err
		}
		node.DialAddress = strings.TrimSpace(*in.DialAddress)
	}
	if in.CACertificate != nil {
		node.CACertificate = strings.TrimSpace(*in.CACertificate)
	}
	if in.ClusterOnly != nil {
		node.ClusterOnly = *in.ClusterOnly
	}
	if in.TransferAddress != nil {
		if err := validateTransferAddress(ctx, *in.TransferAddress); err != nil {
			return nil, err
		}
		node.TransferAddress = strings.TrimSpace(*in.TransferAddress)
	}
	if in.APIKey != nil && strings.TrimSpace(*in.APIKey) != "" {
		ciphertext, err := s.keyring.Encrypt([]byte(*in.APIKey), encryptionContext(node.ID))
		if err != nil {
			return nil, fmt.Errorf("encrypting API key: %w", err)
		}
		node.apiKeyCiphertext = ciphertext
	}

	node.UpdatedAt = db.Now()

	_, err = s.db.ExecContext(ctx, `
		UPDATE nodes SET name = ?, description = ?, api_url = ?, server_id = ?,
		                 api_key_ciphertext = ?, verify_tls = ?, color = ?,
		                 transfer_address = ?, dial_address = ?,
		                 ca_certificate = ?, cluster_only = ?, updated_at = ?
		 WHERE id = ?`,
		node.Name, node.Description, node.APIURL, node.ServerID,
		node.apiKeyCiphertext, boolToInt(node.VerifyTLS), node.Color,
		node.TransferAddress, node.DialAddress, node.CACertificate,
		boolToInt(node.ClusterOnly), node.UpdatedAt, node.ID)
	if err != nil {
		if isUnique(err) {
			return nil, ErrNameTaken
		}
		return nil, err
	}
	return node, nil
}

func (s *Store) Delete(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx, "DELETE FROM nodes WHERE id = ?", id)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// Client builds an adapter for this node, decrypting the key on the way. A
// node that is not active is not talked to.
func (s *Store) Client(node *Node) (*powerdns.Client, error) {
	if node != nil && !node.Active {
		return nil, fmt.Errorf("%w: %s", ErrInactive, node.Name)
	}
	return s.checkClient(node)
}

// checkClient builds an adapter whether the node is active or not. Only the
// checks that decide about switching a node on use it.
func (s *Store) checkClient(node *Node) (*powerdns.Client, error) {
	key, err := s.keyring.Decrypt(node.apiKeyCiphertext, encryptionContext(node.ID))
	if err != nil {
		return nil, fmt.Errorf("decrypting API key for node %q: %w", node.Name, err)
	}

	// All certificates stored in Zoneforge apply, plus one stored with the
	// node, if any. An assignment per node would be a step that decides
	// nothing.
	trusted := node.CACertificate
	if s.trust != nil {
		trusted = strings.TrimSpace(s.trust() + "\n" + trusted)
	}

	return powerdns.New(powerdns.Options{
		BaseURL:       node.APIURL,
		ServerID:      node.ServerID,
		APIKey:        string(key),
		VerifyTLS:     node.VerifyTLS,
		DialAddress:   s.ConnectionAddress(node),
		CACertificate: trusted,
		Timeout:       10 * time.Second,
	})
}

// ConnectionAddress returns the address that Zoneforge should dial for a
// node API. A legacy per-node dial address wins for backwards compatibility;
// otherwise an instance-wide hostname override is used. An empty return value
// means the HTTP client should use normal DNS resolution.
func (s *Store) ConnectionAddress(node *Node) string {
	if node == nil {
		return ""
	}
	if address := strings.TrimSpace(node.DialAddress); address != "" {
		return address
	}

	parsed, err := url.Parse(strings.TrimSpace(node.APIURL))
	if err != nil {
		return ""
	}
	hostname := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if hostname == "" {
		return ""
	}

	s.hostMu.RLock()
	address := s.hostOverrides[hostname]
	s.hostMu.RUnlock()
	return address
}

// EndpointAddress returns the actual network address of a node API when it can
// be determined. It is used for topology checks where the hostname in the API
// URL may intentionally be a Zoneforge-local alias.
func (s *Store) EndpointAddress(node *Node) string {
	if address := s.ConnectionAddress(node); address != "" {
		return address
	}
	if node == nil {
		return ""
	}
	parsed, err := url.Parse(strings.TrimSpace(node.APIURL))
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

// SelftestResult is what the interface shows after "test connection".
type SelftestResult struct {
	OK         bool   `json:"ok"`
	Status     string `json:"status"`
	Message    string `json:"message"`
	Version    string `json:"pdns_version"`
	DaemonType string `json:"daemon_type"`
	ZoneCount  int    `json:"zone_count"`

	// Reachability is the reachability over port 53, per address and
	// protocol. Empty if there was no zone to ask for.
	Reachability []Reachability `json:"reachability"`

	// Findings are hints about the node configuration. They do not make the
	// test fail: the node is reachable, only something is in the way that
	// Zoneforge cannot change itself.
	Findings []string `json:"findings"`
}

// configFindings reads the running configuration and reports what keeps
// Zoneforge from doing its work.
//
// Some settings cannot be set through the API - allow-axfr-ips and
// allow-notify-from, for example, are configuration values only. They can be
// read, though, so nobody has to guess why a transfer does not run.
func configFindings(ctx context.Context, config map[string]string) []string {
	var findings []string

	if value, ok := config["allow-axfr-ips"]; ok && strings.TrimSpace(value) != "" {
		findings = append(findings,
			i18n.TC(ctx, "nodes.config.allow_axfr_set", i18n.P{"value": strings.TrimSpace(value)}))
	}

	if value, ok := config["allow-notify-from"]; ok && strings.TrimSpace(value) == "" {
		findings = append(findings,
			i18n.TC(ctx, "nodes.config.allow_notify_empty"))
	}

	if value, ok := config["secondary"]; ok && !isYes(value) {
		if master, ok := config["slave"]; !ok || !isYes(master) {
			findings = append(findings,
				i18n.TC(ctx, "nodes.config.secondary_off"))
		}
	}

	if value, ok := config["primary"]; ok && !isYes(value) {
		if master, ok := config["master"]; !ok || !isYes(master) {
			findings = append(findings,
				i18n.TC(ctx, "nodes.config.primary_off"))
		}
	}

	return findings
}

func isYes(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "yes", "true", "1", "on":
		return true
	}
	return false
}

// Selftest checks reachability, credentials and that the node is actually an
// authoritative server rather than a recursor.
// MeasureAPILatency measures exactly one lightweight authenticated PowerDNS
// API roundtrip. It is intentionally independent from Selftest: the selftest
// may perform several API calls and therefore has no useful latency semantics.
// A value is returned only for a successful request.
func (s *Store) MeasureAPILatency(ctx context.Context, node *Node) (int, error) {
	client, err := s.checkClient(node)
	if err != nil {
		return 0, err
	}

	started := time.Now()
	if _, err := client.ServerInfo(ctx); err != nil {
		return 0, err
	}
	return int(time.Since(started).Milliseconds()), nil
}

func (s *Store) Selftest(ctx context.Context, node *Node) (*SelftestResult, error) {
	result := &SelftestResult{Status: StatusUnreachable}

	client, err := s.checkClient(node)
	if err != nil {
		result.Message = err.Error()
		s.saveStatus(ctx, node, result)
		return result, nil
	}

	server, err := client.ServerInfo(ctx)
	if err != nil {
		switch {
		case errors.Is(err, powerdns.ErrUnauthorized):
			result.Status = StatusUnauthorized
			result.Message = i18n.TC(ctx, "nodes.check.api_key_rejected")
		case errors.Is(err, powerdns.ErrNotFound):
			result.Message = i18n.TC(ctx, "nodes.check.server_unknown", i18n.P{"server": node.ServerID})
		default:
			result.Message = err.Error()
		}
		s.saveStatus(ctx, node, result)
		return result, nil
	}

	result.Version = server.Version
	result.DaemonType = server.DaemonType

	if server.DaemonType != "" && !strings.EqualFold(server.DaemonType, "authoritative") {
		result.Status = StatusUnreachable
		result.Message = i18n.TC(ctx, "nodes.check.not_authoritative", i18n.P{"server": server.DaemonType})
		s.saveStatus(ctx, node, result)
		return result, nil
	}

	zones, err := client.Zones(ctx)
	if err != nil {
		result.Status = StatusUnauthorized
		result.Message = i18n.TC(ctx, "nodes.check.zones_unreadable", i18n.P{"reason": err.Error()})
		s.saveStatus(ctx, node, result)
		return result, nil
	}

	result.OK = true
	result.Status = StatusHealthy
	result.ZoneCount = len(zones)
	result.Message = i18n.TC(ctx, "nodes.check.connected", i18n.P{"version": server.Version, "count": len(zones)})

	// Reading the configuration is an extra, not a criterion: if it fails,
	// the node is still reachable.
	if config, err := client.Config(ctx); err == nil {
		result.Findings = configFindings(ctx, config)
	}

	// Reachability over port 53 is deliberately not checked here.
	//
	// It costs two DNS queries with timeout per address, and the self-test
	// runs every minute for every node. Worse, the measured response time
	// would then include this check instead of the API alone - a node on the
	// same Docker network appeared with three seconds although its API
	// answers in milliseconds.
	//
	// SelftestWithReachability includes it; the node view calls it for an
	// explicit "test connection".
	s.saveStatus(ctx, node, result)
	return result, nil
}

func (s *Store) saveStatus(ctx context.Context, node *Node, result *SelftestResult) {
	node.Status = result.Status
	node.StatusMessage = result.Message
	node.PDNSVersion = result.Version
	node.LastCheckedAt = sql.NullString{String: db.Now(), Valid: true}

	_, _ = s.db.ExecContext(ctx, `
		UPDATE nodes SET status = ?, status_message = ?, pdns_version = ?,
		                 last_checked_at = ?, updated_at = ?
		 WHERE id = ?`,
		node.Status, truncate(node.StatusMessage, 500), node.PDNSVersion,
		node.LastCheckedAt.String, db.Now(), node.ID)
}

// SetActive switches a node on or off. Callers check the connection before
// switching on.
func (s *Store) SetActive(ctx context.Context, id string, active bool) error {
	result, err := s.db.ExecContext(ctx,
		"UPDATE nodes SET active = ?, updated_at = ? WHERE id = ?", boolToInt(active), db.Now(), id)
	if err != nil {
		return err
	}
	if affected, _ := result.RowsAffected(); affected == 0 {
		return ErrNotFound
	}
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func isUnique(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "duplicate")
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// SelftestWithReachability also checks port 53.
//
// Separate from the regular self-test, because the DNS queries with their
// timeouts are orders of magnitude more expensive than an API call - and
// would otherwise distort the measured API response time.
func (s *Store) SelftestWithReachability(ctx context.Context, node *Node) (*SelftestResult, error) {
	result, err := s.Selftest(ctx, node)
	if err != nil || result == nil || !result.OK {
		return result, err
	}

	client, err := s.checkClient(node)
	if err != nil {
		return result, nil
	}

	zones, err := client.Zones(ctx)
	if err != nil || len(zones) == 0 {
		return result, nil
	}

	result.Reachability = s.CheckReachability(ctx, node, zones[0].Name)
	for _, entry := range result.Reachability {
		if !entry.OK() {
			result.Findings = append(result.Findings, entry.Summary(ctx))
		}
	}
	return result, nil
}
