package powerdns

import (
	"context"
	"net/http"
	"strings"

	"zoneforge/internal/dns/normalize"
)

// TSIGKey authenticates NOTIFY and zone transfers between name servers.
//
// Network isolation is the first line of defence; TSIG is the second. It
// matters because AXFR over a shared management network is otherwise
// authenticated only by source address.
type TSIGKey struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Algorithm string `json:"algorithm"`
	// Key is only returned when the key is created. Afterwards PowerDNS
	// reports it on request, but Zoneforge does not ask again - it stores its
	// own encrypted copy.
	Key string `json:"key"`
}

func (c *Client) TSIGKeys(ctx context.Context) ([]TSIGKey, error) {
	var keys []TSIGKey
	path := c.path("servers", c.serverID, "tsigkeys")
	if err := c.do(ctx, http.MethodGet, path, nil, &keys); err != nil {
		return nil, err
	}
	return keys, nil
}

// CreateTSIGKey has the node generate the key material. Passing a key in would
// mean carrying a secret through Zoneforge for no benefit.
func (c *Client) CreateTSIGKey(ctx context.Context, name, algorithm string) (*TSIGKey, error) {
	if strings.TrimSpace(algorithm) == "" {
		// HMAC-SHA256 is the sensible default: widely supported and not one of
		// the deprecated MD5 variants.
		algorithm = "hmac-sha256"
	}

	body := map[string]any{"name": name, "algorithm": algorithm}

	var key TSIGKey
	path := c.path("servers", c.serverID, "tsigkeys")
	if err := c.do(ctx, http.MethodPost, path, body, &key); err != nil {
		return nil, err
	}
	return &key, nil
}

// ImportTSIGKey installs an existing key, which is what the receiving side of
// a transfer relationship needs.
func (c *Client) ImportTSIGKey(ctx context.Context, name, algorithm, secret string) (*TSIGKey, error) {
	body := map[string]any{"name": name, "algorithm": algorithm, "key": secret}

	var key TSIGKey
	path := c.path("servers", c.serverID, "tsigkeys")
	if err := c.do(ctx, http.MethodPost, path, body, &key); err != nil {
		return nil, err
	}
	return &key, nil
}

// TSIGKeySecret reads one key including its secret, to tell whether a key of
// the same name on a node is the same key.
func (c *Client) TSIGKeySecret(ctx context.Context, keyID string) (*TSIGKey, error) {
	var key TSIGKey
	path := c.path("servers", c.serverID, "tsigkeys", keyID)
	if err := c.do(ctx, http.MethodGet, path, nil, &key); err != nil {
		return nil, err
	}
	return &key, nil
}

// FindTSIGKey returns the key with this name on the node, or nil.
func (c *Client) FindTSIGKey(ctx context.Context, name string) (*TSIGKey, error) {
	keys, err := c.TSIGKeys(ctx)
	if err != nil {
		return nil, err
	}
	wanted := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	for i := range keys {
		if strings.TrimSuffix(strings.ToLower(keys[i].Name), ".") == wanted {
			return &keys[i], nil
		}
	}
	return nil, nil
}

// SetZoneTSIG binds TSIG keys to a zone. PowerDNS refuses the kinds
// TSIG-ALLOW-AXFR and AXFR-MASTER-TSIG on its metadata endpoint; the zone
// fields are the supported way. allowTransfer lists the keys a primary accepts
// for outgoing transfers, pullWith the keys a secondary uses when pulling.
// A nil list leaves that field unchanged. Values are key IDs of this node.
func (c *Client) SetZoneTSIG(ctx context.Context, zoneName string, allowTransfer, pullWith []string) error {
	body := map[string]any{}
	if allowTransfer != nil {
		body["master_tsig_key_ids"] = allowTransfer
	}
	if pullWith != nil {
		body["slave_tsig_key_ids"] = pullWith
	}
	if len(body) == 0 {
		return nil
	}
	path := c.path("servers", c.serverID, "zones", normalize.FQDN(zoneName))
	return c.do(ctx, http.MethodPut, path, body, nil)
}

func (c *Client) DeleteTSIGKey(ctx context.Context, keyID string) error {
	path := c.path("servers", c.serverID, "tsigkeys", keyID)
	return c.do(ctx, http.MethodDelete, path, nil, nil)
}

// ZoneMetadata reads one metadata entry of a zone.
func (c *Client) ZoneMetadata(ctx context.Context, zoneName, kind string) ([]string, error) {
	var entry struct {
		Kind     string   `json:"kind"`
		Metadata []string `json:"metadata"`
	}
	path := c.path("servers", c.serverID, "zones", normalize.FQDN(zoneName), "metadata", kind)
	if err := c.do(ctx, http.MethodGet, path, nil, &entry); err != nil {
		return nil, err
	}
	return entry.Metadata, nil
}

// SetZoneMetadata replaces one metadata entry, for example ALSO-NOTIFY or
// ALLOW-AXFR-FROM. TSIG bindings use SetZoneTSIG instead.
func (c *Client) SetZoneMetadata(ctx context.Context, zoneName, kind string, values []string) error {
	body := map[string]any{"kind": kind, "metadata": values}
	path := c.path("servers", c.serverID, "zones", normalize.FQDN(zoneName), "metadata", kind)
	return c.do(ctx, http.MethodPut, path, body, nil)
}
