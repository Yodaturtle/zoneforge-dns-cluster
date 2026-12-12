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

// SetZoneMetadata replaces one metadata entry. This is how TSIG is bound to a
// zone: TSIG-ALLOW-AXFR on the primary, AXFR-MASTER-TSIG on the secondary.
func (c *Client) SetZoneMetadata(ctx context.Context, zoneName, kind string, values []string) error {
	body := map[string]any{"kind": kind, "metadata": values}
	path := c.path("servers", c.serverID, "zones", normalize.FQDN(zoneName), "metadata", kind)
	return c.do(ctx, http.MethodPut, path, body, nil)
}

// Metadata kinds Zoneforge uses.
const (
	// MetaAllowAXFR names the TSIG key a primary accepts for transfers.
	MetaAllowAXFR = "TSIG-ALLOW-AXFR"
	// MetaMasterTSIG names the key a secondary uses when pulling.
	MetaMasterTSIG = "AXFR-MASTER-TSIG"
)
