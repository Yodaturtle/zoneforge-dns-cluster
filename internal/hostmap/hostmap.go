// Package hostmap validates instance-wide hostname overrides used for outbound
// node API connections.
//
// The overrides deliberately live inside Zoneforge instead of /etc/hosts.
// This keeps the runtime container unprivileged and avoids coupling the
// application's configuration to Docker Compose. The HTTP client still uses
// the hostname from the API URL for the Host header and TLS SNI; only the
// address that is dialled is replaced.
package hostmap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"

	"zoneforge/internal/i18n"
)

const MaxEntries = 128

// Entry maps one hostname used in a node API URL to the IP address Zoneforge
// should connect to.
type Entry struct {
	Hostname string `json:"hostname"`
	Address  string `json:"address"`
}

// Parse reads the JSON value stored in the settings table and returns
// canonical entries. An empty value is treated like an empty list.
func Parse(ctx context.Context, raw string) ([]Entry, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []Entry{}, nil
	}

	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	decoder.DisallowUnknownFields()

	var entries []Entry
	if err := decoder.Decode(&entries); err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.TC(ctx, "host_map.error.unreadable"), err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New(i18n.TC(ctx, "host_map.error.trailing_data"))
	}
	return Normalize(ctx, entries)
}

// Normalize validates entries and canonicalises hostnames and addresses.
func Normalize(ctx context.Context, entries []Entry) ([]Entry, error) {
	if len(entries) > MaxEntries {
		return nil, errors.New(i18n.TC(ctx, "host_map.error.too_many", i18n.P{"max": MaxEntries}))
	}

	normalized := make([]Entry, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))

	for index, entry := range entries {
		hostname := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(entry.Hostname), "."))
		address := strings.TrimSpace(entry.Address)

		if err := validateHostname(ctx, hostname); err != nil {
			return nil, fmt.Errorf("%s: %w", i18n.TC(ctx, "host_map.error.entry", i18n.P{"number": index + 1}), err)
		}
		if _, exists := seen[hostname]; exists {
			return nil, errors.New(i18n.TC(ctx, "host_map.error.duplicate", i18n.P{"hostname": hostname}))
		}
		seen[hostname] = struct{}{}

		ip := net.ParseIP(address)
		if ip == nil {
			return nil, errors.New(i18n.TC(ctx, "host_map.error.invalid_ip", i18n.P{"hostname": hostname, "address": address}))
		}
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return nil, errors.New(i18n.TC(ctx, "host_map.error.address_not_allowed", i18n.P{"hostname": hostname, "address": address}))
		}

		// String returns a canonical textual representation for both IPv4 and
		// IPv6 and prevents equivalent addresses from being stored differently.
		address = ip.String()
		normalized = append(normalized, Entry{Hostname: hostname, Address: address})
	}

	return normalized, nil
}

// Encode validates and serialises entries in a stable order so settings
// comparisons and audit records do not change because rows were reordered.
func Encode(ctx context.Context, entries []Entry) (string, []Entry, error) {
	normalized, err := Normalize(ctx, entries)
	if err != nil {
		return "", nil, err
	}

	sort.Slice(normalized, func(i, j int) bool {
		return normalized[i].Hostname < normalized[j].Hostname
	})

	encoded, err := json.Marshal(normalized)
	if err != nil {
		return "", nil, fmt.Errorf("%s: %w", i18n.TC(ctx, "host_map.error.save_failed"), err)
	}
	return string(encoded), normalized, nil
}

// AsMap returns a detached lookup map suitable for a concurrent consumer.
func AsMap(entries []Entry) map[string]string {
	result := make(map[string]string, len(entries))
	for _, entry := range entries {
		result[strings.ToLower(entry.Hostname)] = entry.Address
	}
	return result
}

func validateHostname(ctx context.Context, hostname string) error {
	if hostname == "" {
		return errors.New(i18n.TC(ctx, "host_map.error.empty"))
	}
	if len(hostname) > 253 {
		return errors.New(i18n.TC(ctx, "host_map.error.too_long"))
	}
	if net.ParseIP(hostname) != nil {
		return errors.New(i18n.TC(ctx, "host_map.error.ip_instead_of_name"))
	}
	if hostname == "localhost" {
		return errors.New(i18n.TC(ctx, "host_map.error.localhost"))
	}

	for _, label := range strings.Split(hostname, ".") {
		if label == "" {
			return errors.New(i18n.TC(ctx, "host_map.error.empty_label"))
		}
		if len(label) > 63 {
			return errors.New(i18n.TC(ctx, "host_map.error.label_too_long"))
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New(i18n.TC(ctx, "host_map.error.hyphen"))
		}
		for _, character := range label {
			if (character >= 'a' && character <= 'z') ||
				(character >= '0' && character <= '9') || character == '-' {
				continue
			}
			return errors.New(i18n.TC(ctx, "host_map.error.invalid_character", i18n.P{"character": character}))
		}
	}
	return nil
}
