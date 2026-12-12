// Package dnssec derives the signing state of a zone and performs the steps
// that change it.
//
// The states exist because "is DNSSEC on" is not a boolean in practice. A zone
// can be signed locally and still be invisible to validators because the
// parent publishes no DS - and a zone whose parent publishes the wrong DS is
// worse than an unsigned one, because validating resolvers will refuse it
// entirely.
package dnssec

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/dns/probe"
	"zoneforge/internal/i18n"
)

// States a zone can be in.
const (
	// Unsigned: no keys, nothing to do.
	Unsigned = "unsigned"
	// SignedLocalOnly: the node signs, but the parent has no DS yet. Resolvers
	// treat the zone as unsigned - correct, just not protected.
	SignedLocalOnly = "signed_local_only"
	// WaitingForParentDS: a DS has been handed to the registrar and has not
	// appeared yet.
	WaitingForParentDS = "waiting_for_parent_ds"
	// Secure: signed and the parent DS matches a key of the zone.
	Secure = "secure"
	// DSMismatch: the parent publishes a DS that matches none of the current
	// keys. This breaks resolution for validating resolvers.
	DSMismatch = "ds_mismatch"
	// Broken: signed according to the node, but something does not add up.
	Broken = "broken"
)

// Status is the full picture for one zone.
type Status struct {
	State       string    `json:"state"`
	Signed      bool      `json:"signed"`
	Keys        []KeyInfo `json:"keys"`
	ZoneDS      []string  `json:"zone_ds"`
	ParentDS    []string  `json:"parent_ds"`
	ParentRcode string    `json:"parent_rcode"`
	ParentError string    `json:"parent_error"`
	Explanation string    `json:"explanation"`
}

// KeyInfo is the public half of a key, which is all Zoneforge needs to show.
type KeyInfo struct {
	ID        int      `json:"id"`
	KeyType   string   `json:"keytype"`
	Algorithm string   `json:"algorithm"`
	Bits      int      `json:"bits"`
	Active    bool     `json:"active"`
	Published bool     `json:"published"`
	DS        []string `json:"ds"`
}

// Service answers DNSSEC questions about a zone.
type Service struct {
	prober *probe.Client
	// resolver is the address used to look up the parent DS. A validating
	// resolver is not required; the DS in the parent is public data.
	resolver string
}

func NewService(resolver string) *Service {
	if strings.TrimSpace(resolver) == "" {
		// Public resolver as a default so a fresh installation can check
		// delegation without extra configuration. Overridable per instance.
		resolver = "9.9.9.9"
	}
	return &Service{prober: &probe.Client{}, resolver: resolver}
}

// Inspect determines the state of a zone by combining what the node reports
// with what the parent zone publishes.
func (s *Service) Inspect(ctx context.Context, client *powerdns.Client, zoneName string) (*Status, error) {
	keys, err := client.CryptoKeys(ctx, zoneName)
	if err != nil {
		return nil, fmt.Errorf("reading DNSSEC keys: %w", err)
	}

	status := &Status{State: Unsigned}

	for _, key := range keys {
		status.Keys = append(status.Keys, KeyInfo{
			ID: key.ID, KeyType: key.KeyType, Algorithm: key.Algorithm,
			Bits: key.Bits, Active: key.Active, Published: key.Published,
			DS: key.DS,
		})
		if key.Active {
			status.Signed = true
		}
		status.ZoneDS = append(status.ZoneDS, key.DS...)
	}

	if !status.Signed {
		status.Explanation = i18n.TC(ctx, "dnssec.status.unsigned")
		return status, nil
	}

	parentDS, rcode, err := s.prober.DSAt(ctx, s.resolver, zoneName)
	status.ParentRcode = rcode
	if err != nil {
		// Not knowing the parent state is different from knowing it is wrong.
		status.State = SignedLocalOnly
		status.ParentError = err.Error()
		status.Explanation = i18n.TC(ctx, "dnssec.status.parent_unknown")
		return status, nil
	}

	for _, ds := range parentDS {
		status.ParentDS = append(status.ParentDS, ds.String())
	}

	switch {
	case len(status.ParentDS) == 0:
		status.State = SignedLocalOnly
		status.Explanation = i18n.TC(ctx, "dnssec.status.ds_missing")

	case matches(status.ZoneDS, status.ParentDS):
		status.State = Secure
		status.Explanation = i18n.TC(ctx, "dnssec.status.ds_ok")

	default:
		status.State = DSMismatch
		status.Explanation = i18n.TC(ctx, "dnssec.status.ds_mismatch")
	}

	return status, nil
}

// matches compares DS records loosely: PowerDNS lists several digest types per
// key, and the parent usually publishes only one of them. A single overlap is
// enough for a valid chain.
func matches(zoneDS, parentDS []string) bool {
	published := map[string]bool{}
	for _, ds := range zoneDS {
		published[canonical(ds)] = true
	}
	for _, ds := range parentDS {
		if published[canonical(ds)] {
			return true
		}
	}
	return false
}

func canonical(ds string) string {
	return strings.ToLower(strings.Join(strings.Fields(ds), " "))
}

// Enable signs a zone. PowerDNS generates the key itself; no private key
// material passes through Zoneforge.
func (s *Service) Enable(ctx context.Context, client *powerdns.Client, zoneName, algorithm string) (*powerdns.CryptoKey, error) {
	if strings.TrimSpace(algorithm) == "" {
		// ECDSA P-256 is the sensible default today: short keys, broad
		// resolver support, small answers.
		algorithm = "ecdsa256"
	}

	existing, err := client.CryptoKeys(ctx, zoneName)
	if err != nil {
		return nil, err
	}
	for _, key := range existing {
		if key.Active {
			return nil, errors.New(i18n.TC(ctx, "dnssec.error.already_signed"))
		}
	}

	// A single combined signing key keeps the operational story simple: one
	// key, one DS at the registrar, one rollover to think about.
	key, err := client.AddCryptoKey(ctx, zoneName, powerdns.AddCryptoKeyInput{
		KeyType: "csk", Algorithm: algorithm, Active: true,
	})
	if err != nil {
		return nil, err
	}

	// Ordering records have to be recomputed, otherwise the zone signs but
	// answers for non-existent names are wrong.
	if err := client.Rectify(ctx, zoneName); err != nil {
		return key, fmt.Errorf("%s: %w", i18n.TC(ctx, "dnssec.error.rectify_after_create"), err)
	}
	return key, nil
}

// Disable removes every key. The caller is responsible for having removed the
// DS at the registrar first - doing it the other way round makes the zone
// unresolvable for validating resolvers until the DS expires from caches.
func (s *Service) Disable(ctx context.Context, client *powerdns.Client, zoneName string) error {
	keys, err := client.CryptoKeys(ctx, zoneName)
	if err != nil {
		return err
	}

	for _, key := range keys {
		if err := client.DeleteCryptoKey(ctx, zoneName, key.ID); err != nil {
			return fmt.Errorf("%s: %w", i18n.TC(ctx, "dnssec.error.key_remove_failed", i18n.P{"key": key.ID}), err)
		}
	}
	return client.Rectify(ctx, zoneName)
}

// ParentSafeToDisable reports whether removing the keys is currently safe.
func (s *Service) ParentSafeToDisable(ctx context.Context, zoneName string) (bool, string) {
	parentDS, _, err := s.prober.DSAt(ctx, s.resolver, zoneName)
	if err != nil {
		return false, i18n.TC(ctx, "dnssec.disable.parent_unchecked")
	}
	if len(parentDS) > 0 {
		return false, i18n.TC(ctx, "dnssec.disable.parent_has_ds")
	}
	return true, ""
}
