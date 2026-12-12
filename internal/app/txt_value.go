package app

import (
	"context"
	"errors"
	"fmt"

	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/records"
)

func prepareTXTValueMutation(ctx context.Context, req *rrsetRequest, recordType string) error {
	if req.OriginalContent == nil {
		return nil
	}
	if recordType != "TXT" {
		return errors.New("single-value editing is only supported for TXT records")
	}
	if req.Append {
		return errors.New("single-value editing cannot be combined with append")
	}
	if req.OriginalName != "" || req.OriginalType != "" {
		return errors.New("single-value editing cannot rename the record set")
	}
	if len(req.Contents) > 1 {
		return errors.New("single-value editing accepts at most one replacement value")
	}

	original, err := records.NormalizeInputContents(ctx, "TXT", []string{*req.OriginalContent})
	if err != nil || len(original) != 1 {
		return errors.New("the original TXT value is invalid")
	}
	value := original[0]
	req.OriginalContent = &value
	return nil
}

// replaceTXTValue reads the current TXT RRset, replaces or removes exactly one
// logical value, and returns the complete PowerDNS record list for a safe
// RRset-level write. Existing sibling values and their disabled state are kept.
func replaceTXTValue(
	ctx context.Context,
	client *powerdns.Client,
	zoneName string,
	fullName string,
	original string,
	replacement []string,
) ([]powerdns.Record, int, error) {
	zone, err := client.Zone(ctx, zoneName)
	if err != nil {
		return nil, 0, err
	}

	for _, rrset := range zone.RRsets {
		if normalize.FQDN(rrset.Name) != normalize.FQDN(fullName) || normalize.RecordType(rrset.Type) != "TXT" {
			continue
		}

		recordsOut, err := replaceTXTValueInRecords(ctx, rrset.Records, original, replacement)
		if err != nil {
			return nil, 0, err
		}
		ttl := rrset.TTL
		if ttl <= 0 {
			ttl = 3600
		}
		return recordsOut, ttl, nil
	}

	return nil, 0, errors.New("the TXT record set no longer exists")
}

func replaceTXTValueInRecords(ctx context.Context, existing []powerdns.Record, original string, replacement []string) ([]powerdns.Record, error) {
	if len(replacement) > 1 {
		return nil, errors.New("a single TXT value operation accepts at most one replacement value")
	}

	originalValues, err := records.NormalizeInputContents(ctx, "TXT", []string{original})
	if err != nil || len(originalValues) != 1 {
		return nil, errors.New("the original TXT value is invalid")
	}
	original = originalValues[0]

	if len(replacement) == 1 {
		normalized, err := records.NormalizeInputContents(ctx, "TXT", replacement)
		if err != nil {
			return nil, err
		}
		if len(normalized) != 1 {
			return nil, errors.New("the replacement TXT value is empty")
		}
		replacement = normalized
	}

	found := false
	for _, record := range existing {
		logical := records.ContentFromPowerDNS("TXT", record.Content)
		if logical == original && !found {
			found = true
			continue
		}
		if len(replacement) == 1 && logical == replacement[0] {
			return nil, fmt.Errorf("the TXT value %q already exists in this record set", replacement[0])
		}
	}
	if !found {
		return nil, errors.New("the TXT value no longer exists")
	}

	result := make([]powerdns.Record, 0, len(existing))
	replaced := false
	for _, record := range existing {
		logical := records.ContentFromPowerDNS("TXT", record.Content)
		if logical == original && !replaced {
			replaced = true
			if len(replacement) == 1 {
				result = append(result, powerdns.Record{
					Content:  records.ContentForPowerDNS("TXT", replacement[0]),
					Disabled: record.Disabled,
				})
			}
			continue
		}
		result = append(result, record)
	}
	return result, nil
}
