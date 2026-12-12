package records

import (
	"context"
	"strings"

	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/i18n"
)

// ContentForPowerDNS converts Zoneforge's logical record content into the
// representation expected by the PowerDNS API. TXT remains one logical value;
// PowerDNS performs any required 255-byte splitting when answering DNS queries.
func ContentForPowerDNS(recordType, content string) string {
	recordType = normalize.RecordType(recordType)
	if recordType == "TXT" {
		return normalize.TXTToPowerDNS(content)
	}
	return strings.TrimSpace(content)
}

// ContentFromPowerDNS converts PowerDNS presentation content into the logical
// value used by the Zoneforge UI and import/export code.
func ContentFromPowerDNS(recordType, content string) string {
	if normalize.RecordType(recordType) == "TXT" {
		return normalize.TXTFromPowerDNS(content)
	}
	return content
}

var fqdnOnlyTypes = map[string]struct{}{
	"CNAME": {},
	"NS":    {},
	"PTR":   {},
	"ALIAS": {},
	"DNAME": {},
}

// NormalizeInputContents applies only unambiguous input cleanup before the
// canonical representation is built. It removes trailing line endings copied
// with a value, but never deletes embedded whitespace or punctuation.
func NormalizeInputContents(ctx context.Context, recordType string, contents []string) ([]string, error) {
	recordType = normalize.RecordType(recordType)
	cleaned := make([]string, 0, len(contents))

	for _, raw := range contents {
		content := strings.TrimRight(raw, "\r\n")
		if content == "" {
			continue
		}

		switch recordType {
		case "A", "AAAA", "CNAME", "NS", "PTR", "ALIAS", "DNAME":
			if strings.ContainsAny(content, " \t\r\n") {
				return nil, invalid(recordType, content, i18n.TC(ctx, "records.error.whitespace"))
			}
		case "TXT":
			// Spaces are part of TXT data and must not be silently removed.
		case "MX", "SRV":
			if content != strings.TrimSpace(content) || strings.ContainsAny(content, "\t\r\n") {
				return nil, invalid(recordType, content, i18n.TC(ctx, "records.error.whitespace_control"))
			}
		default:
			if content != strings.TrimSpace(content) {
				return nil, invalid(recordType, content, i18n.TC(ctx, "records.error.whitespace_edges"))
			}
		}

		cleaned = append(cleaned, content)
	}

	return CanonicalContents(recordType, cleaned), nil
}

// CanonicalContents converts user-friendly record input into the absolute
// representation expected by the PowerDNS API. DNS targets are accepted
// without a trailing dot in the UI but are always stored as absolute names.
func CanonicalContents(recordType string, contents []string) []string {
	recordType = normalize.RecordType(recordType)
	out := make([]string, 0, len(contents))
	for _, raw := range contents {
		content := raw
		if content == "" {
			continue
		}

		if _, ok := fqdnOnlyTypes[recordType]; ok {
			out = append(out, normalize.FQDN(content))
			continue
		}

		switch recordType {
		case "MX":
			fields := strings.Fields(content)
			if len(fields) == 2 {
				content = fields[0] + " " + normalize.FQDN(fields[1])
			}
		case "SRV":
			fields := strings.Fields(content)
			if len(fields) == 4 {
				content = strings.Join([]string{fields[0], fields[1], fields[2], normalize.FQDN(fields[3])}, " ")
			}
		}

		out = append(out, content)
	}
	return out
}
