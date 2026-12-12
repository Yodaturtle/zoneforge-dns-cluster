// Package records validates record content before it reaches a name server.
//
// PowerDNS validates too, and it stays the authority. The point of checking
// here is the error message: "Record example.org/MX: invalid content" tells an
// operator far less than naming the missing priority. Catching a typo before
// it becomes a zone change is also simply cheaper.
package records

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/i18n"
)

var ErrUnsupportedType = i18n.NewError("records.error.type_unsupported")

// Type describes what the interface needs to render an editor for a record
// type and what the validator enforces.
type Type struct {
	Name string `json:"name"`
	// Label and Hint are shown in the interface.
	Label string `json:"label"`
	Hint  string `json:"hint"`
	// Multiple says whether several records of this type at the same name are
	// meaningful. A CNAME is the classic case where they are not.
	Multiple bool `json:"multiple"`
}

// Supported lists the types Zoneforge offers an editor for. Anything else can
// still be written, it just gets no field-level help. Label and Hint hold keys
// of the language pack; SupportedTypes returns the texts.
var Supported = []Type{
	{"A", "records.type.a.label", "records.type.a.hint", true},
	{"AAAA", "records.type.aaaa.label", "records.type.aaaa.hint", true},
	{"CNAME", "records.type.cname.label", "records.type.cname.hint", false},
	{"MX", "records.type.mx.label", "records.type.mx.hint", true},
	{"TXT", "records.type.txt.label", "records.type.txt.hint", true},
	{"NS", "records.type.ns.label", "records.type.ns.hint", true},
	{"SRV", "records.type.srv.label", "records.type.srv.hint", true},
	{"CAA", "records.type.caa.label", "records.type.caa.hint", true},
	{"PTR", "records.type.ptr.label", "records.type.ptr.hint", true},
	{"SSHFP", "records.type.sshfp.label", "records.type.sshfp.hint", true},
	{"TLSA", "records.type.tlsa.label", "records.type.tlsa.hint", true},
	{"ALIAS", "records.type.alias.label", "records.type.alias.hint", false},
}

// SupportedTypes returns the supported types with their texts filled in.
func SupportedTypes(ctx context.Context) []Type {
	out := make([]Type, len(Supported))
	for i, t := range Supported {
		t.Label = i18n.TC(ctx, t.Label)
		t.Hint = i18n.TC(ctx, t.Hint)
		out[i] = t
	}
	return out
}

// SupportedType looks up a type definition.
func SupportedType(recordType string) (Type, bool) {
	recordType = normalize.RecordType(recordType)
	for _, t := range Supported {
		if t.Name == recordType {
			return t, true
		}
	}
	return Type{}, false
}

// ValidationError names the record and the offending value.
type ValidationError struct {
	Type    string
	Content string
	Reason  string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("%s %q: %s", e.Type, e.Content, e.Reason)
}

func invalid(recordType, content, reason string) error {
	return &ValidationError{Type: recordType, Content: content, Reason: reason}
}

// ValidateRRset checks a whole record set, including the rules that only make
// sense across records rather than one at a time.
func ValidateRRset(ctx context.Context, recordType, name, zone string, contents []string) error {
	recordType = normalize.RecordType(recordType)

	if recordType == "SOA" {
		return errors.New(i18n.TC(ctx, "records.error.soa_not_here"))
	}

	definition, known := SupportedType(recordType)
	if known && !definition.Multiple && len(contents) > 1 {
		return errors.New(i18n.TC(ctx, "records.error.single_value_only", i18n.P{"type": recordType}))
	}

	// A CNAME may not share its name with anything else. Enforced at the
	// record-set level here; the co-existence check against other sets happens
	// where the full zone is known.
	if recordType == "CNAME" && normalize.FQDN(name) == normalize.FQDN(zone) {
		return errors.New(i18n.TC(ctx, "records.error.apex_cname"))
	}

	for _, content := range contents {
		if err := ValidateContent(ctx, recordType, strings.TrimSpace(content)); err != nil {
			return err
		}
	}
	return nil
}

// ValidateContent checks one record's data.
func ValidateContent(ctx context.Context, recordType, content string) error {
	recordType = normalize.RecordType(recordType)

	if content == "" {
		return invalid(recordType, content, i18n.TC(ctx, "records.error.content_empty"))
	}

	switch recordType {
	case "A":
		ip := net.ParseIP(content)
		if ip == nil || ip.To4() == nil {
			return invalid(recordType, content, i18n.TC(ctx, "records.error.invalid_ipv4"))
		}

	case "AAAA":
		ip := net.ParseIP(content)
		if ip == nil || ip.To4() != nil {
			return invalid(recordType, content, i18n.TC(ctx, "records.error.invalid_ipv6"))
		}

	case "CNAME", "NS", "PTR", "ALIAS", "DNAME":
		if err := normalize.ValidateName(content); err != nil {
			return invalid(recordType, content, i18n.TC(ctx, "records.error.invalid_domain", i18n.P{"reason": err.Error()}))
		}
		if !strings.HasSuffix(strings.TrimSpace(content), ".") {
			// A relative target is legal in a zone file but ambiguous through
			// the API, where the zone context is not obvious.
			return invalid(recordType, content, i18n.TC(ctx, "records.error.target_not_absolute"))
		}

	case "MX":
		fields := strings.Fields(content)
		if len(fields) != 2 {
			return invalid(recordType, content, i18n.TC(ctx, "records.error.mx_format"))
		}
		if err := validateUint(ctx, fields[0], 65535, "records.field_name.priority"); err != nil {
			return invalid(recordType, content, err.Error())
		}
		if err := normalize.ValidateName(fields[1]); err != nil {
			return invalid(recordType, content, i18n.TC(ctx, "records.error.target_invalid"))
		}

	case "SRV":
		fields := strings.Fields(content)
		if len(fields) != 4 {
			return invalid(recordType, content, i18n.TC(ctx, "records.error.srv_format"))
		}
		for i, field := range []string{"records.field_name.priority", "records.field_name.weight", "records.field_name.port"} {
			if err := validateUint(ctx, fields[i], 65535, field); err != nil {
				return invalid(recordType, content, err.Error())
			}
		}
		if err := normalize.ValidateName(fields[3]); err != nil {
			return invalid(recordType, content, i18n.TC(ctx, "records.error.target_invalid"))
		}

	case "CAA":
		fields := strings.Fields(content)
		if len(fields) < 3 {
			return invalid(recordType, content, i18n.TC(ctx, "records.error.caa_format"))
		}
		if err := validateUint(ctx, fields[0], 255, "records.field_name.flag"); err != nil {
			return invalid(recordType, content, err.Error())
		}
		switch strings.ToLower(fields[1]) {
		case "issue", "issuewild", "iodef", "contactemail", "contactphone":
		default:
			return invalid(recordType, content, i18n.TC(ctx, "records.error.caa_tag_unknown", i18n.P{"tag": fields[1]}))
		}

	case "TXT":
		// PowerDNS accepts one logical TXT value and performs wire-format chunking
		// when answering DNS queries, so only the overall value size matters here.
		if len(content) > 65535 {
			return invalid(recordType, content, i18n.TC(ctx, "records.error.content_too_long"))
		}

	case "SSHFP":
		fields := strings.Fields(content)
		if len(fields) != 3 {
			return invalid(recordType, content, i18n.TC(ctx, "records.error.sshfp_format"))
		}
		if err := validateUint(ctx, fields[0], 255, "records.field_name.algorithm"); err != nil {
			return invalid(recordType, content, err.Error())
		}
		if !isHex(fields[2]) {
			return invalid(recordType, content, i18n.TC(ctx, "records.error.fingerprint_not_hex"))
		}

	case "TLSA":
		fields := strings.Fields(content)
		if len(fields) != 4 {
			return invalid(recordType, content, i18n.TC(ctx, "records.error.tlsa_format"))
		}
		for i, field := range []string{"records.field_name.usage", "records.field_name.selector", "records.field_name.matching"} {
			if err := validateUint(ctx, fields[i], 255, field); err != nil {
				return invalid(recordType, content, err.Error())
			}
		}
		if !isHex(fields[3]) {
			return invalid(recordType, content, i18n.TC(ctx, "records.error.data_not_hex"))
		}

	default:
		// Unknown types are passed through. PowerDNS knows more record types
		// than Zoneforge needs to, and refusing them would make the product
		// less capable than the server it manages.
		return nil
	}

	return nil
}

// ConflictsWithExisting reports whether a new record set may coexist with the
// sets already at that name.
//
// The CNAME rule is the one that bites in practice: a CNAME must be alone, and
// adding anything beside one silently breaks resolution on some resolvers
// while working on others.
func ConflictsWithExisting(ctx context.Context, newType string, existingTypes []string) error {
	newType = normalize.RecordType(newType)

	hasCNAME := false
	otherThanCNAME := false
	for _, existing := range existingTypes {
		switch normalize.RecordType(existing) {
		case "CNAME":
			hasCNAME = true
		case newType, "RRSIG", "NSEC", "NSEC3":
			// Replacing the same type is fine; DNSSEC records are managed by
			// the server itself.
		default:
			otherThanCNAME = true
		}
	}

	if newType == "CNAME" && otherThanCNAME {
		return errors.New(i18n.TC(ctx, "records.error.cname_with_others"))
	}
	if newType != "CNAME" && hasCNAME {
		return errors.New(i18n.TC(ctx, "records.error.others_with_cname"))
	}
	return nil
}

// ValidateNameserver checks a name intended for an NS record.
//
// Separate from ValidateContent because the most common mistake here is
// putting an IP address in: syntactically it passes as a name, and PowerDNS
// then dutifully tries to resolve "192.0.2.55" as a hostname. The zone looks
// fine and never notifies anybody.
func ValidateNameserver(ctx context.Context, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New(i18n.TC(ctx, "records.error.nameserver_empty"))
	}

	if net.ParseIP(strings.TrimSuffix(name, ".")) != nil {
		return errors.New(i18n.TC(ctx, "records.error.ns_is_ip", i18n.P{"name": name}))
	}

	if err := normalize.ValidateName(name); err != nil {
		return fmt.Errorf("%s: %w", i18n.TC(ctx, "records.error.ns_invalid", i18n.P{"name": name}), err)
	}

	// A single label has no zone above it and cannot be delegated.
	if !strings.Contains(strings.TrimSuffix(normalize.FQDN(name), "."), ".") {
		return errors.New(i18n.TC(ctx, "records.error.ns_single_label", i18n.P{"name": name}))
	}

	return nil
}

// SOADefaults are the timer values used when Zoneforge creates a new zone.
// They are creation defaults only: changing them never rewrites an existing
// zone. NOTIFY remains the normal fast propagation path; Refresh is the
// independent safety net if a NOTIFY is lost.
type SOADefaults struct {
	TTL         int
	Refresh     int
	Retry       int
	Expire      int
	NegativeTTL int
}

// RecommendedSOADefaults returns Zoneforge's conservative defaults for a
// primary/secondary setup. They favour quick recovery without making normal
// resolver caches unnecessarily short.
func RecommendedSOADefaults() SOADefaults {
	return SOADefaults{
		TTL:         3600,    // 1 hour
		Refresh:     3600,    // 1 hour fallback if NOTIFY is missed
		Retry:       900,     // 15 minutes after a failed refresh
		Expire:      1209600, // 14 days
		NegativeTTL: 600,     // 10 minutes for NXDOMAIN/no-data caching
	}
}

func (d SOADefaults) normalized() SOADefaults {
	defaults := RecommendedSOADefaults()
	if d.TTL < 1 {
		d.TTL = defaults.TTL
	}
	if d.Refresh < 1 {
		d.Refresh = defaults.Refresh
	}
	if d.Retry < 1 {
		d.Retry = defaults.Retry
	}
	if d.Expire < 1 {
		d.Expire = defaults.Expire
	}
	if d.NegativeTTL < 1 {
		d.NegativeTTL = defaults.NegativeTTL
	}
	return d
}

// DefaultSOA builds the SOA content for a newly created zone using the
// recommended Zoneforge defaults.
func DefaultSOA(zone, primaryNS string) string {
	return DefaultSOAWithTimings(zone, primaryNS, RecommendedSOADefaults())
}

// DefaultSOAWithTimings builds the SOA content while keeping timer selection
// outside the PowerDNS client. PowerDNS otherwise writes
// a.misconfigured.dns.server.invalid as the primary nameserver.
func DefaultSOAWithTimings(zone, primaryNS string, timings SOADefaults) string {
	primary := normalize.FQDN(primaryNS)
	hostmaster := "hostmaster." + normalize.FQDN(zone)
	timings = timings.normalized()

	// Serial in the usual date form; PowerDNS raises it on every API change.
	return fmt.Sprintf("%s %s %s %d %d %d %d",
		primary, hostmaster, time.Now().UTC().Format("2006010201"),
		timings.Refresh, timings.Retry, timings.Expire, timings.NegativeTTL)
}

// validateUint checks a numeric field; field is the language pack key of the
// field's name.
func validateUint(ctx context.Context, value string, max uint64, field string) error {
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return errors.New(i18n.TC(ctx, "records.error.field_not_number", i18n.P{"field": i18n.TC(ctx, field)}))
	}
	if parsed > max {
		return errors.New(i18n.TC(ctx, "records.error.field_too_large", i18n.P{"field": i18n.TC(ctx, field), "max": max}))
	}
	return nil
}

func isHex(value string) bool {
	if len(value) == 0 || len(value)%2 != 0 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}
