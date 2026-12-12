package records

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/i18n"
)

// Route 53 does not provide a native BIND export command. The AWS CLI output
// of list-resource-record-sets is therefore a common migration artifact and
// is accepted directly by Zoneforge for ordinary, non-policy RRsets.
type route53Export struct {
	ResourceRecordSets []route53RRset `json:"ResourceRecordSets"`
}

type route53RRset struct {
	Name                 string                  `json:"Name"`
	Type                 string                  `json:"Type"`
	TTL                  int                     `json:"TTL"`
	ResourceRecords      []route53ResourceRecord `json:"ResourceRecords"`
	AliasTarget          *route53AliasTarget     `json:"AliasTarget"`
	SetIdentifier        string                  `json:"SetIdentifier"`
	Weight               *int64                  `json:"Weight"`
	Region               string                  `json:"Region"`
	Failover             string                  `json:"Failover"`
	MultiValueAnswer     *bool                   `json:"MultiValueAnswer"`
	HealthCheckID        string                  `json:"HealthCheckId"`
	GeoLocation          map[string]any          `json:"GeoLocation"`
	GeoProximityLocation map[string]any          `json:"GeoProximityLocation"`
	CidrRoutingConfig    map[string]any          `json:"CidrRoutingConfig"`
}

type route53ResourceRecord struct {
	Value string `json:"Value"`
}

type route53AliasTarget struct {
	DNSName              string `json:"DNSName"`
	HostedZoneID         string `json:"HostedZoneId"`
	EvaluateTargetHealth bool   `json:"EvaluateTargetHealth"`
}

func tryParseStructuredZoneExport(ctx context.Context, content string, options ZoneFileOptions) (*ImportResult, bool) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return nil, false
	}

	if strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, `"ResourceRecordSets"`) {
		return parseRoute53JSON(ctx, trimmed, options), true
	}

	if strings.Contains(trimmed, "kind: dns#resourceRecordSet") &&
		strings.Contains(trimmed, "rrdatas:") {
		return parseGoogleCloudYAML(ctx, trimmed, options), true
	}

	return nil, false
}

func newStructuredImportResult(options ZoneFileOptions, sourceFormat, sourceLabel string) *ImportResult {
	defaultTTL := options.DefaultTTL
	if defaultTTL < 1 {
		defaultTTL = 3600
	}
	return &ImportResult{
		Origin:       normalize.FQDN(options.DefaultOrigin),
		TTL:          defaultTTL,
		SourceFormat: sourceFormat,
		SourceLabel:  sourceLabel,
	}
}

type structuredAccumulator struct {
	result         *ImportResult
	grouped        map[string]*RRset
	order          []string
	mixedTTLWarned map[string]bool
	duplicates     int
}

func newStructuredAccumulator(result *ImportResult) *structuredAccumulator {
	return &structuredAccumulator{
		result:         result,
		grouped:        map[string]*RRset{},
		mixedTTLWarned: map[string]bool{},
	}
}

func (a *structuredAccumulator) add(ctx context.Context, name, recordType string, ttl int, content, location string) {
	name = normalize.FQDN(name)
	recordType = normalize.RecordType(recordType)
	if ttl < 1 {
		ttl = a.result.TTL
		a.result.Warnings = append(a.result.Warnings,
			i18n.TC(ctx, "import.note.ttl_default", i18n.P{"location": location, "seconds": ttl}))
	}

	if err := normalize.ValidateName(name); err != nil {
		a.result.Errors = append(a.result.Errors,
			i18n.TC(ctx, "import.error.name_invalid", i18n.P{"location": location, "name": name, "reason": err.Error()}))
		return
	}

	content = strings.TrimSpace(content)
	if recordType == "TXT" {
		logicalTXT, err := normalize.TXTFromZoneFile(content)
		if err != nil {
			a.result.Errors = append(a.result.Errors,
				i18n.TC(ctx, "import.error.txt_invalid_at", i18n.P{"location": location, "reason": err.Error()}))
			return
		}
		content = logicalTXT
	}
	content = normaliseRData(recordType, content, a.result.Origin)
	if err := ValidateContent(ctx, recordType, content); err != nil {
		a.result.Errors = append(a.result.Errors, fmt.Sprintf("%s: %s", location, err.Error()))
		return
	}

	key := name + "/" + recordType
	if existing, ok := a.grouped[key]; ok {
		if contains(existing.Contents, content) {
			a.duplicates++
			return
		}
		existing.Contents = append(existing.Contents, content)
		if ttl != existing.TTL && !a.mixedTTLWarned[key] {
			a.result.Warnings = append(a.result.Warnings,
				i18n.TC(ctx, "import.note.ttl_differs", i18n.P{"name": normalize.Display(name), "type": recordType}))
			a.mixedTTLWarned[key] = true
		}
		if ttl < existing.TTL {
			existing.TTL = ttl
		}
		return
	}

	a.grouped[key] = &RRset{Name: name, Type: recordType, TTL: ttl, Contents: []string{content}}
	a.order = append(a.order, key)
}

func (a *structuredAccumulator) finish(ctx context.Context) {
	for _, key := range a.order {
		a.result.RRsets = append(a.result.RRsets, *a.grouped[key])
	}
	if a.duplicates > 0 {
		a.result.Normalizations = append(a.result.Normalizations,
			i18n.TC(ctx, "import.note.duplicates_merged", i18n.P{"count": a.duplicates}))
	}
}

func parseRoute53JSON(ctx context.Context, content string, options ZoneFileOptions) *ImportResult {
	result := newStructuredImportResult(options, ZoneFileSourceRoute53, i18n.TC(ctx, "import.format.route53"))
	var export route53Export
	if err := json.Unmarshal([]byte(content), &export); err != nil {
		result.Errors = append(result.Errors, i18n.TC(ctx, "import.error.route53_unreadable", i18n.P{"reason": err.Error()}))
		return result
	}
	if len(export.ResourceRecordSets) == 0 {
		result.Warnings = append(result.Warnings, i18n.TC(ctx, "import.error.route53_empty"))
		return result
	}

	result.Normalizations = append(result.Normalizations, i18n.TC(ctx, "import.note.route53_detected"))
	accumulator := newStructuredAccumulator(result)
	for index, set := range export.ResourceRecordSets {
		location := i18n.TC(ctx, "import.location.route53_rrset", i18n.P{"index": index + 1})
		if strings.TrimSpace(set.Name) == "" || strings.TrimSpace(set.Type) == "" {
			result.Errors = append(result.Errors, i18n.TC(ctx, "import.error.name_or_type_missing", i18n.P{"location": location}))
			continue
		}

		if set.AliasTarget != nil {
			result.Omitted = true
			result.Warnings = append(result.Warnings,
				i18n.TC(ctx, "import.note.route53_alias", i18n.P{"name": normalize.Display(set.Name), "type": normalize.RecordType(set.Type)}))
			continue
		}
		if route53HasPolicy(set) {
			result.Omitted = true
			result.Warnings = append(result.Warnings,
				i18n.TC(ctx, "import.note.route53_policy", i18n.P{"name": normalize.Display(set.Name), "type": normalize.RecordType(set.Type)}))
			continue
		}
		if len(set.ResourceRecords) == 0 {
			result.Omitted = true
			result.Warnings = append(result.Warnings,
				i18n.TC(ctx, "import.note.route53_no_records", i18n.P{"name": normalize.Display(set.Name), "type": normalize.RecordType(set.Type)}))
			continue
		}

		for _, record := range set.ResourceRecords {
			accumulator.add(ctx, set.Name, set.Type, set.TTL, record.Value, location)
		}
	}
	accumulator.finish(ctx)
	return result
}

func route53HasPolicy(set route53RRset) bool {
	if set.SetIdentifier != "" || set.Weight != nil || set.Region != "" || set.Failover != "" || set.HealthCheckID != "" {
		return true
	}
	if set.MultiValueAnswer != nil && *set.MultiValueAnswer {
		return true
	}
	return len(set.GeoLocation) > 0 || len(set.GeoProximityLocation) > 0 || len(set.CidrRoutingConfig) > 0
}

type googleCloudYAMLDocument struct {
	startLine        int
	kind             string
	name             string
	recordType       string
	ttl              int
	rrdatas          []string
	routingPolicy    bool
	unsupportedField string
}

func parseGoogleCloudYAML(ctx context.Context, content string, options ZoneFileOptions) *ImportResult {
	result := newStructuredImportResult(options, ZoneFileSourceGoogleCloud, i18n.TC(ctx, "import.format.google"))
	result.Normalizations = append(result.Normalizations, i18n.TC(ctx, "import.note.google_detected"))

	documents := parseGoogleCloudYAMLDocuments(ctx, content, result)
	accumulator := newStructuredAccumulator(result)
	for index, document := range documents {
		location := i18n.TC(ctx, "import.location.google_document", i18n.P{"index": index + 1})
		if document.startLine > 0 {
			location = i18n.TC(ctx, "import.location.google_document_line", i18n.P{"line": document.startLine})
		}
		if document.kind != "" && document.kind != "dns#resourceRecordSet" {
			result.Omitted = true
			result.Warnings = append(result.Warnings,
				i18n.TC(ctx, "import.note.unknown_kind", i18n.P{"location": location, "kind": document.kind}))
			continue
		}
		if document.routingPolicy || document.unsupportedField != "" {
			result.Omitted = true
			result.Warnings = append(result.Warnings,
				i18n.TC(ctx, "import.note.provider_metadata", i18n.P{"location": location}))
			continue
		}
		if strings.TrimSpace(document.name) == "" || strings.TrimSpace(document.recordType) == "" {
			result.Errors = append(result.Errors, i18n.TC(ctx, "import.error.yaml_name_or_type_missing", i18n.P{"location": location}))
			continue
		}
		if len(document.rrdatas) == 0 {
			result.Omitted = true
			result.Warnings = append(result.Warnings,
				i18n.TC(ctx, "import.note.rrdatas_empty", i18n.P{"location": location}))
			continue
		}
		for _, data := range document.rrdatas {
			accumulator.add(ctx, document.name, document.recordType, document.ttl, data, location)
		}
	}
	accumulator.finish(ctx)
	return result
}

func parseGoogleCloudYAMLDocuments(ctx context.Context, content string, result *ImportResult) []googleCloudYAMLDocument {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	documents := make([]googleCloudYAMLDocument, 0)
	current := googleCloudYAMLDocument{startLine: 1}
	inRRDatas := false

	flush := func() {
		if current.kind == "" && current.name == "" && current.recordType == "" && len(current.rrdatas) == 0 {
			return
		}
		documents = append(documents, current)
	}

	for index, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		lineNumber := index + 1
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == "---" {
			flush()
			current = googleCloudYAMLDocument{startLine: lineNumber + 1}
			inRRDatas = false
			continue
		}

		if inRRDatas && strings.HasPrefix(trimmed, "- ") {
			value, err := parseSimpleYAMLScalar(ctx, strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
			if err != nil {
				result.Errors = append(result.Errors, i18n.TC(ctx, "import.error.yaml_rrdatas_invalid", i18n.P{"line": lineNumber, "reason": err.Error()}))
				continue
			}
			current.rrdatas = append(current.rrdatas, value)
			continue
		}
		inRRDatas = false

		key, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			result.Errors = append(result.Errors, i18n.TC(ctx, "import.error.yaml_no_separator", i18n.P{"line": lineNumber}))
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)

		switch key {
		case "kind":
			parsed, err := parseSimpleYAMLScalar(ctx, value)
			if err != nil {
				result.Errors = append(result.Errors, i18n.TC(ctx, "import.error.yaml_kind_invalid", i18n.P{"line": lineNumber, "reason": err.Error()}))
				continue
			}
			current.kind = parsed
		case "name":
			parsed, err := parseSimpleYAMLScalar(ctx, value)
			if err != nil {
				result.Errors = append(result.Errors, i18n.TC(ctx, "import.error.yaml_name_invalid", i18n.P{"line": lineNumber, "reason": err.Error()}))
				continue
			}
			current.name = parsed
		case "type":
			parsed, err := parseSimpleYAMLScalar(ctx, value)
			if err != nil {
				result.Errors = append(result.Errors, i18n.TC(ctx, "import.error.yaml_type_invalid", i18n.P{"line": lineNumber, "reason": err.Error()}))
				continue
			}
			current.recordType = parsed
		case "ttl":
			parsed, err := strconv.Atoi(strings.Trim(value, "\"'"))
			if err != nil {
				result.Errors = append(result.Errors, i18n.TC(ctx, "import.error.yaml_ttl_invalid", i18n.P{"line": lineNumber, "value": value}))
				continue
			}
			current.ttl = parsed
		case "rrdatas":
			if value == "" {
				inRRDatas = true
				continue
			}
			values, err := parseSimpleYAMLList(ctx, value)
			if err != nil {
				result.Errors = append(result.Errors, i18n.TC(ctx, "import.error.yaml_rrdatas_unreadable", i18n.P{"line": lineNumber, "reason": err.Error()}))
				continue
			}
			current.rrdatas = append(current.rrdatas, values...)
		case "routingPolicy", "routing_policy":
			current.routingPolicy = true
		default:
			// Standard gcloud exports only need the fields above. Nested provider
			// metadata must not be silently flattened into ordinary DNS records.
			if strings.HasPrefix(key, "routing") || strings.HasPrefix(key, "geo") {
				current.unsupportedField = key
			}
		}
	}
	flush()
	return documents
}

func parseSimpleYAMLScalar(ctx context.Context, value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if strings.HasPrefix(value, "\"") {
		parsed, err := strconv.Unquote(value)
		if err != nil {
			return "", err
		}
		return parsed, nil
	}
	if strings.HasPrefix(value, "'") {
		if len(value) < 2 || !strings.HasSuffix(value, "'") {
			return "", errors.New(i18n.TC(ctx, "import.error.unclosed_quote"))
		}
		return strings.ReplaceAll(value[1:len(value)-1], "''", "'"), nil
	}
	return value, nil
}

func parseSimpleYAMLList(ctx context.Context, value string) ([]string, error) {
	value = strings.TrimSpace(value)
	if value == "[]" {
		return nil, nil
	}
	if !strings.HasPrefix(value, "[") || !strings.HasSuffix(value, "]") {
		return nil, errors.New(i18n.TC(ctx, "import.error.yaml_list_expected"))
	}
	inner := strings.TrimSpace(value[1 : len(value)-1])
	if inner == "" {
		return nil, nil
	}

	parts := splitCommaAware(inner)
	values := make([]string, 0, len(parts))
	for _, part := range parts {
		parsed, err := parseSimpleYAMLScalar(ctx, strings.TrimSpace(part))
		if err != nil {
			return nil, err
		}
		values = append(values, parsed)
	}
	return values, nil
}

func splitCommaAware(value string) []string {
	parts := make([]string, 0)
	start := 0
	quote := byte(0)
	escaped := false
	for index := 0; index < len(value); index++ {
		char := value[index]
		if escaped {
			escaped = false
			continue
		}
		if quote == '"' && char == '\\' {
			escaped = true
			continue
		}
		if char == '\'' || char == '"' {
			if quote == 0 {
				quote = char
			} else if quote == char {
				quote = 0
			}
			continue
		}
		if char == ',' && quote == 0 {
			parts = append(parts, value[start:index])
			start = index + 1
		}
	}
	parts = append(parts, value[start:])
	return parts
}
