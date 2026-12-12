package records

import (
	"bufio"
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/i18n"
)

const (
	ZoneFileSourceBIND        = "bind"
	ZoneFileSourceZoneforge   = "zoneforge"
	ZoneFileSourceCloudflare  = "cloudflare"
	ZoneFileSourceAzure       = "azure_dns"
	ZoneFileSourceRoute53     = "route53_json"
	ZoneFileSourceGoogleCloud = "google_cloud_yaml"
	cloudflareAutoTTL         = 300
)

// RRset is one record set in the form Zoneforge passes around.
type RRset struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	TTL      int      `json:"ttl"`
	Contents []string `json:"contents"`
}

// ZoneFileOptions controls compatibility behaviour without changing the
// semantics of the long-standing ParseZoneFile wrapper.
type ZoneFileOptions struct {
	DefaultOrigin string
	DefaultTTL    int
}

// ImportResult reports what a zone file contained, including what could not be
// used. Import is deliberately not all-or-nothing at parse time: an operator
// wants to see which three lines are broken, not just that something is.
type ImportResult struct {
	Origin         string   `json:"origin"`
	TTL            int      `json:"default_ttl"`
	RRsets         []RRset  `json:"rrsets"`
	Warnings       []string `json:"warnings"`
	Errors         []string `json:"errors"`
	Normalizations []string `json:"normalizations"`
	SourceFormat   string   `json:"source_format"`
	SourceLabel    string   `json:"source_label"`
	Omitted        bool     `json:"omitted"`
}

// ParseZoneFile keeps the original parser API for callers and tests that rely
// on the historical 3600 second fallback TTL.
func ParseZoneFile(ctx context.Context, content, defaultOrigin string) *ImportResult {
	return ParseZoneFileWithOptions(ctx, content, ZoneFileOptions{
		DefaultOrigin: defaultOrigin,
		DefaultTTL:    3600,
	})
}

// ParseZoneFileWithOptions reads a BIND-style zone file and applies narrowly
// scoped compatibility rules for known provider exports.
//
// Supported syntax covers normal exports: $ORIGIN, $TTL, parenthesised
// records, relative names, @ for the apex and blank-owner continuation.
// Unsupported directives are surfaced explicitly so a partial import cannot
// look deceptively complete.
func ParseZoneFileWithOptions(ctx context.Context, content string, options ZoneFileOptions) *ImportResult {
	hadBOM := strings.HasPrefix(content, "\uFEFF")
	content = strings.TrimPrefix(content, "\uFEFF")

	if structured, ok := tryParseStructuredZoneExport(ctx, content, options); ok {
		if hadBOM {
			structured.Normalizations = append(structured.Normalizations, i18n.TC(ctx, "import.note.bom_removed"))
		}
		return structured
	}

	defaultTTL := options.DefaultTTL
	if defaultTTL < 1 {
		defaultTTL = 3600
	}

	sourceFormat, sourceLabel, cloudflareTags, cloudflareProxied, cloudflareFlatten := detectZoneFileSource(ctx, content)
	result := &ImportResult{
		Origin:       normalize.FQDN(options.DefaultOrigin),
		TTL:          defaultTTL,
		SourceFormat: sourceFormat,
		SourceLabel:  sourceLabel,
	}
	if hadBOM {
		result.Normalizations = append(result.Normalizations, i18n.TC(ctx, "import.note.bom_removed"))
	}
	if sourceFormat == ZoneFileSourceCloudflare {
		result.Normalizations = append(result.Normalizations, i18n.TC(ctx, "import.note.cloudflare_detected"))
		if cloudflareTags > 0 {
			result.Normalizations = append(result.Normalizations,
				i18n.TC(ctx, "import.note.cloudflare_comments", i18n.P{"count": cloudflareTags}))
		}
		if cloudflareProxied > 0 {
			result.Warnings = append(result.Warnings,
				i18n.TC(ctx, "import.note.cloudflare_proxied", i18n.P{"count": cloudflareProxied}))
		}
		if cloudflareFlatten > 0 {
			result.Warnings = append(result.Warnings,
				i18n.TC(ctx, "import.note.cloudflare_flattening", i18n.P{"count": cloudflareFlatten}))
		}
	}

	grouped := map[string]*RRset{}
	mixedTTLWarned := map[string]bool{}
	var order []string

	origin := result.Origin
	ttl := result.TTL
	lastOwner := origin
	autoTTLNormalizations := 0
	apexOwnerNormalizations := 0
	duplicateValues := 0

	scanner := bufio.NewScanner(strings.NewReader(content))
	// Zone files with long DKIM keys exceed the default 64k token size.
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	lineNumber := 0
	logicalStartLine := 0
	var pending strings.Builder
	parenDepth := 0

	for scanner.Scan() {
		lineNumber++
		line := stripComment(scanner.Text())

		if strings.TrimSpace(line) == "" && parenDepth == 0 {
			continue
		}

		opens, closes := groupingParenCounts(line)
		if parenDepth == 0 {
			logicalStartLine = lineNumber
			pending.Reset()
			pending.WriteString(line)
		} else {
			pending.WriteString(" ")
			pending.WriteString(strings.TrimSpace(line))
		}

		parenDepth += opens - closes
		if parenDepth < 0 {
			result.Errors = append(result.Errors,
				i18n.TC(ctx, "import.error.unexpected_paren", i18n.P{"line": lineNumber}))
			parenDepth = 0
		}
		if parenDepth > 0 {
			continue
		}

		logical := removeGroupingParens(pending.String())
		pending.Reset()

		if strings.TrimSpace(logical) == "" {
			continue
		}

		// Directives.
		if strings.HasPrefix(strings.TrimSpace(logical), "$") {
			fields := strings.Fields(logical)
			directive := strings.ToUpper(fields[0])
			switch directive {
			case "$ORIGIN":
				if len(fields) < 2 {
					result.Errors = append(result.Errors,
						i18n.TC(ctx, "import.error.origin_missing", i18n.P{"line": logicalStartLine}))
					continue
				}
				candidate := fields[1]
				if !strings.HasSuffix(candidate, ".") {
					targetOrigin := normalize.FQDN(options.DefaultOrigin)
					if targetOrigin != "" && strings.EqualFold(strings.TrimSuffix(candidate, "."), strings.TrimSuffix(targetOrigin, ".")) {
						candidate = targetOrigin
						result.Normalizations = append(result.Normalizations, i18n.TC(ctx, "import.note.origin_relative"))
					} else {
						candidate = absolute(candidate, origin)
					}
				} else {
					candidate = normalize.FQDN(candidate)
				}
				if err := normalize.ValidateName(candidate); err != nil {
					result.Errors = append(result.Errors,
						i18n.TC(ctx, "import.error.origin_invalid", i18n.P{"line": logicalStartLine, "reason": err.Error()}))
					continue
				}
				origin = candidate
				if result.Origin == "" || result.Origin == "." {
					result.Origin = origin
				}

			case "$TTL":
				if len(fields) < 2 {
					result.Errors = append(result.Errors,
						i18n.TC(ctx, "import.error.ttl_missing", i18n.P{"line": logicalStartLine}))
					continue
				}
				parsed, err := parseTTL(fields[1])
				if err != nil {
					result.Errors = append(result.Errors,
						i18n.TC(ctx, "import.error.ttl_invalid", i18n.P{"line": logicalStartLine, "value": fields[1]}))
					continue
				}
				parsed, normalized := normalizeProviderTTL(parsed, sourceFormat, defaultTTL)
				if normalized {
					autoTTLNormalizations++
				}
				if parsed < 1 {
					parsed = defaultTTL
					result.Warnings = append(result.Warnings,
						i18n.TC(ctx, "import.note.ttl_zero", i18n.P{"line": logicalStartLine, "seconds": parsed}))
				}
				ttl = parsed
				result.TTL = parsed

			case "$INCLUDE":
				result.Omitted = true
				result.Warnings = append(result.Warnings,
					i18n.TC(ctx, "import.note.include_unsupported", i18n.P{"line": logicalStartLine}))

			case "$GENERATE":
				result.Omitted = true
				result.Warnings = append(result.Warnings,
					i18n.TC(ctx, "import.note.generate_unsupported", i18n.P{"line": logicalStartLine}))

			default:
				result.Omitted = true
				result.Warnings = append(result.Warnings,
					i18n.TC(ctx, "import.note.unknown_directive", i18n.P{"line": logicalStartLine, "directive": fields[0]}))
			}
			continue
		}

		// A line starting with whitespace reuses the previous owner name.
		ownerOmitted := logical[0] == ' ' || logical[0] == '\t'

		tokens := tokenizeZoneLine(logical)
		if len(tokens) == 0 {
			continue
		}

		position := 0
		owner := lastOwner
		if !ownerOmitted {
			var normalizedApex bool
			owner, normalizedApex = absoluteOwner(tokens[position].text, origin, sourceFormat)
			if normalizedApex {
				apexOwnerNormalizations++
			}
			lastOwner = owner
			position++
		}

		recordTTL := ttl
		recordType := ""

		// TTL and class may appear in either order, and both are optional.
		for position < len(tokens) {
			candidate := strings.ToUpper(tokens[position].text)
			if candidate == "IN" {
				position++
				continue
			}
			if parsed, err := parseTTL(tokens[position].text); err == nil {
				var normalized bool
				parsed, normalized = normalizeProviderTTL(parsed, sourceFormat, defaultTTL)
				if normalized {
					autoTTLNormalizations++
				}
				if parsed < 1 {
					parsed = defaultTTL
					result.Warnings = append(result.Warnings,
						i18n.TC(ctx, "import.note.ttl_zero", i18n.P{"line": logicalStartLine, "seconds": parsed}))
				}
				recordTTL = parsed
				position++
				continue
			}
			recordType = candidate
			position++
			break
		}

		if recordType == "" || position >= len(tokens) {
			result.Errors = append(result.Errors,
				i18n.TC(ctx, "import.error.incomplete_entry", i18n.P{"line": logicalStartLine}))
			continue
		}

		// Preserve the exact RDATA presentation from the first data token onward.
		// In particular, strings.Fields must never collapse whitespace inside a
		// quoted TXT character-string.
		data := strings.TrimSpace(logical[tokens[position].start:])
		if recordType == "TXT" {
			logicalTXT, err := normalize.TXTFromZoneFile(data)
			if err != nil {
				result.Errors = append(result.Errors,
					i18n.TC(ctx, "import.error.txt_invalid", i18n.P{"line": logicalStartLine, "reason": err.Error()}))
				continue
			}
			data = logicalTXT
		}
		data = normaliseRData(recordType, data, origin)

		if err := ValidateContent(ctx, recordType, data); err != nil {
			result.Errors = append(result.Errors, i18n.TC(ctx, "import.error.line", i18n.P{"line": logicalStartLine, "reason": err.Error()}))
			continue
		}

		key := owner + "/" + recordType
		if existing, ok := grouped[key]; ok {
			if contains(existing.Contents, data) {
				duplicateValues++
				continue
			}
			existing.Contents = append(existing.Contents, data)
			if recordTTL != existing.TTL && !mixedTTLWarned[key] {
				result.Warnings = append(result.Warnings,
					i18n.TC(ctx, "import.note.ttl_differs", i18n.P{"name": normalize.Display(owner), "type": recordType}))
				mixedTTLWarned[key] = true
			}
			if recordTTL < existing.TTL {
				existing.TTL = recordTTL
			}
			continue
		}

		grouped[key] = &RRset{
			Name: owner, Type: recordType, TTL: recordTTL, Contents: []string{data},
		}
		order = append(order, key)
	}

	if err := scanner.Err(); err != nil {
		result.Errors = append(result.Errors, i18n.TC(ctx, "import.error.file_incomplete", i18n.P{"reason": err.Error()}))
	}
	if parenDepth != 0 {
		result.Errors = append(result.Errors,
			i18n.TC(ctx, "import.error.paren_unclosed", i18n.P{"line": logicalStartLine}))
	}

	if autoTTLNormalizations > 0 {
		result.Normalizations = append(result.Normalizations,
			i18n.TC(ctx, "import.note.cloudflare_auto_ttl", i18n.P{"count": autoTTLNormalizations, "seconds": cloudflareAutoTTL}))
	}
	if apexOwnerNormalizations > 0 {
		result.Normalizations = append(result.Normalizations,
			i18n.TC(ctx, "import.note.cloudflare_apex", i18n.P{"count": apexOwnerNormalizations}))
	}
	if duplicateValues > 0 {
		result.Normalizations = append(result.Normalizations,
			i18n.TC(ctx, "import.note.duplicates_merged", i18n.P{"count": duplicateValues}))
	}

	for _, key := range order {
		result.RRsets = append(result.RRsets, *grouped[key])
	}
	return result
}

type zoneToken struct {
	text  string
	start int
}

// tokenizeZoneLine finds whitespace-delimited master-file tokens while keeping
// quoted character-strings together. The start offsets let the parser preserve
// the original RDATA presentation instead of reconstructing it lossy.
func tokenizeZoneLine(line string) []zoneToken {
	var tokens []zoneToken
	for i := 0; i < len(line); {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r' || line[i] == '\n') {
			i++
		}
		if i >= len(line) {
			break
		}
		start := i
		inQuotes := false
		for i < len(line) {
			if line[i] == '"' && !isEscaped(line, i) {
				inQuotes = !inQuotes
				i++
				continue
			}
			if !inQuotes && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r' || line[i] == '\n') {
				break
			}
			i++
		}
		tokens = append(tokens, zoneToken{text: line[start:i], start: start})
	}
	return tokens
}

func detectZoneFileSource(ctx context.Context, content string) (format, label string, tags, proxied, flatten int) {
	format = ZoneFileSourceBIND
	label = i18n.TC(ctx, "import.format.bind")

	zoneforgeExport := false
	azureExport := false
	cloudflareExport := false

	for _, line := range strings.Split(content, "\n") {
		lowerComment := strings.ToLower(commentText(line))
		if strings.Contains(lowerComment, "export aus zoneforge") || strings.Contains(lowerComment, "export from zoneforge") {
			zoneforgeExport = true
		}
		if strings.Contains(lowerComment, "exported zone file from azure dns") {
			azureExport = true
		}
		if !strings.Contains(lowerComment, "cf_tags=") {
			continue
		}

		cloudflareExport = true
		tags++
		if strings.Contains(lowerComment, "cf-proxied:true") {
			proxied++
		}
		if strings.Contains(lowerComment, "cf-flatten-cname") {
			flatten++
		}
	}

	switch {
	case cloudflareExport:
		format = ZoneFileSourceCloudflare
		label = i18n.TC(ctx, "import.format.cloudflare")
	case zoneforgeExport:
		format = ZoneFileSourceZoneforge
		label = i18n.TC(ctx, "import.format.zoneforge")
	case azureExport:
		format = ZoneFileSourceAzure
		label = i18n.TC(ctx, "import.format.azure")
	}

	return format, label, tags, proxied, flatten
}

func normalizeProviderTTL(ttl int, sourceFormat string, fallback int) (int, bool) {
	if sourceFormat == ZoneFileSourceCloudflare && ttl == 1 {
		return cloudflareAutoTTL, true
	}
	if ttl < 1 {
		return fallback, false
	}
	return ttl, false
}

// normaliseRData turns relative names inside record data into absolute ones.
// A relative target in an imported file is the single most common reason an
// import looks fine and resolves wrong.
func normaliseRData(recordType, data, origin string) string {
	switch recordType {
	case "CNAME", "NS", "PTR", "ALIAS", "DNAME":
		return absolute(data, origin)

	case "MX":
		fields := strings.Fields(data)
		if len(fields) == 2 {
			return fields[0] + " " + absolute(fields[1], origin)
		}

	case "SRV":
		fields := strings.Fields(data)
		if len(fields) == 4 {
			return strings.Join(fields[:3], " ") + " " + absolute(fields[3], origin)
		}

	case "SVCB", "HTTPS":
		fields := strings.Fields(data)
		if len(fields) >= 2 {
			fields[1] = absolute(fields[1], origin)
			return strings.Join(fields, " ")
		}

	case "AFSDB", "RT", "KX":
		fields := strings.Fields(data)
		if len(fields) == 2 {
			return fields[0] + " " + absolute(fields[1], origin)
		}

	case "RP", "MINFO":
		fields := strings.Fields(data)
		if len(fields) == 2 {
			return absolute(fields[0], origin) + " " + absolute(fields[1], origin)
		}

	case "SOA":
		fields := strings.Fields(data)
		if len(fields) >= 2 {
			fields[0] = absolute(fields[0], origin)
			fields[1] = absolute(fields[1], origin)
			return strings.Join(fields, " ")
		}
	}
	return data
}

func absoluteOwner(name, origin, sourceFormat string) (string, bool) {
	name = strings.TrimSpace(name)
	if sourceFormat == ZoneFileSourceCloudflare &&
		!strings.HasSuffix(name, ".") &&
		strings.EqualFold(name, strings.TrimSuffix(normalize.FQDN(origin), ".")) {
		return normalize.FQDN(origin), true
	}
	return absolute(name, origin), false
}

func absolute(name, origin string) string {
	name = strings.TrimSpace(name)
	switch {
	case name == "@" || name == "":
		return normalize.FQDN(origin)
	case strings.HasSuffix(name, "."):
		return normalize.FQDN(name)
	default:
		return normalize.FQDN(name + "." + strings.TrimSuffix(origin, "."))
	}
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func isEscaped(value string, index int) bool {
	backslashes := 0
	for i := index - 1; i >= 0 && value[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 == 1
}

func commentText(line string) string {
	inQuotes := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			if !isEscaped(line, i) {
				inQuotes = !inQuotes
			}
		case ';':
			if !inQuotes && !isEscaped(line, i) {
				return line[i+1:]
			}
		}
	}
	return ""
}

func stripComment(line string) string {
	inQuotes := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			if !isEscaped(line, i) {
				inQuotes = !inQuotes
			}
		case ';':
			if !inQuotes && !isEscaped(line, i) {
				return line[:i]
			}
		}
	}
	return line
}

func groupingParenCounts(line string) (opens, closes int) {
	inQuotes := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			if !isEscaped(line, i) {
				inQuotes = !inQuotes
			}
		case '(':
			if !inQuotes && !isEscaped(line, i) {
				opens++
			}
		case ')':
			if !inQuotes && !isEscaped(line, i) {
				closes++
			}
		}
	}
	return opens, closes
}

func removeGroupingParens(line string) string {
	var out strings.Builder
	inQuotes := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch c {
		case '"':
			if !isEscaped(line, i) {
				inQuotes = !inQuotes
			}
			out.WriteByte(c)
		case '(', ')':
			if !inQuotes && !isEscaped(line, i) {
				out.WriteByte(' ')
			} else {
				out.WriteByte(c)
			}
		default:
			out.WriteByte(c)
		}
	}
	return out.String()
}

// parseTTL accepts both plain seconds and the 1h/30m/7d notation.
func parseTTL(value string) (int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, fmt.Errorf("empty")
	}

	if seconds, err := strconv.Atoi(value); err == nil {
		if seconds < 0 {
			return 0, fmt.Errorf("negative")
		}
		return seconds, nil
	}

	units := map[byte]int{'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}
	total := 0
	current := 0
	seen := false

	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c >= '0' && c <= '9':
			current = current*10 + int(c-'0')
			seen = true
		default:
			multiplier, ok := units[lower(c)]
			if !ok || !seen {
				return 0, fmt.Errorf("not a duration")
			}
			total += current * multiplier
			current = 0
			seen = false
		}
	}
	if seen {
		total += current
	}
	if total == 0 {
		return 0, fmt.Errorf("not a duration")
	}
	return total, nil
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

// WriteZoneFile renders record sets as a zone file.
//
// The output is meant to be readable and to survive a round trip through this
// package - it is an export for humans and for other name servers, not a
// byte-exact reproduction of whatever the zone once looked like.
func WriteZoneFile(origin string, ttl int, sets []RRset) string {
	origin = normalize.FQDN(origin)
	if ttl <= 0 {
		ttl = 3600
	}

	var out strings.Builder
	fmt.Fprintf(&out, "; Export from Zoneforge\n")
	fmt.Fprintf(&out, "$ORIGIN %s\n", origin)
	fmt.Fprintf(&out, "$TTL %d\n\n", ttl)

	// SOA first, then NS at the apex, then everything else by name. That is
	// the order a person expects to read.
	sorted := make([]RRset, len(sets))
	copy(sorted, sets)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sortKey(sorted[i], origin) < sortKey(sorted[j], origin)
	})

	for _, set := range sorted {
		name := normalize.RelativeName(set.Name, origin)
		for _, content := range set.Contents {
			renderedContent := content
			if normalize.RecordType(set.Type) == "TXT" {
				renderedContent = normalize.TXTToZoneFile(content)
			}
			fmt.Fprintf(&out, "%-24s %-7d IN %-7s %s\n", name, set.TTL, set.Type, renderedContent)
		}
	}

	return out.String()
}

func sortKey(set RRset, origin string) string {
	isApex := normalize.FQDN(set.Name) == origin

	rank := "5"
	switch {
	case set.Type == "SOA":
		rank = "0"
	case set.Type == "NS" && isApex:
		rank = "1"
	case isApex:
		rank = "2"
	}

	// Reversed labels make subdomains of the same parent sort together.
	labels := strings.Split(normalize.RelativeName(set.Name, origin), ".")
	for i, j := 0, len(labels)-1; i < j; i, j = i+1, j-1 {
		labels[i], labels[j] = labels[j], labels[i]
	}

	return rank + "\x00" + strings.Join(labels, ".") + "\x00" + set.Type
}
