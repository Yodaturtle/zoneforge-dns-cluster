// Package normalize turns DNS names and record data into one canonical shape.
//
// Without this, "example.org", "example.org." and "EXAMPLE.ORG" are three
// different strings for the same zone, and every comparison between what
// Zoneforge expects and what PowerDNS reports becomes unreliable.
package normalize

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

var (
	ErrEmptyName   = errors.New("name must not be empty")
	ErrLabelLength = errors.New("a label must be between 1 and 63 characters")
	ErrNameLength  = errors.New("a name must not exceed 253 characters")
	ErrBadChar     = errors.New("name contains an unsupported character")
	ErrWhitespace  = errors.New("name must not contain leading or trailing whitespace")
)

// FQDN returns the canonical absolute form: lower case, exactly one trailing
// dot. This is the form PowerDNS uses in its API.
func FQDN(name string) string {
	name = strings.TrimSpace(strings.ToLower(name))
	if name == "" {
		return ""
	}
	if name == "." {
		return "."
	}
	return strings.TrimSuffix(name, ".") + "."
}

// CanonicalZoneName validates a user-supplied zone name and returns the ASCII
// absolute form used by PowerDNS. Unlike FQDN, it never silently trims leading
// or trailing whitespace. Unicode labels are converted to their Punycode form.
func CanonicalZoneName(name string) (string, error) {
	if name == "" {
		return "", ErrEmptyName
	}
	if name != strings.TrimSpace(name) {
		return "", ErrWhitespace
	}

	name = strings.NewReplacer("。", ".", "．", ".", "｡", ".").Replace(strings.ToLower(name))
	if name == "." {
		return "", ErrEmptyName
	}
	if strings.HasSuffix(name, ".") {
		name = strings.TrimSuffix(name, ".")
	}
	if name == "" {
		return "", ErrEmptyName
	}

	labels := strings.Split(name, ".")
	asciiLabels := make([]string, 0, len(labels))
	for _, label := range labels {
		ascii, err := canonicalZoneLabel(label)
		if err != nil {
			return "", err
		}
		asciiLabels = append(asciiLabels, ascii)
	}

	result := strings.Join(asciiLabels, ".") + "."
	if len(result) > 254 {
		return "", ErrNameLength
	}
	return result, nil
}

func canonicalZoneLabel(label string) (string, error) {
	if label == "" {
		return "", fmt.Errorf("%w: %q", ErrLabelLength, label)
	}

	asciiOnly := true
	for _, r := range label {
		if r >= unicode.MaxASCII {
			asciiOnly = false
		}
		if r < unicode.MaxASCII {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return "", fmt.Errorf("%w: %q in %q", ErrBadChar, string(r), label)
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r) && r != '-' {
			return "", fmt.Errorf("%w: %q in %q", ErrBadChar, string(r), label)
		}
	}

	if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
		return "", fmt.Errorf("%w: %q", ErrBadChar, label)
	}

	ascii := label
	if !asciiOnly {
		encoded, err := punycodeEncode([]rune(label))
		if err != nil {
			return "", err
		}
		ascii = "xn--" + encoded
	}
	if len(ascii) == 0 || len(ascii) > 63 {
		return "", fmt.Errorf("%w: %q", ErrLabelLength, label)
	}
	return ascii, nil
}

func punycodeEncode(input []rune) (string, error) {
	const (
		base        int64 = 36
		tMin        int64 = 1
		tMax        int64 = 26
		skew        int64 = 38
		damp        int64 = 700
		initialBias int64 = 72
		initialN    int64 = 128
	)

	var output strings.Builder
	basic := 0
	for _, r := range input {
		if r < unicode.MaxASCII {
			output.WriteRune(r)
			basic++
		}
	}
	if basic > 0 && basic < len(input) {
		output.WriteByte('-')
	}

	n := initialN
	delta := int64(0)
	bias := initialBias
	h := basic
	for h < len(input) {
		m := int64(unicode.MaxRune)
		for _, r := range input {
			cp := int64(r)
			if cp >= n && cp < m {
				m = cp
			}
		}
		if m == int64(unicode.MaxRune) {
			return "", errors.New("punycode: no next code point")
		}
		step := (m - n) * int64(h+1)
		if step < 0 || delta > (1<<62)-1-step {
			return "", errors.New("punycode: overflow")
		}
		delta += step
		n = m

		for _, r := range input {
			cp := int64(r)
			if cp < n {
				delta++
			}
			if cp != n {
				continue
			}

			q := delta
			for k := base; ; k += base {
				t := tMin
				switch {
				case k <= bias+tMin:
					t = tMin
				case k >= bias+tMax:
					t = tMax
				default:
					t = k - bias
				}
				if q < t {
					break
				}
				output.WriteByte(punycodeDigit(t + (q-t)%(base-t)))
				q = (q - t) / (base - t)
			}
			output.WriteByte(punycodeDigit(q))
			bias = adaptPunycode(delta, int64(h+1), h == basic, base, tMin, tMax, skew, damp)
			delta = 0
			h++
		}
		delta++
		n++
	}
	return output.String(), nil
}

func adaptPunycode(delta, points int64, first bool, base, tMin, tMax, skew, damp int64) int64 {
	if first {
		delta /= damp
	} else {
		delta /= 2
	}
	delta += delta / points
	k := int64(0)
	for delta > ((base-tMin)*tMax)/2 {
		delta /= base - tMin
		k += base
	}
	return k + (base-tMin+1)*delta/(delta+skew)
}

func punycodeDigit(value int64) byte {
	if value < 26 {
		return byte('a' + value)
	}
	return byte('0' + (value - 26))
}

// Display returns the form shown to people: no trailing dot, because the root
// is implied everywhere in the interface.
func Display(name string) string {
	name = FQDN(name)
	if name == "." {
		return "."
	}
	return strings.TrimSuffix(name, ".")
}

// ValidateName checks the syntax of a domain name. It deliberately does not
// check whether the name exists or is delegated.
func ValidateName(name string) error {
	fqdn := FQDN(name)
	if fqdn == "" {
		return ErrEmptyName
	}
	if fqdn == "." {
		return nil
	}
	if len(fqdn) > 254 {
		return ErrNameLength
	}

	for _, label := range strings.Split(strings.TrimSuffix(fqdn, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("%w: %q", ErrLabelLength, label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			case c == '*' && len(label) == 1:
				// A wildcard is only meaningful as a whole label.
			default:
				return fmt.Errorf("%w: %q in %q", ErrBadChar, string(c), label)
			}
		}
	}
	return nil
}

// InZone reports whether name belongs to zone. Both are normalised first, so
// the caller does not have to care about trailing dots or case.
func InZone(name, zone string) bool {
	n, z := FQDN(name), FQDN(zone)
	return n == z || strings.HasSuffix(n, "."+z)
}

// RelativeName turns an absolute name into the part the user edits: "www" for
// www.example.org in example.org, and "@" for the zone apex.
func RelativeName(name, zone string) string {
	n, z := FQDN(name), FQDN(zone)
	if n == z {
		return "@"
	}
	if !InZone(n, z) {
		return Display(n)
	}
	return strings.TrimSuffix(strings.TrimSuffix(n, z), ".")
}

// AbsoluteName is the inverse of RelativeName. An empty name or "@" means the
// zone apex; a name that is already absolute is kept.
func AbsoluteName(name, zone string) string {
	name = strings.TrimSpace(strings.ToLower(name))
	z := FQDN(zone)

	if name == "" || name == "@" {
		return z
	}
	if strings.HasSuffix(name, ".") {
		return FQDN(name)
	}
	return name + "." + z
}

// TTL clamps a time to live into a sane range and supplies a default.
//
// Zero is treated as "not set" rather than as a literal zero: a record that
// must never be cached is almost always a mistake, and PowerDNS rejects it in
// the SOA anyway.
func TTL(value, fallback int) int {
	const (
		minTTL = 1
		maxTTL = 2147483647
	)
	if value <= 0 {
		return fallback
	}
	if value < minTTL {
		return minTTL
	}
	if value > maxTTL {
		return maxTTL
	}
	return value
}

// RecordType normalises a record type to upper case.
func RecordType(t string) string { return strings.ToUpper(strings.TrimSpace(t)) }

// TXTToPowerDNS converts the logical TXT value used by Zoneforge into the
// presentation representation accepted by the PowerDNS HTTP API. The API's
// record parser expects TXT RDATA to be a quoted character-string; this is
// deliberately different from how the generic SQL backend can store TXT data.
//
// The complete logical value stays inside one pair of quotes. Zoneforge never
// pre-splits long TXT values into multiple character-strings: PowerDNS performs
// the required 255-byte chunking when it transmits the DNS answer.
func TXTToPowerDNS(value string) string {
	var out strings.Builder
	// Reserve enough room for the common case plus the enclosing quotes.
	out.Grow(len(value) + 2)
	out.WriteByte('"')
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\\':
			out.WriteString(`\\`)
		case '"':
			out.WriteString(`\"`)
		default:
			if value[i] < 0x20 || value[i] == 0x7f {
				fmt.Fprintf(&out, `\%03d`, value[i])
			} else {
				out.WriteByte(value[i])
			}
		}
	}
	out.WriteByte('"')
	return out.String()
}

// TXTFromPowerDNS converts the content returned by PowerDNS into the logical
// TXT value shown and edited by Zoneforge. PowerDNS may return either plain
// content or a quoted presentation with several adjacent character-strings.
func TXTFromPowerDNS(value string) string {
	if strings.HasPrefix(value, `"`) {
		if logical, err := TXTFromZoneFile(value); err == nil {
			return logical
		}
	}
	logical, err := unescapeTXT(value)
	if err != nil {
		// A malformed legacy value must remain visible rather than disappearing
		// from the UI. Saving it again will still go through the normal validator.
		return value
	}
	return logical
}

// TXTFromZoneFile parses the RFC/BIND presentation of a TXT RDATA field and
// returns its logical value. Adjacent character-strings are concatenated with
// no inserted whitespace, as required for values such as DKIM public keys.
func TXTFromZoneFile(value string) (string, error) {
	var out strings.Builder
	for i := 0; ; {
		for i < len(value) && isTXTWhitespace(value[i]) {
			i++
		}
		if i >= len(value) {
			break
		}

		quoted := value[i] == '"'
		if quoted {
			i++
		}
		closed := !quoted
		for i < len(value) {
			if quoted && value[i] == '"' {
				i++
				closed = true
				break
			}
			if !quoted && isTXTWhitespace(value[i]) {
				break
			}
			if value[i] == '\\' {
				decoded, next, err := decodeTXTEscape(value, i)
				if err != nil {
					return "", err
				}
				out.WriteByte(decoded)
				i = next
				continue
			}
			out.WriteByte(value[i])
			i++
		}
		if !closed {
			return "", fmt.Errorf("TXT character-string is missing its closing quote")
		}
		if quoted && i < len(value) && !isTXTWhitespace(value[i]) {
			return "", fmt.Errorf("unexpected character after quoted TXT character-string")
		}
	}
	return out.String(), nil
}

// TXTToZoneFile renders one logical TXT value as a single quoted character-
// string for export. PowerDNS will split long values on the wire; a zone file
// may also contain a long presentation string and lets the receiving parser
// handle its own storage representation.
func TXTToZoneFile(value string) string {
	if value == "" {
		return `""`
	}

	parts := make([]string, 0, (len(value)/255)+1)
	for len(value) > 0 {
		size := len(value)
		if size > 255 {
			size = 255
			// Do not insert presentation syntax in the middle of a UTF-8 rune.
			for size > 0 && size < len(value) && value[size]&0xC0 == 0x80 {
				size--
			}
			if size == 0 {
				size = 255
			}
		}
		parts = append(parts, quoteTXTZoneChunk(value[:size]))
		value = value[size:]
	}
	return strings.Join(parts, " ")
}

func quoteTXTZoneChunk(value string) string {
	var out strings.Builder
	out.WriteByte('"')
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\\':
			out.WriteString(`\\`)
		case '"':
			out.WriteString(`\"`)
		case '\n', '\r', '\t':
			fmt.Fprintf(&out, `\%03d`, value[i])
		default:
			out.WriteByte(value[i])
		}
	}
	out.WriteByte('"')
	return out.String()
}

func unescapeTXT(value string) (string, error) {
	var out strings.Builder
	for i := 0; i < len(value); {
		if value[i] != '\\' {
			out.WriteByte(value[i])
			i++
			continue
		}
		decoded, next, err := decodeTXTEscape(value, i)
		if err != nil {
			return "", err
		}
		out.WriteByte(decoded)
		i = next
	}
	return out.String(), nil
}

func decodeTXTEscape(value string, slash int) (byte, int, error) {
	if slash+1 >= len(value) {
		return 0, slash, fmt.Errorf("TXT escape ends after backslash")
	}
	if slash+3 < len(value) &&
		value[slash+1] >= '0' && value[slash+1] <= '9' &&
		value[slash+2] >= '0' && value[slash+2] <= '9' &&
		value[slash+3] >= '0' && value[slash+3] <= '9' {
		n, err := strconv.Atoi(value[slash+1 : slash+4])
		if err != nil || n > 255 {
			return 0, slash, fmt.Errorf("invalid TXT decimal escape")
		}
		return byte(n), slash + 4, nil
	}
	return value[slash+1], slash + 2, nil
}

func isTXTWhitespace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}
