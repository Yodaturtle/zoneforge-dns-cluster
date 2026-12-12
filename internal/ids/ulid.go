// Package ids generates the identifiers used for every database row.
//
// ULIDs rather than auto-increment keys: they are portable across SQLite,
// PostgreSQL and MySQL, they sort chronologically, and an id can be created
// before the row is written - which matters for audit entries that reference
// an object created in the same transaction.
package ids

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Crockford base32: no I, L, O or U, so an id cannot be misread out loud.
const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// Length of a ULID in its canonical text form: 10 characters of timestamp
// plus 16 characters of randomness.
const Length = 26

// New returns a new ULID for the current time.
func New() string { return NewAt(time.Now()) }

// NewAt returns a ULID carrying the given timestamp. Only tests should need
// to pin the time.
func NewAt(t time.Time) string {
	var raw [16]byte

	ms := uint64(t.UTC().UnixMilli())
	raw[0] = byte(ms >> 40)
	raw[1] = byte(ms >> 32)
	raw[2] = byte(ms >> 24)
	raw[3] = byte(ms >> 16)
	raw[4] = byte(ms >> 8)
	raw[5] = byte(ms)

	if _, err := rand.Read(raw[6:]); err != nil {
		// crypto/rand failing means the system is unusable; continuing with
		// predictable ids would be worse than stopping.
		panic(fmt.Sprintf("ids: no entropy available: %v", err))
	}

	return encode(raw)
}

// encode writes the 128 bits as 26 base32 characters, five bits at a time.
func encode(raw [16]byte) string {
	var out [Length]byte
	for i := 0; i < Length; i++ {
		bitPos := i * 5
		out[i] = alphabet[extract(raw, bitPos)]
	}
	return string(out[:])
}

// extract reads five bits starting at bitPos. 26 characters carry 130 bits
// while a ULID is 128 bits wide, so the first character has only three
// significant bits and the two leading padding bits read as zero.
func extract(raw [16]byte, bitPos int) byte {
	var value uint16
	for i := 0; i < 5; i++ {
		pos := bitPos + i - 2 // shift so the last character ends on bit 127
		value <<= 1
		if pos >= 0 && pos < 128 && raw[pos/8]&(1<<(7-uint(pos%8))) != 0 {
			value |= 1
		}
	}
	return byte(value & 0x1f)
}

var ErrInvalid = errors.New("not a valid identifier")

// Valid reports whether s looks like an identifier this package produced.
// Used to reject obviously malformed input before it reaches a query.
func Valid(s string) bool {
	if len(s) != Length {
		return false
	}
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(alphabet, s[i]) < 0 {
			return false
		}
	}
	return true
}
