package ids

import (
	"testing"
	"time"
)

// Known ULID test vector: this timestamp must encode to this prefix, or our
// encoding is not compatible with anything else that reads ULIDs.
func TestTimestampPrefixMatchesSpecification(t *testing.T) {
	at := time.UnixMilli(1469918176385).UTC()

	got := NewAt(at)

	if got[:10] != "01ARYZ6S41" {
		t.Fatalf("expected timestamp prefix 01ARYZ6S41, got %s", got[:10])
	}
}

func TestNewHasCorrectLengthAndAlphabet(t *testing.T) {
	id := New()

	if len(id) != Length {
		t.Fatalf("expected %d characters, got %d", Length, len(id))
	}
	if !Valid(id) {
		t.Fatalf("generated id is rejected by Valid: %s", id)
	}
}

func TestIdsAreUnique(t *testing.T) {
	seen := make(map[string]struct{}, 1000)
	for i := 0; i < 1000; i++ {
		id := New()
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate id after %d draws: %s", i, id)
		}
		seen[id] = struct{}{}
	}
}

// Chronological sortability is the reason for choosing ULIDs; without it an
// audit log ordered by id would be meaningless.
func TestIdsSortChronologically(t *testing.T) {
	early := NewAt(time.UnixMilli(1000))
	late := NewAt(time.UnixMilli(2000))

	if !(early < late) {
		t.Fatalf("expected %s to sort before %s", early, late)
	}
}

func TestValidRejectsMalformedInput(t *testing.T) {
	cases := map[string]string{
		"too short":          "01ARYZ6S41",
		"too long":           "01ARYZ6S41ZZZZZZZZZZZZZZZZZ",
		"ambiguous letter":   "01ARYZ6S41ZZZZZZZZZZZZZZZI",
		"lowercase":          "01aryz6s41zzzzzzzzzzzzzzzz",
		"empty":              "",
		"sql injection bait": "' OR 1=1 --              ",
	}

	for name, input := range cases {
		if Valid(input) {
			t.Errorf("%s: expected %q to be rejected", name, input)
		}
	}
}
