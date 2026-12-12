package dnssec

import "testing"

// PowerDNS publishes several digest types per key; a parent normally carries
// only one of them. One overlap is a valid chain.
func TestMatchesAcceptsASingleOverlap(t *testing.T) {
	zone := []string{
		"12345 13 1 aabbcc",
		"12345 13 2 ddeeff",
	}
	parent := []string{"12345 13 2 DDEEFF"}

	if !matches(zone, parent) {
		t.Fatal("a matching DS with different case should count as a match")
	}
}

func TestMatchesRejectsUnrelatedDS(t *testing.T) {
	if matches([]string{"12345 13 2 ddeeff"}, []string{"54321 13 2 001122"}) {
		t.Fatal("a DS from a different key must not count as a match")
	}
}

func TestMatchesIgnoresWhitespaceDifferences(t *testing.T) {
	if !matches([]string{"12345  13   2  ddeeff"}, []string{"12345 13 2 ddeeff"}) {
		t.Fatal("extra whitespace should not break the comparison")
	}
}

func TestEmptyParentIsNotAMatch(t *testing.T) {
	if matches([]string{"12345 13 2 ddeeff"}, nil) {
		t.Fatal("no parent DS means no chain of trust")
	}
}
