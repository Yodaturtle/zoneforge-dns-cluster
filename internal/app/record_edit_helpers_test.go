package app

import (
	"testing"
)

func TestRRsetIdentityChanged(t *testing.T) {
	if rrsetIdentityChanged(rrsetRequest{Name: "www", Type: "A"}) {
		t.Fatal("request without original identity must remain backwards compatible")
	}
	if rrsetIdentityChanged(rrsetRequest{Name: "www", Type: "A", OriginalName: "www", OriginalType: "a"}) {
		t.Fatal("case-only type differences must not count as a move")
	}
	if !rrsetIdentityChanged(rrsetRequest{Name: "api", Type: "A", OriginalName: "www", OriginalType: "A"}) {
		t.Fatal("renaming a record must be detected")
	}
	if !rrsetIdentityChanged(rrsetRequest{Name: "www", Type: "AAAA", OriginalName: "www", OriginalType: "A"}) {
		t.Fatal("changing a record type must be detected")
	}
}
