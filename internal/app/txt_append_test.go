package app

import (
	"reflect"
	"testing"
)

func TestMergeTXTValuesPreservesExistingRecords(t *testing.T) {
	existing := []string{
		"v=spf1 include:_spf.example.net -all",
		"google-site-verification=old-token",
	}
	added := []string{
		"MS=ms12345678",
	}

	got := mergeTXTValues(existing, added)
	want := []string{
		"v=spf1 include:_spf.example.net -all",
		"google-site-verification=old-token",
		"MS=ms12345678",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("TXT append changed existing values: got %#v, want %#v", got, want)
	}
}

func TestMergeTXTValuesDoesNotDuplicateIdenticalValues(t *testing.T) {
	existing := []string{"v=spf1 -all"}
	added := []string{"v=spf1 -all", "verification=abc", "verification=abc"}

	got := mergeTXTValues(existing, added)
	want := []string{"v=spf1 -all", "verification=abc"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("TXT append did not de-duplicate exact values: got %#v, want %#v", got, want)
	}
}
