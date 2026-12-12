package app

import (
	"context"
	"testing"

	"zoneforge/internal/dns/powerdns"
)

func TestReplaceTXTValueInRecordsKeepsSiblings(t *testing.T) {
	existing := []powerdns.Record{
		{Content: `"MS=ms12054228"`},
		{Content: `"v=spf1 include:_spf.example.net -all"`, Disabled: true},
	}

	got, err := replaceTXTValueInRecords(context.Background(), existing, "MS=ms12054228", []string{"MS=ms99999999"})
	if err != nil {
		t.Fatalf("replaceTXTValueInRecords returned error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 TXT records, got %d", len(got))
	}
	if got[0].Content != `"MS=ms99999999"` {
		t.Fatalf("unexpected replacement content: %q", got[0].Content)
	}
	if got[1].Content != existing[1].Content || got[1].Disabled != existing[1].Disabled {
		t.Fatalf("sibling TXT record was changed: %#v", got[1])
	}
}

func TestReplaceTXTValueInRecordsCanDeleteOneValue(t *testing.T) {
	existing := []powerdns.Record{
		{Content: `"MS=ms12054228"`},
		{Content: `"v=spf1 include:_spf.example.net -all"`},
	}

	got, err := replaceTXTValueInRecords(context.Background(), existing, "MS=ms12054228", nil)
	if err != nil {
		t.Fatalf("replaceTXTValueInRecords returned error: %v", err)
	}
	if len(got) != 1 || got[0].Content != existing[1].Content {
		t.Fatalf("expected only the SPF sibling to remain, got %#v", got)
	}
}

func TestReplaceTXTValueInRecordsRejectsStaleOriginal(t *testing.T) {
	existing := []powerdns.Record{{Content: `"v=spf1 -all"`}}
	if _, err := replaceTXTValueInRecords(context.Background(), existing, "MS=old", []string{"MS=new"}); err == nil {
		t.Fatal("expected stale original TXT value to be rejected")
	}
}

func TestReplaceTXTValueInRecordsRejectsDuplicateReplacement(t *testing.T) {
	existing := []powerdns.Record{
		{Content: `"MS=ms12054228"`},
		{Content: `"v=spf1 -all"`},
	}
	if _, err := replaceTXTValueInRecords(context.Background(), existing, "MS=ms12054228", []string{"v=spf1 -all"}); err == nil {
		t.Fatal("expected duplicate TXT replacement to be rejected")
	}
}
