package maintenance

import (
	"context"
	"testing"
	"time"
)

func TestStatusAtRecurringWindow(t *testing.T) {
	location, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	windows := []Window{{
		ID: "backup", Name: "Nightly backup", Days: []int{0, 1, 2, 3, 4, 5, 6},
		Start: "03:00", DurationMinutes: 60, Enabled: true,
	}}

	now := time.Date(2026, time.October, 6, 3, 30, 0, 0, location)
	status := StatusAt(context.Background(), windows, location, time.Time{}, now)
	if !status.Active || status.Source != "scheduled" || status.Name != "Nightly backup" {
		t.Fatalf("unexpected status: %+v", status)
	}
	if got := status.Until.In(location).Format("15:04"); got != "04:00" {
		t.Fatalf("until = %s, want 04:00", got)
	}
}

func TestStatusAtRecurringWindowAcrossMidnight(t *testing.T) {
	location := time.UTC
	windows := []Window{{
		ID: "late", Name: "Late maintenance", Days: []int{1},
		Start: "23:30", DurationMinutes: 120, Enabled: true,
	}}

	// Tuesday 00:30 belongs to the Monday window.
	now := time.Date(2026, time.October, 6, 0, 30, 0, 0, location)
	status := StatusAt(context.Background(), windows, location, time.Time{}, now)
	if !status.Active || status.Name != "Late maintenance" {
		t.Fatalf("expected previous-day window to be active: %+v", status)
	}
}

func TestManualMaintenanceTakesPrecedence(t *testing.T) {
	now := time.Date(2026, time.October, 6, 3, 30, 0, 0, time.UTC)
	manualUntil := now.Add(2 * time.Hour)
	windows := []Window{{
		ID: "backup", Name: "Nightly backup", Days: []int{2},
		Start: "03:00", DurationMinutes: 60, Enabled: true,
	}}

	status := StatusAt(context.Background(), windows, time.UTC, manualUntil, now)
	if !status.Active || status.Source != "manual" || !status.Until.Equal(manualUntil) {
		t.Fatalf("unexpected status: %+v", status)
	}
}

func TestParseWindowsRejectsInvalidDay(t *testing.T) {
	_, err := ParseWindows(context.Background(), `[{"id":"x","name":"Test","days":[7],"start":"03:00","duration_minutes":60,"enabled":true}]`)
	if err == nil {
		t.Fatal("expected invalid weekday to be rejected")
	}
}
