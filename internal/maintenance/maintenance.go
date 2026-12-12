// Package maintenance evaluates recurring and temporary maintenance windows.
package maintenance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"zoneforge/internal/i18n"
)

const (
	MaxWindows         = 50
	MaxDurationMinutes = 7 * 24 * 60
)

// Window describes a recurring weekly maintenance period.
type Window struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Days            []int  `json:"days"`
	Start           string `json:"start"`
	DurationMinutes int    `json:"duration_minutes"`
	Enabled         bool   `json:"enabled"`
}

// Status describes whether maintenance is active at a specific instant.
type Status struct {
	Active bool      `json:"active"`
	Source string    `json:"source,omitempty"`
	Name   string    `json:"name,omitempty"`
	Until  time.Time `json:"until,omitempty"`
}

// ParseWindows validates and normalizes a JSON encoded list of maintenance windows.
func ParseWindows(ctx context.Context, raw string) ([]Window, error) {
	if strings.TrimSpace(raw) == "" {
		return []Window{}, nil
	}

	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	decoder.DisallowUnknownFields()

	var windows []Window
	if err := decoder.Decode(&windows); err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.TC(ctx, "maintenance.error.unreadable"), err)
	}
	if len(windows) > MaxWindows {
		return nil, errors.New(i18n.TC(ctx, "maintenance.error.too_many", i18n.P{"max": MaxWindows}))
	}

	seenIDs := map[string]bool{}
	for index := range windows {
		window := &windows[index]
		window.ID = strings.TrimSpace(window.ID)
		window.Name = strings.TrimSpace(window.Name)
		window.Start = strings.TrimSpace(window.Start)

		if window.ID == "" {
			return nil, errors.New(i18n.TC(ctx, "maintenance.error.id_missing", i18n.P{"number": index + 1}))
		}
		if seenIDs[window.ID] {
			return nil, errors.New(i18n.TC(ctx, "maintenance.error.id_duplicate", i18n.P{"id": window.ID}))
		}
		seenIDs[window.ID] = true
		if window.Name == "" {
			return nil, errors.New(i18n.TC(ctx, "maintenance.error.name_missing", i18n.P{"number": index + 1}))
		}
		if len(window.Days) == 0 {
			return nil, errors.New(i18n.TC(ctx, "maintenance.error.weekday_missing", i18n.P{"name": window.Name}))
		}
		if _, err := time.Parse("15:04", window.Start); err != nil {
			return nil, errors.New(i18n.TC(ctx, "maintenance.error.start_invalid", i18n.P{"name": window.Name}))
		}
		if window.DurationMinutes < 1 || window.DurationMinutes > MaxDurationMinutes {
			return nil, errors.New(i18n.TC(ctx, "maintenance.error.duration_range", i18n.P{"name": window.Name, "max": MaxDurationMinutes}))
		}

		seenDays := map[int]bool{}
		for _, day := range window.Days {
			if day < 0 || day > 6 {
				return nil, errors.New(i18n.TC(ctx, "maintenance.error.weekday_invalid", i18n.P{"name": window.Name}))
			}
			if seenDays[day] {
				return nil, errors.New(i18n.TC(ctx, "maintenance.error.weekday_duplicate", i18n.P{"name": window.Name}))
			}
			seenDays[day] = true
		}
		sort.Ints(window.Days)
	}

	return windows, nil
}

// EncodeWindows returns a stable JSON representation for the settings table.
func EncodeWindows(ctx context.Context, windows []Window) (string, error) {
	encoded, err := json.Marshal(windows)
	if err != nil {
		return "", err
	}
	parsed, err := ParseWindows(ctx, string(encoded))
	if err != nil {
		return "", err
	}
	encoded, err = json.Marshal(parsed)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

// ParseTimezone validates an IANA timezone name.
func ParseTimezone(ctx context.Context, value string) (*time.Location, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, errors.New(i18n.TC(ctx, "maintenance.error.timezone_empty"))
	}
	location, err := time.LoadLocation(value)
	if err != nil {
		return nil, errors.New(i18n.TC(ctx, "maintenance.error.timezone_invalid"))
	}
	return location, nil
}

// ParseManualUntil validates an optional RFC3339 timestamp.
func ParseManualUntil(ctx context.Context, value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, errors.New(i18n.TC(ctx, "maintenance.error.adhoc_end_invalid"))
	}
	return parsed, nil
}

// StatusAt returns the maintenance period that currently suppresses health notifications.
// Temporary maintenance takes precedence over a recurring window.
func StatusAt(ctx context.Context, windows []Window, location *time.Location, manualUntil, now time.Time) Status {
	if location == nil {
		location = time.UTC
	}
	if !manualUntil.IsZero() && now.Before(manualUntil) {
		return Status{
			Active: true,
			Source: "manual",
			Name:   i18n.TC(ctx, "maintenance.adhoc.name"),
			Until:  manualUntil,
		}
	}

	localNow := now.In(location)
	for _, window := range windows {
		if !window.Enabled {
			continue
		}
		status, active := recurringStatus(window, localNow, location)
		if active {
			return status
		}
	}
	return Status{}
}

func recurringStatus(window Window, localNow time.Time, location *time.Location) (Status, bool) {
	clock, err := time.Parse("15:04", window.Start)
	if err != nil {
		return Status{}, false
	}

	// Look backwards far enough to support windows that cross midnight or last
	// several days. Validation caps recurring windows at one week.
	for dayOffset := 0; dayOffset >= -7; dayOffset-- {
		candidateDay := localNow.AddDate(0, 0, dayOffset)
		if !containsDay(window.Days, int(candidateDay.Weekday())) {
			continue
		}

		start := time.Date(
			candidateDay.Year(), candidateDay.Month(), candidateDay.Day(),
			clock.Hour(), clock.Minute(), 0, 0, location,
		)
		end := start.Add(time.Duration(window.DurationMinutes) * time.Minute)
		if !localNow.Before(start) && localNow.Before(end) {
			return Status{
				Active: true,
				Source: "scheduled",
				Name:   window.Name,
				Until:  end,
			}, true
		}
	}
	return Status{}, false
}

func containsDay(days []int, day int) bool {
	for _, candidate := range days {
		if candidate == day {
			return true
		}
	}
	return false
}
