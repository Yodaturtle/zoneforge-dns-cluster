package records

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// SOASettings contains the editable SOA timer values of one zone.
// The primary name, responsible mailbox and serial are intentionally managed
// separately so an operator changing timers cannot accidentally change the
// authoritative topology or contact address.
type SOASettings struct {
	TTL         int `json:"ttl"`
	Refresh     int `json:"refresh"`
	Retry       int `json:"retry"`
	Expire      int `json:"expire"`
	NegativeTTL int `json:"negative_ttl"`
}

// SOARecord is the structured representation of one SOA RR.
type SOARecord struct {
	Primary     string
	RName       string
	Serial      uint32
	TTL         int
	Refresh     int
	Retry       int
	Expire      int
	NegativeTTL int
}

// ParseSOARecord parses the presentation format returned by PowerDNS.
func ParseSOARecord(content string, ttl int) (SOARecord, error) {
	fields := strings.Fields(strings.TrimSpace(content))
	if len(fields) != 7 {
		return SOARecord{}, fmt.Errorf("SOA record must contain exactly 7 fields, got %d", len(fields))
	}

	serial, err := strconv.ParseUint(fields[2], 10, 32)
	if err != nil {
		return SOARecord{}, fmt.Errorf("invalid SOA serial: %w", err)
	}

	parseTimer := func(label, value string) (int, error) {
		parsed, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return 0, fmt.Errorf("invalid SOA %s: %w", label, err)
		}
		if parsed == 0 || parsed > math.MaxInt32 {
			return 0, fmt.Errorf("SOA %s must be between 1 and %d seconds", label, math.MaxInt32)
		}
		return int(parsed), nil
	}

	refresh, err := parseTimer("refresh", fields[3])
	if err != nil {
		return SOARecord{}, err
	}
	retry, err := parseTimer("retry", fields[4])
	if err != nil {
		return SOARecord{}, err
	}
	expire, err := parseTimer("expire", fields[5])
	if err != nil {
		return SOARecord{}, err
	}
	negativeTTL, err := parseTimer("negative TTL", fields[6])
	if err != nil {
		return SOARecord{}, err
	}
	if ttl < 1 {
		return SOARecord{}, errors.New("SOA TTL must be greater than zero")
	}

	return SOARecord{
		Primary:     fields[0],
		RName:       fields[1],
		Serial:      uint32(serial),
		TTL:         ttl,
		Refresh:     refresh,
		Retry:       retry,
		Expire:      expire,
		NegativeTTL: negativeTTL,
	}, nil
}

// ValidateSOASettings validates only protocol-safe numeric bounds. Registry
// recommendations are deliberately warnings in the UI rather than hard
// server-side restrictions because Zoneforge also manages non-.de zones.
func ValidateSOASettings(settings SOASettings) error {
	values := []struct {
		name  string
		value int
	}{
		{"TTL", settings.TTL},
		{"Refresh", settings.Refresh},
		{"Retry", settings.Retry},
		{"Expire", settings.Expire},
		{"Negative TTL", settings.NegativeTTL},
	}
	for _, entry := range values {
		if entry.value < 1 || int64(entry.value) > int64(math.MaxInt32) {
			return fmt.Errorf("SOA %s must be between 1 and %d seconds", entry.name, math.MaxInt32)
		}
	}
	return nil
}

// NextSOASerial returns a strictly newer serial for a normal update. Serial
// zero is avoided because many operational tools treat it as suspicious.
func NextSOASerial(serial uint32) uint32 {
	if serial == math.MaxUint32 {
		return 1
	}
	return serial + 1
}

// SOAContentWithSettings preserves the identity fields and writes new timer
// values with an explicit serial chosen by the caller.
func SOAContentWithSettings(current SOARecord, settings SOASettings, serial uint32) (string, error) {
	if err := ValidateSOASettings(settings); err != nil {
		return "", err
	}
	if strings.TrimSpace(current.Primary) == "" || strings.TrimSpace(current.RName) == "" {
		return "", errors.New("SOA primary and responsible mailbox must not be empty")
	}
	return fmt.Sprintf("%s %s %d %d %d %d %d",
		current.Primary, current.RName, serial,
		settings.Refresh, settings.Retry, settings.Expire, settings.NegativeTTL), nil
}
