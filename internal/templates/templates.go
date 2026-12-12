// Package templates stores reusable DNS record values and record sets.
package templates

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"zoneforge/internal/db"
	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/ids"
	"zoneforge/internal/records"
)

var ErrNotFound = errors.New("template not found")
var ErrNameTaken = errors.New("template name already exists")

// RecordValue is one reusable value associated with exactly one DNS type.
type RecordValue struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	Value     string `json:"value"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// RecordSetItem is one RRset entry inside a reusable record set.
type RecordSetItem struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl"`
	Values  []string `json:"values"`
	Enabled bool     `json:"enabled"`
}

// RecordSet is a named group of reusable RRsets.
type RecordSet struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Items       []RecordSetItem `json:"items"`
	CreatedAt   string          `json:"created_at"`
	UpdatedAt   string          `json:"updated_at"`
}

// Store persists templates in the instance database.
type Store struct {
	db *db.DB
}

func NewStore(database *db.DB) *Store { return &Store{db: database} }

func normalizeName(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("name must not be empty")
	}
	return value, nil
}

func normalizeValue(ctx context.Context, recordType, value string) (string, string, error) {
	recordType = normalize.RecordType(recordType)
	value = strings.TrimRight(value, "\r\n")
	if recordType == "" {
		return "", "", errors.New("record type must not be empty")
	}
	if value == "" {
		return "", "", errors.New("value must not be empty")
	}
	if _, ok := records.SupportedType(recordType); !ok {
		return "", "", records.ErrUnsupportedType
	}

	switch recordType {
	case "MX", "SRV":
		if strings.ContainsAny(value, " \t\r\n") {
			return "", "", errors.New("the reusable target must be a single hostname")
		}
		if err := normalize.ValidateName(value); err != nil {
			return "", "", fmt.Errorf("invalid target hostname: %w", err)
		}
	case "CNAME", "NS", "PTR", "ALIAS":
		canonical, err := records.NormalizeInputContents(ctx, recordType, []string{value})
		if err != nil {
			return "", "", err
		}
		if len(canonical) != 1 {
			return "", "", errors.New("value is empty")
		}
		value = strings.TrimSuffix(canonical[0], ".")
	case "A", "AAAA":
		if err := records.ValidateContent(ctx, recordType, value); err != nil {
			return "", "", err
		}
	default:
		if err := records.ValidateContent(ctx, recordType, value); err != nil {
			return "", "", err
		}
	}
	return recordType, value, nil
}

func (s *Store) ListValues(ctx context.Context) ([]RecordValue, error) {
	rows, err := s.db.QueryContext(ctx, `
        SELECT id, name, record_type, value, created_at, updated_at
          FROM record_value_templates
         ORDER BY record_type, LOWER(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := []RecordValue{}
	for rows.Next() {
		var item RecordValue
		if err := rows.Scan(&item.ID, &item.Name, &item.Type, &item.Value, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) CreateValue(ctx context.Context, name, recordType, value string) (*RecordValue, error) {
	normalizedName, err := normalizeName(name)
	if err != nil {
		return nil, err
	}
	recordType, value, err = normalizeValue(ctx, recordType, value)
	if err != nil {
		return nil, err
	}
	now := db.Now()
	item := &RecordValue{
		ID: ids.New(), Name: normalizedName, Type: recordType, Value: value,
		CreatedAt: now, UpdatedAt: now,
	}
	_, err = s.db.ExecContext(ctx, `
        INSERT INTO record_value_templates (id, name, record_type, value, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)`, item.ID, item.Name, item.Type, item.Value, now, now)
	if err != nil {
		if isUnique(err) {
			return nil, ErrNameTaken
		}
		return nil, err
	}
	return item, nil
}

func (s *Store) UpdateValue(ctx context.Context, id, name, recordType, value string) (*RecordValue, error) {
	normalizedName, err := normalizeName(name)
	if err != nil {
		return nil, err
	}
	recordType, value, err = normalizeValue(ctx, recordType, value)
	if err != nil {
		return nil, err
	}
	now := db.Now()
	result, err := s.db.ExecContext(ctx, `
        UPDATE record_value_templates
           SET name = ?, record_type = ?, value = ?, updated_at = ?
         WHERE id = ?`, normalizedName, recordType, value, now, id)
	if err != nil {
		if isUnique(err) {
			return nil, ErrNameTaken
		}
		return nil, err
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		return nil, ErrNotFound
	}
	return &RecordValue{ID: id, Name: normalizedName, Type: recordType, Value: value, UpdatedAt: now}, nil
}

func (s *Store) DeleteValue(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx, "DELETE FROM record_value_templates WHERE id = ?", id)
	if err != nil {
		return err
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func normalizeSetItems(items []RecordSetItem) ([]RecordSetItem, error) {
	if len(items) == 0 {
		return nil, errors.New("record set must contain at least one record")
	}
	if len(items) > 100 {
		return nil, errors.New("record set may contain at most 100 records")
	}

	normalized := make([]RecordSetItem, 0, len(items))
	seen := map[string]bool{}
	for _, raw := range items {
		recordType := normalize.RecordType(raw.Type)
		if recordType == "" || recordType == "SOA" {
			return nil, fmt.Errorf("invalid record type %q", raw.Type)
		}
		if _, ok := records.SupportedType(recordType); !ok {
			return nil, fmt.Errorf("unsupported record type %q", recordType)
		}
		name := strings.TrimSpace(raw.Name)
		if name == "" {
			name = "@"
		}
		if strings.ContainsAny(name, "\r\n\t ") {
			return nil, fmt.Errorf("record name %q contains whitespace", name)
		}
		key := strings.ToLower(name) + "\x00" + recordType
		if seen[key] {
			return nil, fmt.Errorf("record set contains %s %s more than once", name, recordType)
		}
		seen[key] = true
		ttl := raw.TTL
		if ttl <= 0 {
			ttl = 300
		}
		if len(raw.Values) == 0 {
			return nil, fmt.Errorf("record %s %s has no value", name, recordType)
		}
		values := make([]string, 0, len(raw.Values))
		for _, value := range raw.Values {
			value = strings.TrimRight(value, "\r\n")
			if value == "" {
				continue
			}
			values = append(values, value)
		}
		if len(values) == 0 {
			return nil, fmt.Errorf("record %s %s has no value", name, recordType)
		}
		if definition, ok := records.SupportedType(recordType); ok && !definition.Multiple && len(values) > 1 {
			return nil, fmt.Errorf("record %s %s allows only one value", name, recordType)
		}
		normalized = append(normalized, RecordSetItem{
			Name: name, Type: recordType, TTL: ttl, Values: values, Enabled: raw.Enabled,
		})
	}
	return normalized, nil
}

func scanSet(row interface{ Scan(...any) error }) (*RecordSet, error) {
	var item RecordSet
	var raw string
	if err := row.Scan(&item.ID, &item.Name, &item.Description, &raw, &item.CreatedAt, &item.UpdatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(raw), &item.Items); err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *Store) ListSets(ctx context.Context) ([]RecordSet, error) {
	rows, err := s.db.QueryContext(ctx, `
        SELECT id, name, description, items_json, created_at, updated_at
          FROM record_set_templates
         ORDER BY LOWER(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := []RecordSet{}
	for rows.Next() {
		item, err := scanSet(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, *item)
	}
	return result, rows.Err()
}

func (s *Store) CreateSet(ctx context.Context, name, description string, items []RecordSetItem) (*RecordSet, error) {
	normalizedName, err := normalizeName(name)
	if err != nil {
		return nil, err
	}
	items, err = normalizeSetItems(items)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return nil, err
	}
	now := db.Now()
	item := &RecordSet{
		ID: ids.New(), Name: normalizedName, Description: strings.TrimSpace(description),
		Items: items, CreatedAt: now, UpdatedAt: now,
	}
	_, err = s.db.ExecContext(ctx, `
        INSERT INTO record_set_templates (id, name, description, items_json, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)`, item.ID, item.Name, item.Description, string(raw), now, now)
	if err != nil {
		if isUnique(err) {
			return nil, ErrNameTaken
		}
		return nil, err
	}
	return item, nil
}

func (s *Store) UpdateSet(ctx context.Context, id, name, description string, items []RecordSetItem) (*RecordSet, error) {
	normalizedName, err := normalizeName(name)
	if err != nil {
		return nil, err
	}
	items, err = normalizeSetItems(items)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return nil, err
	}
	now := db.Now()
	result, err := s.db.ExecContext(ctx, `
        UPDATE record_set_templates
           SET name = ?, description = ?, items_json = ?, updated_at = ?
         WHERE id = ?`, normalizedName, strings.TrimSpace(description), string(raw), now, id)
	if err != nil {
		if isUnique(err) {
			return nil, ErrNameTaken
		}
		return nil, err
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		return nil, ErrNotFound
	}
	return &RecordSet{ID: id, Name: normalizedName, Description: strings.TrimSpace(description), Items: items, UpdatedAt: now}, nil
}

func (s *Store) DeleteSet(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx, "DELETE FROM record_set_templates WHERE id = ?", id)
	if err != nil {
		return err
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// Variables returns unique {{name}} placeholders used by a record set.
func Variables(set RecordSet) []string {
	seen := map[string]bool{}
	values := []string{}
	collect := func(value string) {
		for {
			start := strings.Index(value, "{{")
			if start < 0 {
				return
			}
			rest := value[start+2:]
			end := strings.Index(rest, "}}")
			if end < 0 {
				return
			}
			name := strings.TrimSpace(rest[:end])
			if name != "" && !seen[name] {
				seen[name] = true
				values = append(values, name)
			}
			value = rest[end+2:]
		}
	}
	for _, item := range set.Items {
		collect(item.Name)
		for _, value := range item.Values {
			collect(value)
		}
	}
	sort.Strings(values)
	return values
}

func isUnique(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique") || strings.Contains(message, "constraint")
}
