package registration

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"zoneforge/internal/db"
)

type persistentCache struct {
	db *db.DB
}

func newPersistentCache(database *db.DB) *persistentCache {
	if database == nil {
		return nil
	}
	return &persistentCache{db: database}
}

func (c *persistentCache) load(ctx context.Context, domain string) (Result, time.Time, bool, error) {
	if c == nil || c.db == nil {
		return Result{}, time.Time{}, false, nil
	}

	var payload string
	var retrievedRaw string
	err := c.db.QueryRowContext(ctx,
		"SELECT payload_json, retrieved_at FROM registration_cache WHERE domain = ?",
		domain,
	).Scan(&payload, &retrievedRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return Result{}, time.Time{}, false, nil
	}
	if err != nil {
		return Result{}, time.Time{}, false, fmt.Errorf("loading registration cache: %w", err)
	}

	var result Result
	if err := json.Unmarshal([]byte(payload), &result); err != nil {
		return Result{}, time.Time{}, false, fmt.Errorf("decoding registration cache: %w", err)
	}
	retrievedAt, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(retrievedRaw))
	if err != nil {
		return Result{}, time.Time{}, false, fmt.Errorf("parsing registration cache timestamp: %w", err)
	}
	if result.RetrievedAt.IsZero() {
		result.RetrievedAt = retrievedAt
	}
	result.Stale = false
	result.LookupWarning = ""
	return result, retrievedAt, true, nil
}

func (c *persistentCache) save(ctx context.Context, domain string, result Result) error {
	if c == nil || c.db == nil {
		return nil
	}

	clean := result
	clean.Stale = false
	clean.LookupWarning = ""
	payload, err := json.Marshal(clean)
	if err != nil {
		return fmt.Errorf("encoding registration cache: %w", err)
	}
	retrievedAt := clean.RetrievedAt.UTC()
	if retrievedAt.IsZero() {
		retrievedAt = time.Now().UTC()
	}

	_, err = c.db.ExecContext(ctx, `
        INSERT INTO registration_cache (domain, payload_json, retrieved_at, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(domain) DO UPDATE SET
            payload_json = excluded.payload_json,
            retrieved_at = excluded.retrieved_at,
            updated_at = excluded.updated_at`,
		domain,
		string(payload),
		retrievedAt.Format(time.RFC3339Nano),
		db.Now(),
	)
	if err != nil {
		return fmt.Errorf("saving registration cache: %w", err)
	}
	return nil
}
