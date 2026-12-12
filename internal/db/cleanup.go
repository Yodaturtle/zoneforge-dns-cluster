package db

import (
	"context"
	"time"
)

// CleanupIdempotency removes idempotency records that no client could still be
// retrying. Without this the table grows with every write request forever.
func (d *DB) CleanupIdempotency(ctx context.Context, olderThan time.Duration) (int64, error) {
	cutoff := time.Now().UTC().Add(-olderThan).Format("2006-01-02T15:04:05.000Z")

	result, err := d.ExecContext(ctx,
		"DELETE FROM idempotency_keys WHERE created_at < ?", cutoff)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// CleanupAudit keeps the audit trail bounded.
//
// Kept longer than everything else: the audit answers who changed what and
// when, and that question often comes up only months later.
func (d *DB) CleanupAudit(ctx context.Context, olderThan time.Duration) (int64, error) {
	cutoff := time.Now().UTC().Add(-olderThan).Format("2006-01-02T15:04:05.000Z")

	result, err := d.ExecContext(ctx,
		"DELETE FROM audit_events WHERE occurred_at < ?", cutoff)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// CleanupLoginEvents keeps the login history bounded. Kept longer than
// sessions on purpose: failed attempts are worth looking back on.
func (d *DB) CleanupLoginEvents(ctx context.Context, olderThan time.Duration) (int64, error) {
	cutoff := time.Now().UTC().Add(-olderThan).Format("2006-01-02T15:04:05.000Z")

	result, err := d.ExecContext(ctx,
		"DELETE FROM login_events WHERE occurred_at < ?", cutoff)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// CleanupOperations removes finished operations, with their steps, that are
// older than the given age. They carry the name of whoever started them.
func (d *DB) CleanupOperations(ctx context.Context, olderThan time.Duration) (int64, error) {
	cutoff := time.Now().UTC().Add(-olderThan).Format("2006-01-02T15:04:05.000Z")

	result, err := d.ExecContext(ctx,
		"DELETE FROM operations WHERE finished_at IS NOT NULL AND finished_at <> '' AND finished_at < ?", cutoff)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// CleanupRegistrationCache removes registration data that was not fetched
// again within the given age. It can contain public contacts of the holder.
func (d *DB) CleanupRegistrationCache(ctx context.Context, olderThan time.Duration) (int64, error) {
	cutoff := time.Now().UTC().Add(-olderThan).Format(time.RFC3339Nano)

	result, err := d.ExecContext(ctx,
		"DELETE FROM registration_cache WHERE retrieved_at < ?", cutoff)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
