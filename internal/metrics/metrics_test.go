package metrics

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"zoneforge/internal/db"
	"zoneforge/migrations"
)

func newMetricsTestStore(t *testing.T) (*Store, *db.DB) {
	t.Helper()

	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "metrics.db") +
		"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)"
	database, err := db.Open(ctx, "sqlite", dsn)
	if err != nil {
		t.Fatalf("opening metrics test database: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })

	fsys, err := migrations.For("sqlite")
	if err != nil {
		t.Fatalf("loading migrations: %v", err)
	}
	if _, err := db.Migrate(ctx, database, fsys); err != nil {
		t.Fatalf("migrating metrics test database: %v", err)
	}

	return NewStore(database), database
}

func TestSummariesMergeRenamedSubjectByStableID(t *testing.T) {
	store, database := newMetricsTestStore(t)
	ctx := context.Background()

	rows := []struct {
		id, at, name string
		ok           int
		latency      int
	}{
		{"sample-old", "2026-09-18T10:00:00.000Z", "legacy-node", 1, 12},
		{"sample-new", "2026-09-18T10:01:00.000Z", "ns2.example.test", 1, 15},
	}
	for _, row := range rows {
		if _, err := database.ExecContext(ctx, `
			INSERT INTO health_samples
				(id, occurred_at, kind, subject_id, subject_name, ok, status, latency_ms, api_latency_ms, detail)
			VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, '')`,
			row.id, row.at, KindNode, "node-stable-id", row.name, row.ok, "healthy", row.latency); err != nil {
			t.Fatalf("inserting health sample: %v", err)
		}
	}

	summaries, err := store.Summaries(ctx, KindNode, 24*365)
	if err != nil {
		t.Fatalf("summarising renamed node: %v", err)
	}
	if len(summaries) != 1 {
		t.Fatalf("expected one summary for one stable node ID, got %d: %#v", len(summaries), summaries)
	}
	if summaries[0].SubjectID != "node-stable-id" {
		t.Fatalf("unexpected subject ID: %q", summaries[0].SubjectID)
	}
	if summaries[0].SubjectName != "ns2.example.test" {
		t.Fatalf("expected newest historical name, got %q", summaries[0].SubjectName)
	}
	if summaries[0].Samples != 2 {
		t.Fatalf("expected both pre- and post-rename samples to be merged, got %d", summaries[0].Samples)
	}
}

func insertNodeHealth(t *testing.T, database *db.DB, id, at string, ok int, status, detail string) {
	t.Helper()
	if _, err := database.ExecContext(context.Background(), `
		INSERT INTO health_samples
			(id, occurred_at, kind, subject_id, subject_name, ok, status, latency_ms, api_latency_ms, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, ?)`,
		id, at, KindNode, "node-1", "ns1", ok, status, detail); err != nil {
		t.Fatalf("inserting node health sample: %v", err)
	}
}

func TestDowntimesGroupsContinuousFailures(t *testing.T) {
	store, database := newMetricsTestStore(t)
	insertNodeHealth(t, database, "h1", "2026-09-25T10:00:00.000Z", 1, "healthy", "ok")
	insertNodeHealth(t, database, "f1", "2026-09-25T10:01:00.000Z", 0, "unreachable", "timeout")
	insertNodeHealth(t, database, "f2", "2026-09-25T10:02:00.000Z", 0, "unreachable", "timeout")
	insertNodeHealth(t, database, "h2", "2026-09-25T10:03:00.000Z", 1, "healthy", "ok")
	insertNodeHealth(t, database, "f3", "2026-09-25T10:04:00.000Z", 0, "unauthorized", "key rejected")
	insertNodeHealth(t, database, "h3", "2026-09-25T10:05:00.000Z", 1, "healthy", "ok")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	incidents, err := store.Downtimes(ctx, "node-1", 24*365, 10)
	if err != nil {
		t.Fatalf("reading downtimes: %v", err)
	}
	if len(incidents) != 2 {
		t.Fatalf("expected two incidents, got %d: %#v", len(incidents), incidents)
	}
	if incidents[0].StartedAt != "2026-09-25T10:04:00.000Z" || incidents[0].EndedAt != "2026-09-25T10:05:00.000Z" {
		t.Fatalf("unexpected newest incident: %#v", incidents[0])
	}
	if incidents[0].DurationSeconds != 60 {
		t.Fatalf("expected one minute duration, got %d", incidents[0].DurationSeconds)
	}
	if incidents[1].StartedAt != "2026-09-25T10:01:00.000Z" || incidents[1].EndedAt != "2026-09-25T10:03:00.000Z" {
		t.Fatalf("unexpected older incident: %#v", incidents[1])
	}
	if incidents[1].DurationSeconds != 120 {
		t.Fatalf("expected two minute duration, got %d", incidents[1].DurationSeconds)
	}
}

func TestCurrentDowntimeStartsAfterLastSuccess(t *testing.T) {
	store, database := newMetricsTestStore(t)
	insertNodeHealth(t, database, "h1", "2026-09-25T10:00:00.000Z", 1, "healthy", "ok")
	insertNodeHealth(t, database, "f1", "2026-09-25T10:01:00.000Z", 0, "unreachable", "first timeout")
	insertNodeHealth(t, database, "f2", "2026-09-25T10:02:00.000Z", 0, "unreachable", "still down")

	incident, err := store.CurrentDowntime(context.Background(), "node-1")
	if err != nil {
		t.Fatalf("reading current downtime: %v", err)
	}
	if incident == nil {
		t.Fatal("expected current downtime")
	}
	if incident.StartedAt != "2026-09-25T10:01:00.000Z" {
		t.Fatalf("unexpected start: %q", incident.StartedAt)
	}
	if incident.StartApproximate {
		t.Fatal("start should be exact when a preceding success is retained")
	}
	if incident.Status != "unreachable" || incident.Message != "still down" {
		t.Fatalf("unexpected incident state: %#v", incident)
	}
}

func TestCurrentDowntimeWithoutPriorSuccessIsApproximate(t *testing.T) {
	store, database := newMetricsTestStore(t)
	insertNodeHealth(t, database, "f1", "2026-09-25T10:01:00.000Z", 0, "unreachable", "timeout")
	insertNodeHealth(t, database, "f2", "2026-09-25T10:02:00.000Z", 0, "unreachable", "timeout")

	incident, err := store.CurrentDowntime(context.Background(), "node-1")
	if err != nil {
		t.Fatalf("reading current downtime: %v", err)
	}
	if incident == nil || !incident.StartApproximate {
		t.Fatalf("expected approximate current downtime, got %#v", incident)
	}
}
