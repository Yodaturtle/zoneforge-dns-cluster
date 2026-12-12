package metrics

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"zoneforge/internal/db"
	"zoneforge/migrations"
)

func newTrafficTestStore(t *testing.T) *Store {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "metrics.db") +
		"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)"
	database, err := db.Open(context.Background(), "sqlite", dsn)
	if err != nil {
		t.Fatalf("opening test database: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	fsys, err := migrations.For("sqlite")
	if err != nil {
		t.Fatalf("loading migrations: %v", err)
	}
	if _, err := db.Migrate(context.Background(), database, fsys); err != nil {
		t.Fatalf("migrating test database: %v", err)
	}
	return NewStore(database)
}

func insertTrafficSample(t *testing.T, store *Store, id string, at time.Time, nodeID string, udp, tcp int64) {
	t.Helper()
	_, err := store.db.ExecContext(context.Background(), `
		INSERT INTO powerdns_stat_samples
			(id, occurred_at, node_id, node_name, udp_queries, tcp_queries)
		VALUES (?, ?, ?, ?, ?, ?)`,
		id, at.UTC().Format("2006-01-02T15:04:05.000Z"), nodeID, nodeID, udp, tcp)
	if err != nil {
		t.Fatalf("inserting traffic sample: %v", err)
	}
}

func TestTrafficSeriesAggregatesDeltasAndHandlesCounterReset(t *testing.T) {
	store := newTrafficTestStore(t)
	now := time.Now().UTC()

	insertTrafficSample(t, store, "a1", now.Add(-100*time.Minute), "node-a", 100, 20)
	insertTrafficSample(t, store, "b1", now.Add(-100*time.Minute), "node-b", 200, 30)
	insertTrafficSample(t, store, "a2", now.Add(-70*time.Minute), "node-a", 150, 25)
	// node-b restarted: cumulative counters dropped and must be treated as a reset.
	insertTrafficSample(t, store, "b2", now.Add(-70*time.Minute), "node-b", 10, 2)
	insertTrafficSample(t, store, "a3", now.Add(-20*time.Minute), "node-a", 200, 30)
	insertTrafficSample(t, store, "b3", now.Add(-20*time.Minute), "node-b", 30, 4)

	series, err := store.TrafficSeries(context.Background(), []string{"node-a", "node-b"}, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(series) != 2 {
		t.Fatalf("expected two buckets, got %d", len(series))
	}
	if series[0].UDPQueries != 60 || series[0].TCPQueries != 7 {
		t.Fatalf("unexpected first bucket: %+v", series[0])
	}
	if series[1].UDPQueries != 70 || series[1].TCPQueries != 7 {
		t.Fatalf("unexpected second bucket: %+v", series[1])
	}
}
