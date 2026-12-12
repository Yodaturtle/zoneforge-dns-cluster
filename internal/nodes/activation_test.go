package nodes

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/migrations"
)

func activationStore(t *testing.T) *Store {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "nodes.db") + "?_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)"
	database, err := db.Open(context.Background(), "sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	fsys, err := migrations.For("sqlite")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(context.Background(), database, fsys); err != nil {
		t.Fatal(err)
	}
	keyring, err := crypto.NewKeyring(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return NewStore(database, keyring)
}

func TestNewNodesAreSavedSwitchedOff(t *testing.T) {
	store := activationStore(t)
	ctx := context.Background()

	// Saving needs no reachable server.
	node, err := store.Create(ctx, CreateInput{Name: "ns1", APIURL: "http://192.0.2.1:8081", APIKey: "key", VerifyTLS: true})
	if err != nil {
		t.Fatal(err)
	}
	if node.Active {
		t.Fatal("a new node was switched on by saving")
	}
	if _, err := store.Client(node); !errors.Is(err, ErrInactive) {
		t.Fatalf("an inactive node was talked to: %v", err)
	}

	if err := store.SetActive(ctx, node.ID, true); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.ByID(ctx, node.ID)
	if err != nil || !loaded.Active {
		t.Fatalf("switching on did not stick: %+v %v", loaded, err)
	}
	if _, err := store.Client(loaded); err != nil {
		t.Fatalf("an active node has no client: %v", err)
	}
}

func TestTheCheckRunsForAnInactiveNode(t *testing.T) {
	store := activationStore(t)
	node, err := store.Create(context.Background(), CreateInput{Name: "ns2", APIURL: "http://192.0.2.1:8081", APIKey: "key"})
	if err != nil {
		t.Fatal(err)
	}
	// The check reaches for the server instead of stopping at the switch.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	result, err := store.Selftest(ctx, node)
	if err != nil || result == nil {
		t.Fatalf("check: %+v %v", result, err)
	}
	if strings.Contains(result.Message, ErrInactive.Error()) {
		t.Fatalf("the check was stopped by the switch: %s", result.Message)
	}
}

func TestExistingNodesStayActive(t *testing.T) {
	store := activationStore(t)
	ctx := context.Background()
	// A row as earlier versions wrote it, without the column.
	if _, err := store.db.ExecContext(ctx, `
		INSERT INTO nodes (id, name, description, api_url, server_id, api_key_ciphertext, verify_tls, color, status, created_at, updated_at)
		VALUES ('01J00000000000000000000000', 'old', '', 'http://192.0.2.9:8081', 'localhost', 'x', 1, '', 'healthy', ?, ?)`, db.Now(), db.Now()); err != nil {
		t.Fatal(err)
	}
	node, err := store.ByID(ctx, "01J00000000000000000000000")
	if err != nil || !node.Active {
		t.Fatalf("an existing node is not active: %+v %v", node, err)
	}
}
