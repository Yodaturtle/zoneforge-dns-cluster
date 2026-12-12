package notify

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"zoneforge/internal/crypto"
	"zoneforge/internal/db"
	"zoneforge/migrations"
)

func newWebhookService(t *testing.T) *Service {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "notify.db") + "?_pragma=foreign_keys(ON)"
	database, err := db.Open(context.Background(), "sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	all, err := migrations.For("sqlite")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(context.Background(), database, all); err != nil {
		t.Fatal(err)
	}
	keyring, err := crypto.NewKeyring(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return NewService(database, keyring, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestUpdateWebhookKeepsReplacesAndClearsSecret(t *testing.T) {
	ctx := context.Background()
	service := newWebhookService(t)
	events := EventKinds()[:1]
	created, err := service.Create(ctx, CreateInput{Name: "Ops", URL: "https://hooks.example.org/a", Events: events, Secret: "first"})
	if err != nil {
		t.Fatal(err)
	}

	updated, err := service.Update(ctx, created.ID, UpdateInput{CreateInput: CreateInput{Name: "Ops 2", URL: "https://hooks.example.org/b", Events: events}})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != "Ops 2" || updated.URL != "https://hooks.example.org/b" || !updated.HasSecret {
		t.Fatalf("empty secret must keep the stored one: %+v", updated)
	}
	before := updated.secretCiphertext

	updated, err = service.Update(ctx, created.ID, UpdateInput{CreateInput: CreateInput{Name: "Ops 2", URL: "https://hooks.example.org/b", Events: events, Secret: "second"}})
	if err != nil {
		t.Fatal(err)
	}
	if !updated.HasSecret || updated.secretCiphertext == before {
		t.Fatal("a new secret must replace the stored one")
	}

	updated, err = service.Update(ctx, created.ID, UpdateInput{CreateInput: CreateInput{Name: "Ops 2", URL: "https://hooks.example.org/b", Events: events}, ClearSecret: true})
	if err != nil {
		t.Fatal(err)
	}
	if updated.HasSecret {
		t.Fatal("ClearSecret must remove the secret")
	}
}

func TestUpdateWebhookRejectsUnknownTargetAndBadURL(t *testing.T) {
	ctx := context.Background()
	service := newWebhookService(t)
	events := EventKinds()[:1]
	if _, err := service.Update(ctx, "missing", UpdateInput{CreateInput: CreateInput{Name: "x", URL: "https://hooks.example.org", Events: events}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	created, err := service.Create(ctx, CreateInput{Name: "Ops", URL: "https://hooks.example.org/a", Events: events})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Update(ctx, created.ID, UpdateInput{CreateInput: CreateInput{Name: "Ops", URL: "ftp://hooks.example.org", Events: events}}); err == nil {
		t.Fatal("non-http URL must be rejected")
	}
}
