// Package setup owns the first-run state of an instance: whether it still
// needs an administrator, and the one-shot creation of that account.
//
// The setup endpoint is unauthenticated by necessity - there is nobody to
// authenticate as yet. Its protection is that it works exactly once: as soon
// as the instance carries a completion timestamp, every further attempt is
// refused, so an instance cannot be claimed a second time.
package setup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"zoneforge/internal/audit"
	"zoneforge/internal/db"
	"zoneforge/internal/users"
)

const instanceID = "default"

var ErrAlreadyCompleted = errors.New("setup has already been completed")

type Service struct {
	db    *db.DB
	users *users.Store
}

func NewService(database *db.DB, userStore *users.Store) *Service {
	return &Service{db: database, users: userStore}
}

type State struct {
	InstanceName string
	// SetupRequired is true until the first administrator exists.
	SetupRequired bool
	UserCount     int
}

// EnsureInstanceRow creates the single instance row if it does not exist yet.
// Called once at startup so every later query can rely on it being there.
func (s *Service) EnsureInstanceRow(ctx context.Context, defaultName, publicURL string) error {
	var exists int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM instance WHERE id = ?", instanceID).Scan(&exists)
	if err != nil {
		return fmt.Errorf("checking instance row: %w", err)
	}
	if exists > 0 {
		// Keep the public URL in step with the configuration; it is displayed
		// in the interface and used for links.
		_, err = s.db.ExecContext(ctx,
			"UPDATE instance SET public_url = ?, updated_at = ? WHERE id = ?",
			publicURL, db.Now(), instanceID)
		return err
	}

	now := db.Now()
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO instance (id, name, public_url, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?)`,
		instanceID, defaultName, publicURL, now, now)
	if err != nil {
		return fmt.Errorf("creating instance row: %w", err)
	}
	return nil
}

// State reports whether the interface should show the setup wizard.
func (s *Service) State(ctx context.Context) (State, error) {
	var name string
	var completedAt sql.NullString

	err := s.db.QueryRowContext(ctx,
		"SELECT name, setup_completed_at FROM instance WHERE id = ?", instanceID).
		Scan(&name, &completedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return State{}, fmt.Errorf("instance row is missing")
	}
	if err != nil {
		return State{}, err
	}

	count, err := s.users.Count(ctx)
	if err != nil {
		return State{}, err
	}

	return State{
		InstanceName:  name,
		SetupRequired: !completedAt.Valid,
		UserCount:     count,
	}, nil
}

type CompleteInput struct {
	InstanceName string
	Username     string
	DisplayName  string
	Email        string
	Password     string
	// Language is the code of the language of the installation. Empty
	// keeps the source language.
	Language string

	RequestID string
	ClientIP  string
}

// Complete creates the first global administrator and closes the setup.
//
// Everything happens in one transaction: an instance that ends up marked as
// set up but without an administrator would be permanently unusable.
func (s *Service) Complete(ctx context.Context, in CompleteInput) (*users.User, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// Re-read inside the transaction: two setup requests arriving at once must
	// not both succeed.
	var completedAt sql.NullString
	if err := tx.QueryRowContext(ctx,
		"SELECT setup_completed_at FROM instance WHERE id = ?", instanceID).
		Scan(&completedAt); err != nil {
		return nil, err
	}
	if completedAt.Valid {
		return nil, ErrAlreadyCompleted
	}

	user, err := s.users.Create(ctx, tx, users.CreateInput{
		Username:      in.Username,
		DisplayName:   in.DisplayName,
		Email:         in.Email,
		Password:      in.Password,
		IsGlobalAdmin: true,
	})
	if err != nil {
		return nil, err
	}

	name := strings.TrimSpace(in.InstanceName)
	if name == "" {
		name = "Zoneforge"
	}

	now := db.Now()
	if _, err := tx.ExecContext(ctx,
		`UPDATE instance
		    SET name = ?, setup_completed_at = ?, updated_at = ?
		  WHERE id = ?`,
		name, now, now, instanceID); err != nil {
		return nil, fmt.Errorf("closing setup: %w", err)
	}

	// A new installation allows no target in a private network until an
	// administrator enters one. The row also marks the list as initialised.
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO settings (key, value, updated_at, updated_by) VALUES ('network.private_targets', '', ?, ?)
		 ON CONFLICT(key) DO NOTHING`, now, user.Username); err != nil {
		return nil, fmt.Errorf("initialising private targets: %w", err)
	}

	// The setting carries the same name, so the settings page and
	// notifications show what the sidebar shows.
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO settings (key, value, updated_at, updated_by) VALUES ('instance.name', ?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
		name, now, user.Username); err != nil {
		return nil, fmt.Errorf("storing instance name: %w", err)
	}

	if in.Language != "" {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO settings (key, value, updated_at, updated_by) VALUES ('ui.language', ?, ?, ?)
			 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
			in.Language, now, user.Username); err != nil {
			return nil, fmt.Errorf("storing language: %w", err)
		}
	}

	if err := audit.Record(ctx, tx, audit.Event{
		ActorUserID: user.ID,
		ActorName:   user.Username,
		ActorType:   audit.ActorUser,
		Action:      "instance.setup_completed",
		ObjectType:  "instance",
		ObjectID:    instanceID,
		ObjectLabel: name,
		RequestID:   in.RequestID,
		ClientIP:    in.ClientIP,
		After: map[string]any{
			"instance_name": name,
			"first_admin":   user.Username,
		},
		Message: "first-run setup completed, first global admin created",
	}); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return user, nil
}
