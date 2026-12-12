// Package operations records multi-step work that touches several name
// servers.
//
// The reason this exists at all: creating a zone across a cluster is not one
// action but five, spread over machines that fail independently. A database
// transaction cannot span them. So instead of pretending the work is atomic,
// every step is written down as it happens, and a half-finished operation
// stays visible as exactly that.
package operations

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"

	"zoneforge/internal/db"
	"zoneforge/internal/ids"
)

// Status values shared by operations and their steps.
const (
	StatusRunning   = "running"
	StatusSucceeded = "succeeded"
	StatusFailed    = "failed"
	// Partial is the honest answer when some nodes took the change and others
	// did not. Reporting that as "failed" would suggest nothing happened.
	StatusPartial = "partial"
	StatusSkipped = "skipped"
)

type Operation struct {
	ID          string `json:"id"`
	ActorUserID string `json:"-"`
	Type        string `json:"type"`
	Status      string `json:"status"`
	ObjectType  string `json:"object_type"`
	ObjectID    string `json:"object_id"`
	ObjectLabel string `json:"object_label"`
	ActorName   string `json:"actor_name"`
	Message     string `json:"message"`
	StartedAt   string `json:"started_at"`
	FinishedAt  string `json:"finished_at"`
	Steps       []Step `json:"steps,omitempty"`
}

type Step struct {
	ID         string `json:"id"`
	Position   int    `json:"position"`
	Name       string `json:"name"`
	NodeID     string `json:"node_id"`
	NodeName   string `json:"node_name"`
	Status     string `json:"status"`
	Message    string `json:"message"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at"`
}

type Store struct {
	db         *db.DB
	finishHook func(context.Context, *Operation)
	// log writes every step to the runtime log as well. The operations table
	// is the view for the operator; the log is the view for someone watching
	// docker logs - and both should tell the same story.
	log *slog.Logger
}

func NewStore(database *db.DB) *Store {
	return &Store{db: database, log: slog.Default()}
}

// WithLogger attaches the process logger.
func (s *Store) WithLogger(log *slog.Logger) *Store {
	s.log = log
	return s
}

// WithFinishHook registers a lightweight observer for completed operations.
// It must never mutate the operation or make its success depend on delivery.
func (s *Store) WithFinishHook(hook func(context.Context, *Operation)) *Store {
	s.finishHook = hook
	return s
}

// Recorder is a single running operation. It writes every step immediately
// rather than buffering, so a crash halfway through still leaves a trail.
type Recorder struct {
	store     *Store
	operation *Operation
	position  int
	failed    bool
	succeeded bool
}

type StartInput struct {
	Type        string
	ObjectType  string
	ObjectID    string
	ObjectLabel string
	ActorUserID string
	ActorName   string
	RequestID   string
}

func (s *Store) Start(ctx context.Context, in StartInput) (*Recorder, error) {
	s.log.Info("operation started",
		slog.String("type", in.Type),
		slog.String("object", in.ObjectLabel),
		slog.String("actor", in.ActorName),
		slog.String("request_id", in.RequestID))

	op := &Operation{
		ID:          ids.New(),
		ActorUserID: in.ActorUserID,
		Type:        in.Type,
		Status:      StatusRunning,
		ObjectType:  in.ObjectType,
		ObjectID:    in.ObjectID,
		ObjectLabel: in.ObjectLabel,
		ActorName:   in.ActorName,
		StartedAt:   db.Now(),
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO operations (id, type, status, object_type, object_id,
			object_label, actor_user_id, actor_name, request_id, started_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		op.ID, op.Type, op.Status, op.ObjectType, op.ObjectID, op.ObjectLabel,
		in.ActorUserID, in.ActorName, in.RequestID, op.StartedAt)
	if err != nil {
		return nil, fmt.Errorf("starting operation: %w", err)
	}

	return &Recorder{store: s, operation: op}, nil
}

// Step records one completed step. err == nil means it worked.
func (r *Recorder) Step(ctx context.Context, name, nodeID, nodeName string, err error) {
	status := StatusSucceeded
	message := ""
	if err != nil {
		status = StatusFailed
		message = err.Error()
		r.failed = true
	} else {
		r.succeeded = true
	}
	r.write(ctx, name, nodeID, nodeName, status, message)
}

// Note records a step that produced information rather than a change.
func (r *Recorder) Note(ctx context.Context, name, message string) {
	r.succeeded = true
	r.write(ctx, name, "", "", StatusSucceeded, message)
}

// Skip records a step that was deliberately not performed.
func (r *Recorder) Skip(ctx context.Context, name, nodeID, nodeName, why string) {
	r.write(ctx, name, nodeID, nodeName, StatusSkipped, why)
}

func (r *Recorder) write(ctx context.Context, name, nodeID, nodeName, status, message string) {
	r.position++
	now := db.Now()

	_, err := r.store.db.ExecContext(ctx, `
		INSERT INTO operation_steps (id, operation_id, position, name, node_id,
			node_name, status, message, started_at, finished_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ids.New(), r.operation.ID, r.position, name, nodeID, nodeName,
		status, truncate(message, 1000), now, now)
	if err != nil {
		// A missing step entry must not abort work that is already underway on
		// a name server.
		_ = err
	}

	r.operation.Steps = append(r.operation.Steps, Step{
		Position: r.position, Name: name, NodeID: nodeID, NodeName: nodeName,
		Status: status, Message: message, StartedAt: now, FinishedAt: now,
	})

	level := slog.LevelInfo
	if status == StatusFailed {
		level = slog.LevelWarn
	}

	r.store.log.Log(ctx, level, "operation step",
		slog.String("operation", r.operation.ID),
		slog.String("type", r.operation.Type),
		slog.String("object", r.operation.ObjectLabel),
		slog.Int("step", r.position),
		slog.String("name", name),
		slog.String("node", nodeName),
		slog.String("status", status),
		slog.String("message", message))
}

// Failed reports whether any step failed so far, so a caller can stop early.
func (r *Recorder) Failed() bool { return r.failed }

// Finish closes the operation and derives the overall status.
func (r *Recorder) Finish(ctx context.Context, message string) *Operation {
	switch {
	case r.failed && r.succeeded:
		r.operation.Status = StatusPartial
	case r.failed:
		r.operation.Status = StatusFailed
	default:
		r.operation.Status = StatusSucceeded
	}

	r.operation.Message = message
	r.operation.FinishedAt = db.Now()

	_, _ = r.store.db.ExecContext(ctx,
		"UPDATE operations SET status = ?, message = ?, finished_at = ? WHERE id = ?",
		r.operation.Status, truncate(message, 1000), r.operation.FinishedAt, r.operation.ID)

	level := slog.LevelInfo
	if r.operation.Status != StatusSucceeded {
		level = slog.LevelWarn
	}

	r.store.log.Log(ctx, level, "operation finished",
		slog.String("operation", r.operation.ID),
		slog.String("type", r.operation.Type),
		slog.String("object", r.operation.ObjectLabel),
		slog.String("status", r.operation.Status),
		slog.Int("steps", r.position),
		slog.String("message", message))

	if r.store.finishHook != nil {
		r.store.finishHook(context.WithoutCancel(ctx), r.operation)
	}

	return r.operation
}

// Operation returns the record as it currently stands.
func (r *Recorder) Operation() *Operation { return r.operation }

// List returns recent operations, newest first.
func (s *Store) List(ctx context.Context, limit int) ([]Operation, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, actor_user_id, type, status, object_type, object_id, object_label,
		       actor_name, message, started_at, COALESCE(finished_at, '')
		  FROM operations ORDER BY started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []Operation
	for rows.Next() {
		var op Operation
		if err := rows.Scan(&op.ID, &op.ActorUserID, &op.Type, &op.Status, &op.ObjectType,
			&op.ObjectID, &op.ObjectLabel, &op.ActorName, &op.Message,
			&op.StartedAt, &op.FinishedAt); err != nil {
			return nil, err
		}
		result = append(result, op)
	}
	return result, rows.Err()
}

// ByID returns one operation including its steps.
func (s *Store) ByID(ctx context.Context, id string) (*Operation, error) {
	var op Operation
	err := s.db.QueryRowContext(ctx, `
		SELECT id, actor_user_id, type, status, object_type, object_id, object_label,
		       actor_name, message, started_at, COALESCE(finished_at, '')
		  FROM operations WHERE id = ?`, id).
		Scan(&op.ID, &op.ActorUserID, &op.Type, &op.Status, &op.ObjectType, &op.ObjectID,
			&op.ObjectLabel, &op.ActorName, &op.Message, &op.StartedAt, &op.FinishedAt)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("operation not found")
	}
	if err != nil {
		return nil, err
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, position, name, node_id, node_name, status, message,
		       started_at, COALESCE(finished_at, '')
		  FROM operation_steps WHERE operation_id = ? ORDER BY position`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var step Step
		if err := rows.Scan(&step.ID, &step.Position, &step.Name, &step.NodeID,
			&step.NodeName, &step.Status, &step.Message, &step.StartedAt,
			&step.FinishedAt); err != nil {
			return nil, err
		}
		op.Steps = append(op.Steps, step)
	}
	return &op, rows.Err()
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}
