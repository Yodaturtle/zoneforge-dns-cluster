// Package audit records what happened, who caused it and what the data
// looked like before and after.
//
// Audit writing never fails a business operation silently: a caller that
// cannot write the audit entry has to decide explicitly, because an action
// that leaves no trace is worse than an action that did not happen.
package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"zoneforge/internal/db"
	"zoneforge/internal/ids"
)

const (
	ResultSuccess = "success"
	ResultFailure = "failure"

	ActorUser      = "user"
	ActorSystem    = "system"
	ActorToken     = "token"
	ActorFederated = "federated"
)

// Event is one entry in the trail.
type Event struct {
	ActorUserID                  string
	ActorName                    string
	ActorType                    string
	Action                       string
	ObjectType                   string
	ObjectID                     string
	ObjectLabel                  string
	Result                       string
	RequestID                    string
	ClientIP                     string
	Before                       any
	After                        any
	Message                      string
	FederationConnectionID       string
	FederationOriginInstanceUUID string
	FederationPath               string
}

// Querier is satisfied by both *sql.DB and *sql.Tx, so an audit entry can be
// written inside the same transaction as the change it describes.
type Querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Record writes one event.
func Record(ctx context.Context, q Querier, e Event) error {
	if e.Action == "" {
		return fmt.Errorf("audit: action must not be empty")
	}
	if e.Result == "" {
		e.Result = ResultSuccess
	}
	if e.ActorType == "" {
		e.ActorType = ActorUser
	}

	before, err := encode(e.Before)
	if err != nil {
		return fmt.Errorf("audit: encoding before state: %w", err)
	}
	after, err := encode(e.After)
	if err != nil {
		return fmt.Errorf("audit: encoding after state: %w", err)
	}

	const stmt = `
		INSERT INTO audit_events (id, occurred_at, actor_user_id, actor_name,
			actor_type, action, object_type, object_id, object_label, result,
			request_id, client_ip, before_json, after_json, message,
			federation_connection_id, federation_origin_instance_uuid, federation_path)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err = q.ExecContext(ctx, stmt,
		ids.New(), db.Now(), e.ActorUserID, e.ActorName, e.ActorType, e.Action,
		e.ObjectType, e.ObjectID, e.ObjectLabel, e.Result, e.RequestID,
		e.ClientIP, before, after, e.Message, e.FederationConnectionID,
		e.FederationOriginInstanceUUID, e.FederationPath)
	if err != nil {
		return fmt.Errorf("audit: writing event: %w", err)
	}
	return nil
}

func encode(v any) (string, error) {
	if v == nil {
		return "", nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
