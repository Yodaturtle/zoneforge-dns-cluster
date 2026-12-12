package federation

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"zoneforge/internal/db"
	"zoneforge/internal/ids"
)

const remoteRefPrefix = "rf_"

type Resource struct {
	Type               string          `json:"type"`
	ID                 string          `json:"id"`
	OriginInstanceUUID string          `json:"origin_instance_uuid"`
	Route              []string        `json:"route"`
	Revision           string          `json:"revision"`
	Payload            json.RawMessage `json:"payload"`
}

type ResourceSnapshotRequest struct {
	Actor Actor `json:"actor"`
}

type ResourceSnapshot struct {
	Resources []Resource `json:"resources"`
	FetchedAt string     `json:"fetched_at"`
}

type ResourceRequest struct {
	Actor        Actor    `json:"actor"`
	Route        []string `json:"route"`
	ObjectID     string   `json:"object_id"`
	BaseRevision string   `json:"base_revision,omitempty"`
	Operation    string   `json:"operation,omitempty"`
	Payload      any      `json:"payload,omitempty"`
}

type ResourceResponse struct {
	Resource Resource `json:"resource"`
	Status   string   `json:"status,omitempty"`
	Message  string   `json:"message,omitempty"`
}

// DeduplicateResources removes repeated projections of the same authoritative
// object that can be discovered through more than one cascade path. The
// shortest route wins; equal-length routes keep their first occurrence.
func DeduplicateResources(resources []Resource) []Resource {
	best := map[string]int{}
	result := make([]Resource, 0, len(resources))
	for _, resource := range resources {
		key := resource.OriginInstanceUUID + "\x00" + resource.Type + "\x00" + resource.ID
		if index, ok := best[key]; ok {
			if len(resource.Route) < len(result[index].Route) {
				result[index] = resource
			}
			continue
		}
		best[key] = len(result)
		result = append(result, resource)
	}
	return result
}

func validateResourceRoute(resource Resource) error {
	if strings.TrimSpace(resource.OriginInstanceUUID) == "" || len(resource.Route) == 0 {
		return errors.New("resource origin and route are required")
	}
	if len(resource.Route) > MaxHops {
		return ErrHopLimit
	}
	if duplicate(resource.Route) || resource.Route[len(resource.Route)-1] != resource.OriginInstanceUUID {
		return ErrLoop
	}
	return nil
}

// validateProjectedResourceRoute adds the receiving instance and already
// visited actor path to the generic route checks. A remote projection must
// never point back through an instance that the request has already crossed;
// otherwise a cyclic topology could re-enter the controller through cached
// data even when live relay protection is working correctly.
func validateProjectedResourceRoute(resource Resource, localInstanceUUID string, actorPath []string) error {
	if err := validateResourceRoute(resource); err != nil {
		return err
	}
	visited := make(map[string]bool, len(actorPath)+1)
	if local := strings.TrimSpace(localInstanceUUID); local != "" {
		visited[local] = true
	}
	for _, hop := range actorPath {
		if value := strings.TrimSpace(hop); value != "" {
			visited[value] = true
		}
	}
	for _, hop := range resource.Route {
		if visited[hop] {
			return ErrLoop
		}
	}
	return nil
}

type RemoteRef struct {
	ConnectionID string   `json:"connection_id"`
	Route        []string `json:"route"`
	Type         string   `json:"type"`
	ObjectID     string   `json:"object_id"`
}

func EncodeRemoteRef(ref RemoteRef) (string, error) {
	if ref.ConnectionID == "" || ref.Type == "" || ref.ObjectID == "" || len(ref.Route) == 0 {
		return "", errors.New("incomplete remote reference")
	}
	raw, err := json.Marshal(ref)
	if err != nil {
		return "", err
	}
	return remoteRefPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

func DecodeRemoteRef(value string) (RemoteRef, bool, error) {
	if !strings.HasPrefix(value, remoteRefPrefix) {
		return RemoteRef{}, false, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, remoteRefPrefix))
	if err != nil {
		return RemoteRef{}, true, errors.New("invalid remote reference")
	}
	var ref RemoteRef
	if err := json.Unmarshal(raw, &ref); err != nil {
		return RemoteRef{}, true, errors.New("invalid remote reference")
	}
	if ref.ConnectionID == "" || ref.Type == "" || ref.ObjectID == "" || len(ref.Route) == 0 || duplicate(ref.Route) || len(ref.Route) > MaxHops {
		return RemoteRef{}, true, errors.New("invalid remote reference")
	}
	return ref, true, nil
}

// CacheSnapshot replaces the projection for one actor and one connection.
// The cache remains a projection only; a fresh remote response always wins.
func (s *Service) CacheSnapshot(ctx context.Context, connectionID string, actor Actor, snapshot ResourceSnapshot) error {
	meta, err := s.Meta(ctx)
	if err != nil {
		return err
	}
	for _, resource := range snapshot.Resources {
		if err := validateProjectedResourceRoute(resource, meta.InstanceUUID, actor.Path); err != nil {
			return err
		}
	}
	snapshot.Resources = DeduplicateResources(snapshot.Resources)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
        DELETE FROM remote_resource_cache
         WHERE connection_id = ? AND actor_origin_uuid = ? AND actor_user_id = ?`,
		connectionID, actor.OriginInstanceUUID, actor.OriginUserID); err != nil {
		return err
	}
	fetchedAt := snapshot.FetchedAt
	if fetchedAt == "" {
		fetchedAt = db.Now()
	}
	for _, resource := range snapshot.Resources {
		payload := string(resource.Payload)
		if payload == "" {
			payload = "{}"
		}
		route, _ := json.Marshal(resource.Route)
		if _, err := tx.ExecContext(ctx, `
            INSERT INTO remote_resource_cache
                (id, connection_id, actor_origin_uuid, actor_user_id, object_type,
                 remote_object_id, route_json, origin_instance_uuid, payload_json,
                 revision, fetched_at, stale)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
			ids.New(), connectionID, actor.OriginInstanceUUID, actor.OriginUserID,
			resource.Type, resource.ID, string(route), resource.OriginInstanceUUID,
			payload, resource.Revision, fetchedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type CachedResource struct {
	Resource
	ConnectionID string `json:"connection_id"`
	FetchedAt    string `json:"fetched_at"`
	Stale        bool   `json:"stale"`
}

func (s *Service) CachedResources(ctx context.Context, connectionID string, actor Actor, objectType string) ([]CachedResource, error) {
	rows, err := s.db.QueryContext(ctx, `
        SELECT remote_object_id, route_json, origin_instance_uuid, payload_json,
               revision, fetched_at, stale
          FROM remote_resource_cache
         WHERE connection_id = ? AND actor_origin_uuid = ? AND actor_user_id = ?
           AND object_type = ? ORDER BY remote_object_id`,
		connectionID, actor.OriginInstanceUUID, actor.OriginUserID, objectType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []CachedResource{}
	for rows.Next() {
		var item CachedResource
		var routeRaw, payloadRaw string
		var stale int
		item.Type = objectType
		item.ConnectionID = connectionID
		if err := rows.Scan(&item.ID, &routeRaw, &item.OriginInstanceUUID, &payloadRaw,
			&item.Revision, &item.FetchedAt, &stale); err != nil {
			return nil, err
		}
		item.Stale = stale != 0
		_ = json.Unmarshal([]byte(routeRaw), &item.Route)
		item.Payload = json.RawMessage(payloadRaw)
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Service) UpsertCachedResource(ctx context.Context, connectionID string, actor Actor, resource Resource, fetchedAt string, stale bool) error {
	if fetchedAt == "" {
		fetchedAt = db.Now()
	}
	routeRaw, _ := json.Marshal(resource.Route)
	payload := string(resource.Payload)
	if payload == "" {
		payload = "{}"
	}
	staleValue := 0
	if stale {
		staleValue = 1
	}
	_, err := s.db.ExecContext(ctx, `
        INSERT INTO remote_resource_cache
            (id, connection_id, actor_origin_uuid, actor_user_id, object_type,
             remote_object_id, route_json, origin_instance_uuid, payload_json,
             revision, fetched_at, stale)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(connection_id, actor_origin_uuid, actor_user_id, object_type, remote_object_id, route_json)
        DO UPDATE SET origin_instance_uuid = excluded.origin_instance_uuid,
                      payload_json = excluded.payload_json, revision = excluded.revision,
                      fetched_at = excluded.fetched_at, stale = excluded.stale`,
		ids.New(), connectionID, actor.OriginInstanceUUID, actor.OriginUserID,
		resource.Type, resource.ID, string(routeRaw), resource.OriginInstanceUUID,
		payload, resource.Revision, fetchedAt, staleValue)
	return err
}

func (s *Service) CachedResource(ctx context.Context, connectionID string, actor Actor, objectType, objectID string, route []string) (*CachedResource, error) {
	routeRaw, _ := json.Marshal(route)
	var item CachedResource
	var payloadRaw string
	var stale int
	item.Type = objectType
	item.ID = objectID
	item.ConnectionID = connectionID
	item.Route = append([]string(nil), route...)
	err := s.db.QueryRowContext(ctx, `
        SELECT origin_instance_uuid, payload_json, revision, fetched_at, stale
          FROM remote_resource_cache
         WHERE connection_id = ? AND actor_origin_uuid = ? AND actor_user_id = ?
           AND object_type = ? AND remote_object_id = ? AND route_json = ?`,
		connectionID, actor.OriginInstanceUUID, actor.OriginUserID, objectType, objectID, string(routeRaw)).
		Scan(&item.OriginInstanceUUID, &payloadRaw, &item.Revision, &item.FetchedAt, &stale)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	item.Payload = json.RawMessage(payloadRaw)
	item.Stale = stale != 0
	return &item, nil
}

func accessRank(value string) int {
	switch value {
	case AccessRead:
		return 1
	case AccessWrite:
		return 2
	case AccessAdmin:
		return 3
	default:
		return 0
	}
}

// LocalRemoteAllowed is retained as a compatibility adapter for older call
// sites. Human permissions for remote zones are assigned only on
// the authoritative target instance, so the controller does not apply a
// second ACL of its own.
func (s *Service) LocalRemoteAllowed(ctx context.Context, connectionID, userID, remoteZoneID, needed string) (bool, error) {
	return true, nil
}

// ReplaceLocalRemoteAccess atomically replaces the direct remote-zone scope of
// one local user or group. The encoded reference is stored as well as the
// stable connection/object pair so the UI can restore a selection exactly.
func (s *Service) ReplaceLocalRemoteAccess(ctx context.Context, subjectType, subjectID string, refs []string) error {
	if subjectType != "user" && subjectType != "group" {
		return errors.New("invalid remote ACL subject type")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		"DELETE FROM remote_zone_acl WHERE subject_type = ? AND subject_id = ?", subjectType, subjectID); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, encoded := range refs {
		ref, remote, err := DecodeRemoteRef(strings.TrimSpace(encoded))
		if err != nil || !remote || ref.Type != "zone" {
			if err == nil {
				err = errors.New("remote ACL entry is not a zone reference")
			}
			return err
		}
		key := ref.ConnectionID + "\x00" + ref.ObjectID
		if seen[key] {
			continue
		}
		seen[key] = true
		now := db.Now()
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO remote_zone_acl
				(id, connection_id, remote_zone_id, remote_ref, subject_type, subject_id, access, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, 'manage', ?, ?)`,
			ids.New(), ref.ConnectionID, ref.ObjectID, encoded, subjectType, subjectID, now, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DirectRemoteZoneRefs returns direct remote-zone assignments for one user or
// group. Legacy migrated rows without an encoded reference are reconstructed
// from the freshest matching cache entry where possible.
func (s *Service) DirectRemoteZoneRefs(ctx context.Context, subjectType, subjectID string) ([]string, error) {
	if subjectType != "user" && subjectType != "group" {
		return nil, errors.New("invalid remote ACL subject type")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT connection_id, remote_zone_id, remote_ref
		  FROM remote_zone_acl
		 WHERE subject_type = ? AND subject_id = ?
		 ORDER BY connection_id, remote_zone_id`, subjectType, subjectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []string{}
	for rows.Next() {
		var connectionID, objectID, encoded string
		if err := rows.Scan(&connectionID, &objectID, &encoded); err != nil {
			return nil, err
		}
		if strings.TrimSpace(encoded) == "" {
			var routeRaw string
			err := s.db.QueryRowContext(ctx, `
				SELECT route_json FROM remote_resource_cache
				 WHERE connection_id = ? AND object_type = 'zone' AND remote_object_id = ?
				 ORDER BY fetched_at DESC LIMIT 1`, connectionID, objectID).Scan(&routeRaw)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					continue
				}
				return nil, err
			}
			var route []string
			if err := json.Unmarshal([]byte(routeRaw), &route); err != nil {
				continue
			}
			encoded, err = EncodeRemoteRef(RemoteRef{ConnectionID: connectionID, Route: route, Type: "zone", ObjectID: objectID})
			if err != nil {
				continue
			}
		}
		result = append(result, encoded)
	}
	return result, rows.Err()
}

// SetLocalRemoteAccess remains as a compatibility adapter for older callers.
// Any non-empty access now means the single human "manage zone" grant.
func (s *Service) SetLocalRemoteAccess(ctx context.Context, connectionID, userID, remoteZoneID, access string) error {
	if strings.TrimSpace(access) == AccessNone {
		_, err := s.db.ExecContext(ctx, `
			DELETE FROM remote_zone_acl
			 WHERE connection_id = ? AND subject_type = 'user' AND subject_id = ? AND remote_zone_id = ?`,
			connectionID, userID, remoteZoneID)
		return err
	}
	now := db.Now()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO remote_zone_acl
			(id, connection_id, remote_zone_id, remote_ref, subject_type, subject_id, access, created_at, updated_at)
		VALUES (?, ?, ?, '', 'user', ?, 'manage', ?, ?)
		ON CONFLICT(connection_id, remote_zone_id, subject_type, subject_id) DO UPDATE SET
			access = 'manage', updated_at = excluded.updated_at`,
		ids.New(), connectionID, remoteZoneID, userID, now, now)
	return err
}

type QueueEntry struct {
	ID             string   `json:"id"`
	ConnectionID   string   `json:"connection_id"`
	Actor          Actor    `json:"actor"`
	Route          []string `json:"route"`
	ObjectType     string   `json:"object_type"`
	RemoteObjectID string   `json:"remote_object_id"`
	Operation      string   `json:"operation"`
	Payload        string   `json:"payload"`
	BaseRevision   string   `json:"base_revision"`
	Status         string   `json:"status"`
	Attempts       int      `json:"attempts"`
	Result         string   `json:"result"`
	CreatedAt      string   `json:"created_at"`
	UpdatedAt      string   `json:"updated_at"`
}

func (s *Service) QueueOperation(ctx context.Context, connectionID string, actor Actor, route []string, objectType, objectID, operation string, payload any, baseRevision string) (*QueueEntry, error) {
	payloadRaw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	routeRaw, _ := json.Marshal(route)
	now := db.Now()
	actorRaw, _ := json.Marshal(actor)
	item := &QueueEntry{
		ID: ids.New(), ConnectionID: connectionID, Actor: actor,
		Route: append([]string(nil), route...), ObjectType: objectType,
		RemoteObjectID: objectID, Operation: operation, Payload: string(payloadRaw),
		BaseRevision: baseRevision, Status: "queued", CreatedAt: now, UpdatedAt: now,
	}
	_, err = s.db.ExecContext(ctx, `
        INSERT INTO federation_offline_queue
            (id, connection_id, actor_origin_uuid, actor_user_id, actor_name, actor_json,
             route_json, object_type, remote_object_id, operation, payload_json,
             base_revision, status, attempts, result, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', 0, '', ?, ?)`,
		item.ID, connectionID, actor.OriginInstanceUUID, actor.OriginUserID,
		actor.DisplayName, string(actorRaw), string(routeRaw), objectType, objectID, operation,
		item.Payload, baseRevision, now, now)
	if err != nil {
		return nil, err
	}
	return item, nil
}

func (s *Service) ListQueue(ctx context.Context) ([]QueueEntry, error) {
	rows, err := s.db.QueryContext(ctx, `
        SELECT id, connection_id, actor_origin_uuid, actor_user_id, actor_name, actor_json,
               route_json, object_type, remote_object_id, operation, payload_json,
               base_revision, status, attempts, result, created_at, updated_at
          FROM federation_offline_queue ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []QueueEntry{}
	for rows.Next() {
		var item QueueEntry
		var actorRaw, routeRaw string
		if err := rows.Scan(&item.ID, &item.ConnectionID, &item.Actor.OriginInstanceUUID,
			&item.Actor.OriginUserID, &item.Actor.DisplayName, &actorRaw, &routeRaw, &item.ObjectType,
			&item.RemoteObjectID, &item.Operation, &item.Payload, &item.BaseRevision,
			&item.Status, &item.Attempts, &item.Result, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(actorRaw), &item.Actor); err != nil {
			return nil, fmt.Errorf("decoding queued actor context: %w", err)
		}
		if err := json.Unmarshal([]byte(routeRaw), &item.Route); err != nil {
			return nil, fmt.Errorf("decoding queued federation route: %w", err)
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Service) SetQueueResult(ctx context.Context, id, status, result string) error {
	if status != "applied" && status != "discarded" && status != "queued" {
		return fmt.Errorf("invalid queue status %q", status)
	}
	_, err := s.db.ExecContext(ctx, `
        UPDATE federation_offline_queue
           SET status = ?, result = ?, attempts = attempts + 1, updated_at = ?
         WHERE id = ?`, status, truncate(result, 1000), db.Now(), id)
	return err
}
