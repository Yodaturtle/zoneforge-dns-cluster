// Package zones owns the zone objects Zoneforge knows about and where it
// intends them to live.
//
// The zone record here is not a copy of the DNS data. PowerDNS stays the truth
// for records, serials and DNSSEC keys. What is stored here is intent: which
// node should carry this zone, in which role - plus the last observation of
// what is actually there. The gap between the two is what the interface shows.
package zones

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"zoneforge/internal/db"
	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
)

var (
	ErrNotFound  = errors.New("zone not found")
	ErrNameTaken = errors.New("this zone is already managed by Zoneforge")
	ErrNoPrimary = errors.New("the zone has no primary placement")
)

// Roles a placement can have. Per zone and node, never globally per node.
const (
	RolePrimary   = "primary"
	RoleSecondary = "secondary"
)

// Management modes.
const (
	// ModeManaged means Zoneforge may change this zone.
	ModeManaged = "managed"
	// ModeObserved means Zoneforge watches and reports, but never writes.
	ModeObserved = "observed"
)

// Observed states of a placement.
const (
	ObservedUnknown     = "unknown"
	ObservedPresent     = "present"
	ObservedMissing     = "missing"
	ObservedUnreachable = "unreachable"
	ObservedMismatch    = "mismatch"
)

type Zone struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	ClusterID      string `json:"cluster_id"`
	ManagementMode string `json:"management_mode"`
	DNSSECState    string `json:"dnssec_state"`
	// MissingSince is set when the zone is gone from its primary. Never
	// deleted automatically: a missing row and a rebuilt node look identical
	// from here, and the second case is when the placement matters most.
	MissingSince string      `json:"missing_since"`
	CreatedAt    string      `json:"created_at"`
	UpdatedAt    string      `json:"updated_at"`
	Placements   []Placement `json:"placements,omitempty"`
}

// Display returns the name without the trailing dot, for the interface.
func (z Zone) Display() string { return normalize.Display(z.Name) }

type Placement struct {
	ID             string `json:"id"`
	ZoneID         string `json:"zone_id"`
	NodeID         string `json:"node_id"`
	NodeName       string `json:"node_name"`
	Role           string `json:"role"`
	Desired        bool   `json:"desired"`
	ObservedState  string `json:"observed_state"`
	ObservedSerial uint32 `json:"observed_serial"`
	ObservedRole   string `json:"observed_role"`
	LastObservedAt string `json:"last_observed_at"`

	// ObservedLastCheck is the time this node last queried the primary
	// successfully, as Unix time. Set only for secondaries; 0 means it never
	// succeeded.
	ObservedLastCheck int64 `json:"observed_last_check"`
}

// InSync reports whether what was observed matches what was intended.
func (p Placement) InSync() bool {
	return p.ObservedState == ObservedPresent && p.ObservedRole == p.Role
}

type Store struct{ db *db.DB }

func NewStore(database *db.DB) *Store { return &Store{db: database} }

type CreateInput struct {
	Name           string
	Description    string
	ClusterID      string
	ManagementMode string
}

func (s *Store) Create(ctx context.Context, in CreateInput) (*Zone, error) {
	name, err := normalize.CanonicalZoneName(in.Name)
	if err != nil {
		return nil, err
	}

	mode := in.ManagementMode
	if mode != ModeObserved {
		mode = ModeManaged
	}

	zone := &Zone{
		ID:             ids.New(),
		Name:           name,
		Description:    strings.TrimSpace(in.Description),
		ClusterID:      in.ClusterID,
		ManagementMode: mode,
		DNSSECState:    "unsigned",
		CreatedAt:      db.Now(),
		UpdatedAt:      db.Now(),
	}

	var clusterID any
	if zone.ClusterID != "" {
		clusterID = zone.ClusterID
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO zones (id, name, description, cluster_id, management_mode,
		                   dnssec_state, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		zone.ID, zone.Name, zone.Description, clusterID, zone.ManagementMode,
		zone.DNSSECState, zone.CreatedAt, zone.UpdatedAt)
	if err != nil {
		if isUnique(err) {
			return nil, ErrNameTaken
		}
		return nil, fmt.Errorf("creating zone: %w", err)
	}
	return zone, nil
}

const zoneColumns = `z.id, z.name, z.description, COALESCE(z.cluster_id, ''),
	z.management_mode, z.dnssec_state, COALESCE(z.missing_since, ''),
	z.created_at, z.updated_at`

func scanZone(row interface{ Scan(...any) error }) (*Zone, error) {
	var z Zone
	err := row.Scan(&z.ID, &z.Name, &z.Description, &z.ClusterID,
		&z.ManagementMode, &z.DNSSECState, &z.MissingSince,
		&z.CreatedAt, &z.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &z, nil
}

func (s *Store) List(ctx context.Context) ([]*Zone, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+zoneColumns+" FROM zones z ORDER BY LOWER(z.name)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*Zone
	for rows.Next() {
		zone, err := scanZone(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, zone)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for _, zone := range result {
		placements, err := s.Placements(ctx, zone.ID)
		if err != nil {
			return nil, err
		}
		zone.Placements = placements
	}
	return result, nil
}

func (s *Store) ByID(ctx context.Context, id string) (*Zone, error) {
	if !ids.Valid(id) {
		return nil, ErrNotFound
	}

	row := s.db.QueryRowContext(ctx, "SELECT "+zoneColumns+" FROM zones z WHERE z.id = ?", id)
	zone, err := scanZone(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	placements, err := s.Placements(ctx, zone.ID)
	if err != nil {
		return nil, err
	}
	zone.Placements = placements
	return zone, nil
}

func (s *Store) ByName(ctx context.Context, name string) (*Zone, error) {
	row := s.db.QueryRowContext(ctx,
		"SELECT "+zoneColumns+" FROM zones z WHERE LOWER(z.name) = LOWER(?)", normalize.FQDN(name))
	zone, err := scanZone(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return zone, err
}

// Delete removes the zone from Zoneforge only. Whether the DNS data is also
// removed from the nodes is a separate decision the caller has to make
// explicitly - deleting a bookkeeping row must never silently destroy a zone.
func (s *Store) Delete(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx, "DELETE FROM zones WHERE id = ?", id)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// SetCluster assigns a zone to a cluster or removes the assignment.
//
// An empty clusterID makes the zone standalone. The placements stay
// untouched: where the zone lives does not change - only who sets the
// defaults and which zones cluster synchronisation looks at.
func (s *Store) SetCluster(ctx context.Context, id, clusterID string) (*Zone, error) {
	var value any
	if strings.TrimSpace(clusterID) != "" {
		value = clusterID
	}

	result, err := s.db.ExecContext(ctx,
		"UPDATE zones SET cluster_id = ?, updated_at = ? WHERE id = ?",
		value, db.Now(), id)
	if err != nil {
		return nil, err
	}

	affected, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, ErrNotFound
	}

	return s.ByID(ctx, id)
}

// SetDNSSECState stores the signing state last seen for a zone, so lists can
// show it without asking the primary.
func (s *Store) SetDNSSECState(ctx context.Context, id, state string) error {
	if state == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		"UPDATE zones SET dnssec_state = ?, updated_at = ? WHERE id = ? AND dnssec_state <> ?",
		state, db.Now(), id, state)
	return err
}

func (s *Store) SetManagementMode(ctx context.Context, id, mode string) error {
	if mode != ModeManaged && mode != ModeObserved {
		return fmt.Errorf("unknown management mode %q", mode)
	}
	_, err := s.db.ExecContext(ctx,
		"UPDATE zones SET management_mode = ?, updated_at = ? WHERE id = ?",
		mode, db.Now(), id)
	return err
}

// --- Placements -----------------------------------------------------------

func (s *Store) Placements(ctx context.Context, zoneID string) ([]Placement, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT p.id, p.zone_id, p.node_id, COALESCE(n.name, ?), p.role,
		       p.desired, p.observed_state, p.observed_serial, p.observed_role,
		       p.observed_last_check,
		       COALESCE(p.last_observed_at, '')
		  FROM zone_placements p
		  LEFT JOIN nodes n ON n.id = p.node_id
		 WHERE p.zone_id = ?
		 ORDER BY CASE p.role WHEN 'primary' THEN 0 ELSE 1 END, LOWER(n.name)`, i18n.TC(ctx, "common.state.removed_parenthesised"), zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := []Placement{}
	for rows.Next() {
		var p Placement
		var desired int
		if err := rows.Scan(&p.ID, &p.ZoneID, &p.NodeID, &p.NodeName, &p.Role,
			&desired, &p.ObservedState, &p.ObservedSerial, &p.ObservedRole,
			&p.ObservedLastCheck,
			&p.LastObservedAt); err != nil {
			return nil, err
		}
		p.Desired = desired != 0
		result = append(result, p)
	}
	return result, rows.Err()
}

// PrimaryPlacement returns the node that is supposed to hold the writable
// copy. Exactly one placement may have that role.
func (s *Store) PrimaryPlacement(ctx context.Context, zoneID string) (*Placement, error) {
	placements, err := s.Placements(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	for _, p := range placements {
		if p.Role == RolePrimary {
			return &p, nil
		}
	}
	return nil, ErrNoPrimary
}

func (s *Store) AddPlacement(ctx context.Context, zoneID, nodeID, role string) (*Placement, error) {
	if role != RolePrimary && role != RoleSecondary {
		return nil, fmt.Errorf("unknown role %q", role)
	}

	if role == RolePrimary {
		// Two primaries for one zone means two writable copies drifting apart.
		// Refusing here is cheaper than detecting the split later.
		if existing, err := s.PrimaryPlacement(ctx, zoneID); err == nil && existing.NodeID != nodeID {
			return nil, fmt.Errorf("zone already has a primary on node %s", existing.NodeName)
		}
	}

	placement := &Placement{
		ID: ids.New(), ZoneID: zoneID, NodeID: nodeID, Role: role,
		Desired: true, ObservedState: ObservedUnknown,
	}

	now := db.Now()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO zone_placements (id, zone_id, node_id, role, desired,
			observed_state, created_at, updated_at)
		VALUES (?, ?, ?, ?, 1, ?, ?, ?)`,
		placement.ID, zoneID, nodeID, role, ObservedUnknown, now, now)
	if err != nil {
		if isUnique(err) {
			// Already placed: promote or demote instead of duplicating.
			_, err = s.db.ExecContext(ctx,
				"UPDATE zone_placements SET role = ?, desired = 1, updated_at = ? WHERE zone_id = ? AND node_id = ?",
				role, now, zoneID, nodeID)
			if err != nil {
				return nil, err
			}
			return placement, nil
		}
		return nil, fmt.Errorf("adding placement: %w", err)
	}
	return placement, nil
}

func (s *Store) RemovePlacement(ctx context.Context, zoneID, nodeID string) error {
	_, err := s.db.ExecContext(ctx,
		"DELETE FROM zone_placements WHERE zone_id = ? AND node_id = ?", zoneID, nodeID)
	return err
}

// RecordObservation stores what a node actually reported.
//
// lastCheck is the time of the last successful SOA query at the primary, as
// PowerDNS reports it on the zone object. For a primary it is meaningless and
// stays 0.
func (s *Store) RecordObservation(ctx context.Context, zoneID, nodeID, state, observedRole string, serial uint32, lastCheck int64) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE zone_placements
		   SET observed_state = ?, observed_role = ?, observed_serial = ?,
		       observed_last_check = ?, last_observed_at = ?, updated_at = ?
		 WHERE zone_id = ? AND node_id = ?`,
		state, observedRole, serial, lastCheck, db.Now(), db.Now(), zoneID, nodeID)
	return err
}

func isUnique(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "duplicate")
}

// ListByCluster returns the managed zones of one cluster.
func (s *Store) ListByCluster(ctx context.Context, clusterID string) ([]*Zone, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+zoneColumns+" FROM zones z WHERE z.cluster_id = ? ORDER BY LOWER(z.name)",
		clusterID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*Zone
	for rows.Next() {
		zone, err := scanZone(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, zone)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for _, zone := range result {
		placements, err := s.Placements(ctx, zone.ID)
		if err != nil {
			return nil, err
		}
		zone.Placements = placements
	}
	return result, nil
}
