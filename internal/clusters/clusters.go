// Package clusters groups nodes that serve the same zones together.
//
// A cluster is bookkeeping, not a technical binding: PowerDNS nodes do not
// know about it. What makes them a cluster is that Zoneforge places zones on
// them together and compares them against each other.
package clusters

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"zoneforge/internal/db"
	"zoneforge/internal/i18n"
	"zoneforge/internal/ids"
)

var (
	ErrNotFound  = errors.New("cluster not found")
	ErrNameTaken = errors.New("a cluster with this name already exists")
	ErrNotMember = errors.New("this node is not a member of the cluster")
)

type Cluster struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Color       string   `json:"color"`
	NodeIDs     []string `json:"node_ids"`

	// PrimaryNodeID is the node that holds the writable copy.
	//
	// The cluster answers this question once. Asking it again for every zone,
	// although the answer is the same for all zones of the cluster, is not
	// flexibility but a source of errors. A zone may deviate, but only later
	// and deliberately.
	PrimaryNodeID string `json:"primary_node_id"`

	// DefaultNameservers are applied when a zone is created, one line per
	// name server.
	DefaultNameservers string `json:"default_nameservers"`

	// TSIGKeyID secures zone transfers within this cluster.
	//
	// The key belongs to the cluster, not to the individual zone: that
	// PowerDNS binds it per zone through metadata is a technical detail. For
	// the administrator "is transfer in this cluster secured" is one
	// question, not one per zone.
	TSIGKeyID string `json:"tsig_key_id"`

	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

type Store struct{ db *db.DB }

func NewStore(database *db.DB) *Store { return &Store{db: database} }

func (s *Store) Create(ctx context.Context, name, description, color string) (*Cluster, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("name must not be empty")
	}

	cluster := &Cluster{
		ID:          ids.New(),
		Name:        name,
		Description: strings.TrimSpace(description),
		Color:       strings.TrimSpace(color),
		CreatedAt:   db.Now(),
		UpdatedAt:   db.Now(),
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO clusters (id, name, description, color, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		cluster.ID, cluster.Name, cluster.Description, cluster.Color,
		cluster.CreatedAt, cluster.UpdatedAt)
	if err != nil {
		if isUnique(err) {
			return nil, ErrNameTaken
		}
		return nil, fmt.Errorf("creating cluster: %w", err)
	}
	return cluster, nil
}

func (s *Store) List(ctx context.Context) ([]*Cluster, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, description, color, COALESCE(primary_node_id, ''),
		       default_nameservers, COALESCE(tsig_key_id, ''),
		       created_at, updated_at
		  FROM clusters ORDER BY LOWER(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*Cluster
	for rows.Next() {
		var c Cluster
		if err := rows.Scan(&c.ID, &c.Name, &c.Description, &c.Color,
			&c.PrimaryNodeID, &c.DefaultNameservers, &c.TSIGKeyID,
			&c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		result = append(result, &c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for _, cluster := range result {
		members, err := s.Members(ctx, cluster.ID)
		if err != nil {
			return nil, err
		}
		cluster.NodeIDs = members
	}
	return result, nil
}

func (s *Store) ByID(ctx context.Context, id string) (*Cluster, error) {
	if !ids.Valid(id) {
		return nil, ErrNotFound
	}

	var c Cluster
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, description, color, COALESCE(primary_node_id, ''),
		       default_nameservers, COALESCE(tsig_key_id, ''),
		       created_at, updated_at
		  FROM clusters WHERE id = ?`, id).
		Scan(&c.ID, &c.Name, &c.Description, &c.Color, &c.PrimaryNodeID,
			&c.DefaultNameservers, &c.TSIGKeyID, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	members, err := s.Members(ctx, c.ID)
	if err != nil {
		return nil, err
	}
	c.NodeIDs = members
	return &c, nil
}

// UpdateInput describes a change. Nil means unchanged.
type UpdateInput struct {
	Name               *string
	Description        *string
	Color              *string
	PrimaryNodeID      *string
	DefaultNameservers *string
	TSIGKeyID          *string
}

// UpdateSettings changes the defaults of a cluster.
func (s *Store) UpdateSettings(ctx context.Context, id string, in UpdateInput) (*Cluster, error) {
	cluster, err := s.ByID(ctx, id)
	if err != nil {
		return nil, err
	}

	if in.Name != nil && strings.TrimSpace(*in.Name) != "" {
		cluster.Name = strings.TrimSpace(*in.Name)
	}
	if in.Description != nil {
		cluster.Description = strings.TrimSpace(*in.Description)
	}
	if in.Color != nil {
		cluster.Color = strings.TrimSpace(*in.Color)
	}
	if in.DefaultNameservers != nil {
		cluster.DefaultNameservers = strings.TrimSpace(*in.DefaultNameservers)
	}
	if in.TSIGKeyID != nil {
		cluster.TSIGKeyID = strings.TrimSpace(*in.TSIGKeyID)
	}

	if in.PrimaryNodeID != nil {
		wanted := strings.TrimSpace(*in.PrimaryNodeID)

		// A primary that is not a member would be a statement about a node
		// that does not belong to the cluster.
		if wanted != "" {
			members, err := s.Members(ctx, cluster.ID)
			if err != nil {
				return nil, err
			}
			found := false
			for _, member := range members {
				if member == wanted {
					found = true
					break
				}
			}
			if !found {
				return nil, errors.New(i18n.TC(ctx, "clusters.error.primary_not_member"))
			}
		}
		cluster.PrimaryNodeID = wanted
	}

	cluster.UpdatedAt = db.Now()

	var primary any
	if cluster.PrimaryNodeID != "" {
		primary = cluster.PrimaryNodeID
	}

	_, err = s.db.ExecContext(ctx, `
		UPDATE clusters SET name = ?, description = ?, color = ?,
		                    primary_node_id = ?, default_nameservers = ?,
		                    tsig_key_id = ?, updated_at = ?
		 WHERE id = ?`,
		cluster.Name, cluster.Description, cluster.Color, primary,
		cluster.DefaultNameservers, nullIfEmpty(cluster.TSIGKeyID),
		cluster.UpdatedAt, cluster.ID)
	if err != nil && isUnique(err) {
		return nil, ErrNameTaken
	}
	return cluster, err
}

func (s *Store) Update(ctx context.Context, id, name, description, color string) (*Cluster, error) {
	cluster, err := s.ByID(ctx, id)
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(name) != "" {
		cluster.Name = strings.TrimSpace(name)
	}
	cluster.Description = strings.TrimSpace(description)
	cluster.Color = strings.TrimSpace(color)
	cluster.UpdatedAt = db.Now()

	_, err = s.db.ExecContext(ctx, `
		UPDATE clusters SET name = ?, description = ?, color = ?, updated_at = ?
		 WHERE id = ?`,
		cluster.Name, cluster.Description, cluster.Color, cluster.UpdatedAt, cluster.ID)
	if err != nil {
		if isUnique(err) {
			return nil, ErrNameTaken
		}
		return nil, err
	}
	return cluster, nil
}

// Delete removes the cluster. Zones that pointed at it become standalone
// rather than disappearing - the foreign key is ON DELETE SET NULL, because
// losing a zone record because a grouping was deleted would be absurd.
func (s *Store) Delete(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx, "DELETE FROM clusters WHERE id = ?", id)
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

func (s *Store) Members(ctx context.Context, clusterID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT node_id FROM cluster_nodes WHERE cluster_id = ? ORDER BY added_at", clusterID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		result = append(result, id)
	}
	return result, rows.Err()
}

// AddNode adds a node. The first one becomes primary automatically - a
// cluster without a primary cannot carry zones, and asking now would be a
// question without an alternative.
// ErrNodeInOtherCluster reports that the node is already a member elsewhere.
var ErrNodeInOtherCluster = i18n.NewError("clusters.error.node_in_other_cluster")

func (s *Store) AddNode(ctx context.Context, clusterID, nodeID string) error {
	// A node belongs to at most one cluster. Two clusters sharing a node turn
	// "these nodes carry the same zones" into a guess - and nobody could say
	// which cluster defines the primary.
	var existing string
	err := s.db.QueryRowContext(ctx,
		"SELECT cluster_id FROM cluster_nodes WHERE node_id = ?", nodeID).Scan(&existing)
	switch {
	case err == nil && existing != clusterID:
		return ErrNodeInOtherCluster
	case err == nil:
		// Already a member of this cluster.
		return nil
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}

	_, err = s.db.ExecContext(ctx,
		"INSERT INTO cluster_nodes (cluster_id, node_id, added_at) VALUES (?, ?, ?)",
		clusterID, nodeID, db.Now())
	if err != nil && isUnique(err) {
		// Adding a node twice is not an error worth surfacing.
		return nil
	}
	if err != nil {
		return err
	}

	// The first node becomes primary. Asking when there is only one possible
	// answer is not diligence - and a cluster without a primary cannot carry
	// a zone.
	_, err = s.db.ExecContext(ctx, `
		UPDATE clusters SET primary_node_id = ?, updated_at = ?
		 WHERE id = ? AND primary_node_id IS NULL`,
		nodeID, db.Now(), clusterID)
	return err
}

// RemoveNode only changes the grouping. Zones already placed on that node stay
// where they are; removing them is a separate, deliberate operation.
func (s *Store) RemoveNode(ctx context.Context, clusterID, nodeID string) error {
	result, err := s.db.ExecContext(ctx,
		"DELETE FROM cluster_nodes WHERE cluster_id = ? AND node_id = ?", clusterID, nodeID)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotMember
	}
	return nil
}

func (s *Store) IsMember(ctx context.Context, clusterID, nodeID string) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM cluster_nodes WHERE cluster_id = ? AND node_id = ?",
		clusterID, nodeID).Scan(&count)
	return count > 0, err
}

func isUnique(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "duplicate") ||
		strings.Contains(msg, "primary key")
}

// nullIfEmpty keeps foreign keys clean: an empty string would reference
// nothing, NULL says the same and can be checked.
func nullIfEmpty(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

// ClusterOf returns the cluster a node belongs to - or nil if it is
// standalone.
func (s *Store) ClusterOf(ctx context.Context, nodeID string) (*Cluster, error) {
	var clusterID string

	err := s.db.QueryRowContext(ctx,
		"SELECT cluster_id FROM cluster_nodes WHERE node_id = ?", nodeID).Scan(&clusterID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return s.ByID(ctx, clusterID)
}
