package zones

// The two transitions between standalone and cluster besides joining: a
// member leaving, and a standalone node becoming the primary of a new
// cluster.
//
// Both follow the same rule as joining: show first what will happen, then act
// on consent. And delete nothing unless a valid copy verifiably exists
// elsewhere.

import (
	"context"
	"errors"
	"strings"

	"zoneforge/internal/clusters"
	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/i18n"
	"zoneforge/internal/operations"
)

// LeavePreview describes what leaving would mean.
type LeavePreview struct {
	NodeID   string `json:"node_id"`
	NodeName string `json:"node_name"`

	ClusterID   string `json:"cluster_id"`
	ClusterName string `json:"cluster_name"`

	// IsPrimary reports whether this node is the primary of its cluster. Then
	// leaving is blocked.
	IsPrimary bool `json:"is_primary"`

	// ClusterZones are on this node as secondary and belong to the cluster.
	// Their copy on the primary stays untouched.
	ClusterZones []string `json:"cluster_zones"`

	// ForeignZones do not belong to the cluster. They always stay and make
	// the node a standalone node with data.
	ForeignZones []string `json:"foreign_zones"`

	Blockers []string `json:"blockers"`
}

// PreviewLeave reads what is on the node. Changes nothing.
func (o *Orchestrator) PreviewLeave(ctx context.Context, nodeID string) (*LeavePreview, error) {
	node, err := o.nodes.ByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}

	preview := &LeavePreview{NodeID: node.ID, NodeName: node.Name}

	cluster, err := o.clusters.ClusterOf(ctx, node.ID)
	if err != nil {
		return nil, err
	}
	if cluster == nil {
		preview.Blockers = append(preview.Blockers,
			i18n.TC(ctx, "clusters.leave.not_member", i18n.P{"node": node.Name}))
		return preview, nil
	}

	preview.ClusterID = cluster.ID
	preview.ClusterName = cluster.Name

	// The primary cannot leave. A cluster without a writable copy could no
	// longer be managed, and which secondary takes its place is a decision,
	// not a side effect.
	if cluster.PrimaryNodeID == node.ID {
		preview.IsPrimary = true
		preview.Blockers = append(preview.Blockers,
			i18n.TC(ctx, "clusters.leave.is_primary", i18n.P{"node": node.Name, "cluster": cluster.Name}))
		return preview, nil
	}

	clusterZones, err := o.zones.ListByCluster(ctx, cluster.ID)
	if err != nil {
		return nil, err
	}

	known := map[string]bool{}
	for _, zone := range clusterZones {
		for _, placement := range zone.Placements {
			if placement.NodeID == node.ID {
				preview.ClusterZones = append(preview.ClusterZones, zone.Display())
				known[normalize.Display(zone.Name)] = true
			}
		}
	}

	// Whatever else is there is only known by the node itself.
	client, err := o.nodes.Client(node)
	if err == nil {
		if remote, err := client.Zones(ctx); err == nil {
			for _, zone := range remote {
				name := normalize.Display(zone.Name)
				if !known[name] {
					preview.ForeignZones = append(preview.ForeignZones, name)
				}
			}
		}
	}

	return preview, nil
}

// LeaveCluster ends the membership and makes the node standalone.
//
// removeZones decides about the cluster zones on this node. Deleting them is
// safe: they are secondary copies and the original lives on the primary.
// Keeping them is acceptable too - the node then keeps serving them but gets
// no updates any more.
func (o *Orchestrator) LeaveCluster(ctx context.Context, actor Actor, nodeID string, removeZones bool) (*operations.Operation, error) {
	node, err := o.nodes.ByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}

	rec, err := o.ops.Start(ctx, operations.StartInput{
		Type: "cluster.leave", ObjectType: "node", ObjectID: node.ID,
		ObjectLabel: node.Name, ActorUserID: actor.UserID,
		ActorName: actor.Name, RequestID: actor.RequestID,
	})
	if err != nil {
		return nil, err
	}

	preview, err := o.PreviewLeave(ctx, nodeID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "clusters.join.step_precheck"), node.ID, node.Name, err)
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.join.precheck_failed")), err
	}

	for _, blocker := range preview.Blockers {
		rec.Step(ctx, i18n.TC(ctx, "clusters.join.step_precheck"), node.ID, node.Name, errors.New(blocker))
	}
	if len(preview.Blockers) > 0 {
		return rec.Finish(ctx, strings.Join(preview.Blockers, " · ")), nil
	}

	clusterID := preview.ClusterID
	affected := 0

	clusterZones, err := o.zones.ListByCluster(ctx, clusterID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "clusters.check.step_zones"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.check.zones_unreadable")), err
	}

	for _, zone := range clusterZones {
		carries := false
		for _, placement := range zone.Placements {
			if placement.NodeID == node.ID {
				carries = true
			}
		}
		if !carries {
			continue
		}

		if removeZones {
			// Placement first, then the zone: if deleting fails, an orphaned
			// copy remains, but no false statement in Zoneforge.
			result, err := o.RemoveSecondary(ctx, actor, zone.ID, node.ID, true)
			if err != nil || (result != nil && result.Status != operations.StatusSucceeded) {
				message := i18n.TC(ctx, "common.state.failed_lower")
				if result != nil {
					message = result.Message
				}
				rec.Note(ctx, zone.Display(), message)
				continue
			}
			rec.Step(ctx, i18n.TC(ctx, "clusters.leave.step_removed", i18n.P{"zone": zone.Display()}), node.ID, node.Name, nil)
		} else {
			if err := o.zones.RemovePlacement(ctx, zone.ID, node.ID); err != nil {
				rec.Note(ctx, zone.Display(), err.Error())
				continue
			}
			rec.Step(ctx, i18n.TC(ctx, "clusters.leave.step_detached", i18n.P{"zone": zone.Display()}),
				node.ID, node.Name, nil)
		}

		affected++

		// The primary must no longer notify it nor allow it to transfer.
		if err := o.syncNotifyTargets(ctx, zone); err != nil {
			rec.Note(ctx, zone.Display(), i18n.TC(ctx, "clusters.sync.transfer_settings", i18n.P{"subject": err.Error()}))
		}
	}

	if err := o.clusters.RemoveNode(ctx, clusterID, node.ID); err != nil {
		rec.Step(ctx, i18n.TC(ctx, "clusters.leave.step"), node.ID, node.Name, err)
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.leave.failed")), err
	}

	rec.Step(ctx, i18n.TC(ctx, "clusters.leave.step_standalone", i18n.P{"node": node.Name}), node.ID, node.Name, nil)

	message := i18n.TC(ctx, "clusters.leave.done", i18n.P{"node": node.Name, "cluster": preview.ClusterName, "count": affected})

	if len(preview.ForeignZones) > 0 {
		message += i18n.TC(ctx, "clusters.leave.foreign_zones_suffix", i18n.P{"count": len(preview.ForeignZones)})
	}

	return rec.Finish(ctx, message), nil
}

// --- Promotion to cluster primary -------------------------------------------

// PromoteInput describes the new cluster.
type PromoteInput struct {
	NodeID      string
	ClusterName string
	Description string
	// Nameservers become the cluster default. Empty means: derive from the NS
	// records of the first adopted zone.
	Nameservers string
}

// PromoteToCluster turns a standalone node into the primary of a new cluster
// and takes over its zones as cluster zones.
//
// Nothing is moved or deleted: the zones already are where they belong.
// Zoneforge only manages them as cluster zones from now on, so a node added
// later gets them automatically.
func (o *Orchestrator) PromoteToCluster(ctx context.Context, actor Actor, in PromoteInput) (*operations.Operation, error) {
	node, err := o.nodes.ByID(ctx, in.NodeID)
	if err != nil {
		return nil, err
	}

	rec, err := o.ops.Start(ctx, operations.StartInput{
		Type: "cluster.promote_node", ObjectType: "node", ObjectID: node.ID,
		ObjectLabel: node.Name, ActorUserID: actor.UserID,
		ActorName: actor.Name, RequestID: actor.RequestID,
	})
	if err != nil {
		return nil, err
	}

	if existing, err := o.clusters.ClusterOf(ctx, node.ID); err == nil && existing != nil {
		err := errors.New(i18n.TC(ctx, "clusters.join.already_member", i18n.P{"node": node.Name, "cluster": existing.Name}))
		rec.Step(ctx, i18n.TC(ctx, "clusters.join.step_precheck"), node.ID, node.Name, err)
		return rec.Finish(ctx, err.Error()), nil
	}

	client, err := o.nodes.Client(node)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "clusters.create.step_connection"), node.ID, node.Name, err)
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.create.node_unreachable")), nil
	}

	remote, err := client.Zones(ctx)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "clusters.create.step_read_zones"), node.ID, node.Name, err)
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.check.zones_unreadable")), nil
	}

	cluster, err := o.clusters.Create(ctx, in.ClusterName, in.Description, "")
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "clusters.create.step_cluster"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.create.failed")), err
	}
	rec.Step(ctx, i18n.TC(ctx, "clusters.create.step_created", i18n.P{"cluster": cluster.Name}), "", "", nil)

	// AddNode makes the first node primary automatically.
	if err := o.clusters.AddNode(ctx, cluster.ID, node.ID); err != nil {
		rec.Step(ctx, i18n.TC(ctx, "clusters.create.step_set_primary"), node.ID, node.Name, err)
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.create.node_not_added")), err
	}
	rec.Step(ctx, i18n.TC(ctx, "clusters.create.step_primary", i18n.P{"node": node.Name}), node.ID, node.Name, nil)

	adopted := 0
	for _, remoteZone := range remote {
		if remoteZone.PrimaryRole() != "primary" {
			// A secondary zone has its primary elsewhere; it is not part of
			// this node's data.
			continue
		}

		name := normalize.Display(remoteZone.Name)

		zone, err := o.zones.ByName(ctx, name)
		if err == nil && zone != nil {
			// Already known: only add the cluster assignment.
			if _, err := o.zones.SetCluster(ctx, zone.ID, cluster.ID); err != nil {
				rec.Note(ctx, name, err.Error())
				continue
			}
		} else {
			zone, err = o.zones.Create(ctx, CreateInput{
				Name: name, ClusterID: cluster.ID, ManagementMode: ModeManaged,
			})
			if err != nil {
				rec.Note(ctx, name, err.Error())
				continue
			}
		}

		if _, err := o.zones.AddPlacement(ctx, zone.ID, node.ID, RolePrimary); err != nil {
			rec.Note(ctx, name, i18n.TC(ctx, "clusters.sync.placement", i18n.P{"reason": err.Error()}))
		}

		rec.Step(ctx, i18n.TC(ctx, "clusters.create.step_zone_adopted", i18n.P{"zone": name}), node.ID, node.Name, nil)
		adopted++
	}

	// Store the name servers as cluster default.
	nameservers := strings.TrimSpace(in.Nameservers)
	if nameservers == "" && adopted > 0 {
		nameservers = o.nameserversOfFirstZone(ctx, client, remote)
	}

	if nameservers != "" {
		if _, err := o.clusters.UpdateSettings(ctx, cluster.ID, clusters.UpdateInput{
			DefaultNameservers: &nameservers,
		}); err != nil {
			rec.Note(ctx, i18n.TC(ctx, "clusters.create.nameservers"), err.Error())
		} else {
			rec.Step(ctx, i18n.TC(ctx, "clusters.create.step_nameservers"), "", "", nil)
		}
	}

	return rec.Finish(ctx, i18n.TC(ctx, "clusters.create.done", i18n.P{"node": node.Name, "cluster": cluster.Name, "count": adopted})), nil
}

// nameserversOfFirstZone reads the NS records of the first primary zone.
//
// As the default for the new cluster: the name servers this node already uses
// are almost always the ones new zones should get.
func (o *Orchestrator) nameserversOfFirstZone(
	ctx context.Context,
	client interface {
		Zone(ctx context.Context, name string) (*powerdns.Zone, error)
	},
	remote []powerdns.Zone,
) string {
	for _, entry := range remote {
		if entry.PrimaryRole() != "primary" {
			continue
		}

		zone, err := client.Zone(ctx, entry.Name)
		if err != nil {
			continue
		}

		names := nameserversFrom(zone.RRsets, entry.Name, "")
		if len(names) > 0 {
			return strings.Join(names, "\n")
		}
	}
	return ""
}
