package zones

import (
	"context"
	"strings"

	"zoneforge/internal/i18n"
	"zoneforge/internal/operations"
)

// CheckCluster inspects the current cluster state without changing DNS data.
// It deliberately stays separate from SynchroniseCluster so a diagnostic
// action can never turn into an implicit repair.
func (o *Orchestrator) CheckCluster(ctx context.Context, actor Actor, clusterID string) (*operations.Operation, error) {
	cluster, err := o.clusters.ByID(ctx, clusterID)
	if err != nil {
		return nil, err
	}

	rec, err := o.ops.Start(ctx, operations.StartInput{
		Type: "cluster.check", ObjectType: "cluster", ObjectID: cluster.ID,
		ObjectLabel: cluster.Name, ActorUserID: actor.UserID,
		ActorName: actor.Name, RequestID: actor.RequestID,
	})
	if err != nil {
		return nil, err
	}

	members, err := o.clusters.Members(ctx, cluster.ID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "clusters.check.members"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.check.members_unreadable")), err
	}

	issues := 0
	if len(members) == 0 {
		rec.Note(ctx, i18n.TC(ctx, "clusters.check.members"), i18n.TC(ctx, "clusters.check.no_nodes"))
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.check.no_nodes_result")), nil
	}

	memberSet := make(map[string]bool, len(members))
	for _, nodeID := range members {
		memberSet[nodeID] = true
	}
	if cluster.PrimaryNodeID == "" || !memberSet[cluster.PrimaryNodeID] {
		issues++
		rec.Note(ctx, i18n.TC(ctx, "clusters.check.primary"), i18n.TC(ctx, "clusters.check.primary_missing"))
	}

	reachable := make(map[string]bool, len(members))
	for _, nodeID := range members {
		node, err := o.nodes.ByID(ctx, nodeID)
		if err != nil {
			issues++
			rec.Note(ctx, "Node", i18n.TC(ctx, "clusters.check.node_not_in_database", i18n.P{"node": nodeID}))
			continue
		}
		result, err := o.nodes.Selftest(ctx, node)
		if err != nil || !result.OK {
			issues++
			message := i18n.TC(ctx, "common.state.unreachable_lower")
			if err != nil {
				message = err.Error()
			} else if result.Message != "" {
				message = result.Message
			}
			rec.Note(ctx, i18n.TC(ctx, "clusters.check.reachability", i18n.P{"node": node.Name}), message)
			continue
		}
		reachable[nodeID] = true
		rec.Step(ctx, i18n.TC(ctx, "clusters.check.reachability", i18n.P{"node": node.Name}), node.ID, node.Name, nil)
	}

	zoneList, err := o.zones.ListByCluster(ctx, cluster.ID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "clusters.check.step_zones"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.check.zones_unreadable")), err
	}

	var primaryTransferAddress string
	if cluster.PrimaryNodeID != "" {
		if primaryNode, err := o.nodes.ByID(ctx, cluster.PrimaryNodeID); err == nil {
			primaryTransferAddress = primaryNode.TransferAddress
		}
	}

	for _, zone := range zoneList {
		if zone.ManagementMode == ModeObserved {
			rec.Note(ctx, zone.Display(), i18n.TC(ctx, "zones.observed_only"))
			continue
		}

		var primarySerial uint32
		primaryPresent := false
		if primaryID := cluster.PrimaryNodeID; primaryID != "" && reachable[primaryID] {
			primaryNode, nodeErr := o.nodes.ByID(ctx, primaryID)
			if nodeErr == nil {
				state, role, serial, _ := o.probe(ctx, primaryID, zone.Name)
				if state != ObservedPresent {
					issues++
					rec.Note(ctx, i18n.TC(ctx, "clusters.check.zone_on_node", i18n.P{"zone": zone.Display(), "node": primaryNode.Name}),
						i18n.TC(ctx, "clusters.check.zone_missing"))
				} else {
					primaryPresent = true
					primarySerial = serial
					if role != "primary" && role != "native" {
						issues++
						rec.Note(ctx, i18n.TC(ctx, "clusters.check.zone_on_node", i18n.P{"zone": zone.Display(), "node": primaryNode.Name}),
							i18n.TC(ctx, "clusters.check.primary_role_missing"))
					}
				}
			}
		}

		for _, nodeID := range members {
			if nodeID == cluster.PrimaryNodeID || !reachable[nodeID] {
				continue
			}
			node, err := o.nodes.ByID(ctx, nodeID)
			if err != nil {
				continue
			}

			state, role, serial, _ := o.probe(ctx, nodeID, zone.Name)
			if state != ObservedPresent {
				issues++
				rec.Note(ctx, i18n.TC(ctx, "clusters.check.zone_on_node", i18n.P{"zone": zone.Display(), "node": node.Name}), i18n.TC(ctx, "clusters.check.zone_missing"))
				continue
			}

			if role == "primary" || role == "native" {
				issues++
				rec.Note(ctx, i18n.TC(ctx, "clusters.check.zone_on_node", i18n.P{"zone": zone.Display(), "node": node.Name}), i18n.TC(ctx, "clusters.check.secondary_claims_primary"))
			}

			if primaryTransferAddress != "" {
				client, clientErr := o.nodes.Client(node)
				if clientErr == nil {
					remoteZone, readErr := client.Zone(ctx, zone.Name)
					if readErr == nil && (len(remoteZone.Masters) != 1 || remoteZone.Masters[0] != primaryTransferAddress) {
						issues++
						rec.Note(ctx, i18n.TC(ctx, "clusters.check.zone_on_node", i18n.P{"zone": zone.Display(), "node": node.Name}),
							i18n.TC(ctx, "clusters.check.master_differs", i18n.P{"address": strings.Join(remoteZone.Masters, ", ")}))
					}
				}
			}

			if primaryPresent && primarySerial != 0 && serial != primarySerial {
				issues++
				rec.Note(ctx, i18n.TC(ctx, "clusters.check.zone_on_node", i18n.P{"zone": zone.Display(), "node": node.Name}),
					i18n.TC(ctx, "clusters.check.serial_differs", i18n.P{"serial": serial, "primary": primarySerial}))
			}
		}
	}

	message := i18n.TC(ctx, "clusters.check.zones_checked", i18n.P{"count": len(zoneList)})
	if issues == 0 {
		message += i18n.TC(ctx, "clusters.check.no_deviations_suffix")
	} else {
		message += i18n.TC(ctx, "clusters.check.findings_suffix", i18n.P{"count": issues})
	}
	message += i18n.TC(ctx, "clusters.check.no_changes_suffix")
	return rec.Finish(ctx, message), nil
}
