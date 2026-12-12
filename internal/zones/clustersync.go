package zones

// The sub-steps of cluster synchronisation.
//
// They live in a file of their own so that orchestrate.go stays navigable.
// The entry point is Orchestrator.SynchroniseCluster.

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"zoneforge/internal/clusters"
	"zoneforge/internal/i18n"
	"zoneforge/internal/nodes"
	"zoneforge/internal/operations"
)

// syncClusterTSIG installs the cluster key on all members.
//
// The key belongs to the cluster: an administrator should not have to install
// it per node and zone. That PowerDNS binds it per zone is a technical detail
// hidden here.
func (o *Orchestrator) syncClusterTSIG(
	ctx context.Context,
	rec *operations.Recorder,
	cluster *clusters.Cluster,
	members []string,
	reachable map[string]bool,
	report *ClusterSyncReport,
) {
	if o.tsig == nil {
		rec.Note(ctx, "TSIG", i18n.TC(ctx, "clusters.sync.no_key_store"))
		return
	}

	key, err := o.tsig.ByID(ctx, cluster.TSIGKeyID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "clusters.sync.step_load_tsig"), "", "", err)
		report.NeedsDecision = append(report.NeedsDecision,
			i18n.TC(ctx, "clusters.sync.tsig_missing"))
		return
	}

	for _, nodeID := range members {
		if !reachable[nodeID] {
			continue
		}

		node, err := o.nodes.ByID(ctx, nodeID)
		if err != nil {
			continue
		}

		// InstallOn is idempotent: if the key is already there, nothing
		// happens. That matters because synchronisation may run any number of
		// times.
		if err := o.tsig.InstallOn(ctx, key.ID, nodeID); err != nil {
			rec.Step(ctx, i18n.TC(ctx, "clusters.sync.step_tsig_on", i18n.P{"node": node.Name}), node.ID, node.Name, err)
			continue
		}

		rec.Step(ctx, i18n.TC(ctx, "clusters.sync.step_tsig_present", i18n.P{"node": node.Name}), node.ID, node.Name, nil)
		report.TSIGInstalled++
	}
}

// syncClusterZone brings a single cluster zone back to its intended state.
func (o *Orchestrator) syncClusterZone(
	ctx context.Context,
	rec *operations.Recorder,
	actor Actor,
	cluster *clusters.Cluster,
	zone *Zone,
	members []string,
	reachable map[string]bool,
	report *ClusterSyncReport,
) {
	report.ZonesChecked++

	placed := map[string]bool{}
	for _, placement := range zone.Placements {
		placed[placement.NodeID] = true
	}

	// 1. Add missing placements. Safe to repair: the intended state says that
	//    every cluster member carries the zone.
	for _, nodeID := range members {
		if placed[nodeID] || nodeID == cluster.PrimaryNodeID {
			continue
		}

		node, err := o.nodes.ByID(ctx, nodeID)
		name := nodeID
		if err == nil {
			name = node.Name
		}

		if !reachable[nodeID] {
			rec.Skip(ctx, i18n.TC(ctx, "clusters.check.zone_on_node", i18n.P{"zone": zone.Display(), "node": name}), nodeID, name, i18n.TC(ctx, "common.state.unreachable_lower"))
			continue
		}

		result, err := o.AddSecondary(ctx, actor, zone.ID, nodeID)
		if err != nil || (result != nil && result.Status != operations.StatusSucceeded) {
			message := i18n.TC(ctx, "common.state.failed_lower")
			if result != nil {
				message = result.Message
			}
			rec.Note(ctx, i18n.TC(ctx, "clusters.check.zone_on_node", i18n.P{"zone": zone.Display(), "node": name}), message)
			continue
		}

		rec.Step(ctx, i18n.TC(ctx, "clusters.sync.step_secondary_added", i18n.P{"zone": zone.Display(), "node": name}), nodeID, name, nil)
		report.PlacementsAdded++
	}

	// 2. Update master addresses, NOTIFY targets and access list.
	result, correctedMasters, err := o.repairMastersWithCount(ctx, actor, zone.ID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "clusters.sync.transfer_settings", i18n.P{"subject": zone.Display()}), "", "", err)
	} else if result != nil {
		if result.Status == operations.StatusSucceeded {
			rec.Note(ctx, zone.Display(), result.Message)
			report.MastersFixed += correctedMasters
		} else {
			// A failed sub-repair must not disappear as a success in the
			// overall cluster synchronisation; it would otherwise hide, for
			// example, a rejected transfer ACL.
			rec.Step(ctx, i18n.TC(ctx, "clusters.sync.transfer_settings", i18n.P{"subject": zone.Display()}), "", "",
				fmt.Errorf("%s", result.Message))
		}
	}

	// 3. TSIG is bound by the master repair above (bindClusterTSIG), so
	//    every path that sets up or repairs secondaries applies it the same way.

	// 4. Trigger a transfer where the secondary lags behind.
	//
	//    This is where the authority of the primary takes effect: a secondary
	//    with a different serial is not only reported but asked to catch up.
	fresh, err := o.zones.ByID(ctx, zone.ID)
	if err != nil {
		return
	}

	var primarySerial uint32
	for _, placement := range fresh.Placements {
		if placement.Role == RolePrimary {
			primarySerial = placement.ObservedSerial
		}
	}

	var transferSecondaries []*nodes.Node
	for _, placement := range fresh.Placements {
		if placement.Role == RolePrimary || !reachable[placement.NodeID] {
			continue
		}
		if primarySerial == 0 || placement.ObservedSerial == primarySerial {
			continue
		}

		node, err := o.nodes.ByID(ctx, placement.NodeID)
		if err != nil {
			continue
		}

		client, err := o.nodes.Client(node)
		if err != nil {
			continue
		}

		err = client.Retrieve(ctx, fresh.Name)
		rec.Step(ctx, i18n.TC(ctx, "clusters.sync.transfer_triggered", i18n.P{"zone": fresh.Display(), "node": node.Name, "observed": placement.ObservedSerial, "expected": primarySerial}),
			node.ID, node.Name, err)

		if err == nil {
			report.TransfersQueued++
			transferSecondaries = append(transferSecondaries, node)
		}
	}

	// axfr-retrieve only confirms that PowerDNS accepted the request, not
	// that the transfer completed. Wait briefly for the new serial and then
	// refresh the observations, so the interface does not stay at serial 0 /
	// "no transfer" although the transfer succeeded seconds later.
	if len(transferSecondaries) > 0 {
		o.awaitTransfer(ctx, rec, fresh, transferSecondaries)
		o.observe(ctx, rec, fresh)
	}
}

// reportForeignZones reports zones on a cluster secondary that do not belong
// to the cluster.
//
// They are **not deleted**. By the model a cluster secondary must not carry
// standalone zones - but whether a zone found there is an orphaned artefact
// or valuable data cannot be decided by Zoneforge. Silent deletion would be
// exactly the error the whole architecture is meant to prevent.
func (o *Orchestrator) reportForeignZones(
	ctx context.Context,
	rec *operations.Recorder,
	cluster *clusters.Cluster,
	clusterZones []*Zone,
	members []string,
	reachable map[string]bool,
	report *ClusterSyncReport,
) {
	expected := map[string]bool{}
	for _, zone := range clusterZones {
		expected[strings.ToLower(strings.TrimSuffix(zone.Name, "."))] = true
	}

	for _, nodeID := range members {
		if nodeID == cluster.PrimaryNodeID || !reachable[nodeID] {
			continue
		}

		node, err := o.nodes.ByID(ctx, nodeID)
		if err != nil {
			continue
		}

		client, err := o.nodes.Client(node)
		if err != nil {
			continue
		}

		remote, err := client.Zones(ctx)
		if err != nil {
			continue
		}

		for _, zone := range remote {
			name := strings.ToLower(strings.TrimSuffix(zone.Name, "."))
			if expected[name] {
				continue
			}

			finding := i18n.TC(ctx, "clusters.sync.foreign_zone", i18n.P{"node": node.Name, "zone": name, "role": zone.PrimaryRole()})

			rec.Note(ctx, i18n.TC(ctx, "clusters.sync.foreign_zone_title"), finding)
			report.NeedsDecision = append(report.NeedsDecision, i18n.TC(ctx, "clusters.sync.foreign_zone_untouched", i18n.P{"finding": finding}))
		}
	}
}

// bindClusterTSIG installs the cluster key on every node that carries the
// zone and binds it to the zone: accepted for transfers on the primary, used
// for pulling on the secondaries. Without a cluster key nothing happens.
//
// It runs before transfers are triggered, so the first pull of a new
// secondary is already signed.
func (o *Orchestrator) bindClusterTSIG(ctx context.Context, rec *operations.Recorder, zoneID string) {
	if o.tsig == nil {
		return
	}
	zone, err := o.zones.ByID(ctx, zoneID)
	if err != nil || zone.ClusterID == "" || zone.ManagementMode != ModeManaged {
		return
	}
	cluster, err := o.clusters.ByID(ctx, zone.ClusterID)
	if err != nil || cluster.TSIGKeyID == "" {
		return
	}

	var problems []string
	primaryID := ""
	var secondaries []string
	for _, placement := range zone.Placements {
		if err := o.tsig.InstallOn(ctx, cluster.TSIGKeyID, placement.NodeID); err != nil {
			problems = append(problems, err.Error())
		}
		if placement.Role == RolePrimary {
			primaryID = placement.NodeID
		} else {
			secondaries = append(secondaries, placement.NodeID)
		}
	}

	// Binding is all or nothing: a node that lacks the key, or holds a
	// different one under its name, would break transfers once the zone
	// requires it. Unbound, transfers keep working by address.
	if len(problems) == 0 {
		found, err := o.tsig.AssignToZone(ctx, cluster.TSIGKeyID, zone.Name, primaryID, secondaries)
		problems = append(problems, found...)
		if err != nil {
			problems = append(problems, err.Error())
		}
	}

	var stepErr error
	if len(problems) > 0 {
		stepErr = errors.New(i18n.TC(ctx, "clusters.sync.tsig_assignment", i18n.P{"reason": strings.Join(problems, "; ")}))
	}
	rec.Step(ctx, i18n.TC(ctx, "clusters.sync.step_tsig_zone", i18n.P{"zone": zone.Display()}), "", "", stepErr)
}
