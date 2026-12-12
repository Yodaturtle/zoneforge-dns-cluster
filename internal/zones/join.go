package zones

// Adoption of a standalone node into a cluster.
//
// The most destructive operation in the product: it ends with a deleted zone
// on the node being added. It therefore runs in two stages - first a preview
// that changes nothing, then the execution with explicit confirmation.
//
// The order is not negotiable: **copy and verify first, then delete.** On any
// error the source stays. A zone lost through a half-finished operation is
// exactly the error the whole architecture is meant to prevent.

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"zoneforge/internal/clusters"
	"zoneforge/internal/dns/normalize"
	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/i18n"
	"zoneforge/internal/operations"
)

// JoinPreview describes what joining would do.
type JoinPreview struct {
	NodeID   string `json:"node_id"`
	NodeName string `json:"node_name"`

	ClusterID   string `json:"cluster_id"`
	ClusterName string `json:"cluster_name"`

	// OwnZones are zones this node holds as primary and the cluster does not
	// know.
	OwnZones []JoinZone `json:"own_zones"`

	// Conflicts are zones that already exist in the cluster under the same
	// name. They are never overwritten automatically.
	Conflicts []JoinZone `json:"conflicts"`

	// AlreadyCluster are zones the node already carries as secondary of the
	// target cluster. They are unproblematic.
	AlreadyCluster []string `json:"already_cluster"`

	// Blockers prevent joining entirely.
	Blockers []string `json:"blockers"`
}

// JoinZone is a zone on the node being added.
type JoinZone struct {
	Name       string `json:"name"`
	Role       string `json:"role"`
	Serial     uint32 `json:"serial"`
	RRsetCount int    `json:"rrset_count"`
}

// CanProceed reports whether joining can run without further clarification.
func (p *JoinPreview) CanProceed() bool {
	return len(p.Blockers) == 0 && len(p.Conflicts) == 0
}

// PreviewJoin reads what is on a node and reports what joining would mean.
// This function changes nothing.
func (o *Orchestrator) PreviewJoin(ctx context.Context, nodeID, clusterID string) (*JoinPreview, error) {
	node, err := o.nodes.ByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}

	cluster, err := o.clusters.ByID(ctx, clusterID)
	if err != nil {
		return nil, err
	}

	preview := &JoinPreview{
		NodeID: node.ID, NodeName: node.Name,
		ClusterID: cluster.ID, ClusterName: cluster.Name,
	}

	// A node can belong to one cluster only.
	if existing, err := o.clusters.ClusterOf(ctx, node.ID); err == nil && existing != nil {
		if existing.ID != cluster.ID {
			preview.Blockers = append(preview.Blockers,
				i18n.TC(ctx, "clusters.join.already_member", i18n.P{"node": node.Name, "cluster": existing.Name}))
			return preview, nil
		}
	}

	if cluster.PrimaryNodeID == "" {
		preview.Blockers = append(preview.Blockers,
			i18n.TC(ctx, "clusters.join.no_primary", i18n.P{"cluster": cluster.Name}))
		return preview, nil
	}

	client, err := o.nodes.Client(node)
	if err != nil {
		preview.Blockers = append(preview.Blockers, i18n.TC(ctx, "clusters.join.node_unreachable", i18n.P{"reason": err.Error()}))
		return preview, nil
	}

	remote, err := client.Zones(ctx)
	if err != nil {
		preview.Blockers = append(preview.Blockers, i18n.TC(ctx, "clusters.join.zones_unreadable", i18n.P{"reason": err.Error()}))
		return preview, nil
	}

	// What the cluster already knows.
	clusterZones, err := o.zones.ListByCluster(ctx, cluster.ID)
	if err != nil {
		return nil, err
	}

	known := map[string]bool{}
	for _, zone := range clusterZones {
		known[normalize.Display(zone.Name)] = true
	}

	for _, zone := range remote {
		name := normalize.Display(zone.Name)

		if zone.PrimaryRole() != "primary" {
			// A secondary zone on this node is not data of its own.
			if known[name] {
				preview.AlreadyCluster = append(preview.AlreadyCluster, name)
			}
			continue
		}

		entry := JoinZone{Name: name, Role: "primary", Serial: zone.Serial}

		if known[name] {
			// Same name, two writable copies: a person must decide.
			// Overwriting automatically would discard one of them without
			// knowing its content.
			preview.Conflicts = append(preview.Conflicts, entry)
			continue
		}

		preview.OwnZones = append(preview.OwnZones, entry)
	}

	return preview, nil
}

// JoinCluster adds a standalone node to a cluster as secondary and moves its
// own zones over.
//
// adoptZones says whether the own zones are to be adopted. Without that
// consent the operation stops as soon as it finds any - silently deleting a
// zone would be unforgivable.
func (o *Orchestrator) JoinCluster(ctx context.Context, actor Actor, nodeID, clusterID string, adoptZones bool) (*operations.Operation, error) {
	node, err := o.nodes.ByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}

	rec, err := o.ops.Start(ctx, operations.StartInput{
		Type: "cluster.join", ObjectType: "node", ObjectID: node.ID,
		ObjectLabel: node.Name, ActorUserID: actor.UserID,
		ActorName: actor.Name, RequestID: actor.RequestID,
	})
	if err != nil {
		return nil, err
	}

	preview, err := o.PreviewJoin(ctx, nodeID, clusterID)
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

	if len(preview.Conflicts) > 0 {
		var names []string
		for _, zone := range preview.Conflicts {
			names = append(names, zone.Name)
		}

		err := errors.New(i18n.TC(ctx, "clusters.join.same_zones", i18n.P{"names": strings.Join(names, ", ")}))
		rec.Step(ctx, i18n.TC(ctx, "clusters.join.step_name_conflict"), node.ID, node.Name, err)

		return rec.Finish(ctx,
			i18n.TC(ctx, "clusters.join.same_zones_finish", i18n.P{"reason": err.Error()})), nil
	}

	if len(preview.OwnZones) > 0 && !adoptZones {
		err := errors.New(i18n.TC(ctx, "clusters.join.own_zones", i18n.P{"count": len(preview.OwnZones)}))
		rec.Step(ctx, i18n.TC(ctx, "clusters.join.step_own_zones"), node.ID, node.Name, err)

		return rec.Finish(ctx,
			i18n.TC(ctx, "clusters.join.own_zones_finish", i18n.P{"reason": err.Error()})), nil
	}

	cluster, err := o.clusters.ByID(ctx, clusterID)
	if err != nil {
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.join.cluster_missing")), err
	}

	// --- Adopt zones: copy, verify, then delete -----------------------------

	adopted := 0
	for _, zone := range preview.OwnZones {
		if err := o.adoptZoneIntoCluster(ctx, rec, actor, node.ID, cluster, zone.Name); err != nil {
			rec.Note(ctx, i18n.TC(ctx, "clusters.join.adopt", i18n.P{"zone": zone.Name}), err.Error())
			continue
		}
		adopted++
	}

	// --- Membership --------------------------------------------------------

	if err := o.clusters.AddNode(ctx, cluster.ID, node.ID); err != nil {
		rec.Step(ctx, i18n.TC(ctx, "clusters.join.step_join"), node.ID, node.Name, err)
		return rec.Finish(ctx, i18n.TC(ctx, "clusters.join.failed")), err
	}
	rec.Step(ctx, i18n.TC(ctx, "clusters.join.step_secondary"), node.ID, node.Name, nil)

	// --- Distribute --------------------------------------------------------

	result, err := o.SynchroniseCluster(ctx, actor, cluster.ID)
	if err != nil {
		rec.Note(ctx, i18n.TC(ctx, "clusters.join.sync"), err.Error())
	} else if result != nil {
		rec.Note(ctx, i18n.TC(ctx, "clusters.join.sync"), result.Message)
	}

	return rec.Finish(ctx, i18n.TC(ctx, "clusters.join.done", i18n.P{"node": node.Name, "cluster": cluster.Name, "count": adopted})), nil
}

// adoptZoneIntoCluster fetches a zone from the standalone node onto the
// cluster primary and deletes it there only afterwards.
//
// The order is the actual safety measure: deletion happens only once the copy
// on the primary verifiably has the same record sets. On any error the source
// stays untouched.
func (o *Orchestrator) adoptZoneIntoCluster(
	ctx context.Context,
	rec *operations.Recorder,
	actor Actor,
	sourceNodeID string,
	cluster *clusters.Cluster,
	zoneName string,
) error {
	sourceNode, err := o.nodes.ByID(ctx, sourceNodeID)
	if err != nil {
		return err
	}

	sourceClient, err := o.nodes.Client(sourceNode)
	if err != nil {
		return err
	}

	primaryNode, err := o.nodes.ByID(ctx, cluster.PrimaryNodeID)
	if err != nil {
		return err
	}

	primaryClient, err := o.nodes.Client(primaryNode)
	if err != nil {
		return err
	}

	// --- 1. Read the content -----------------------------------------------

	source, err := sourceClient.Zone(ctx, zoneName)
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.TC(ctx, "clusters.join.error.content_unreadable"), err)
	}

	var rrsets []powerdns.RRset
	for _, rrset := range source.RRsets {
		// The SOA set is created anew on the primary; taking it along would
		// confuse the serial of the target system.
		if strings.EqualFold(rrset.Type, "SOA") {
			continue
		}
		rrsets = append(rrsets, rrset)
	}

	rec.Step(ctx, i18n.TC(ctx, "clusters.join.zone_read", i18n.P{"zone": zoneName, "count": len(rrsets)}),
		sourceNode.ID, sourceNode.Name, nil)

	// --- 2. Create on the primary -------------------------------------------

	nameservers := nameserversFrom(rrsets, zoneName, cluster.DefaultNameservers)
	if len(nameservers) == 0 {
		return errors.New(i18n.TC(ctx, "clusters.join.error.no_ns"))
	}

	if _, err := primaryClient.CreateZone(ctx, powerdns.CreateZoneInput{
		Name:        zoneName,
		Kind:        "Master",
		Nameservers: nameservers,
		// Without this value the serial stays the same after a record change,
		// and no secondary fetches anything.
		SOAEditAPI: "DEFAULT",
	}); err != nil {
		return fmt.Errorf("%s: %w", i18n.TC(ctx, "clusters.join.error.create_on", i18n.P{"node": primaryNode.Name}), err)
	}
	rec.Step(ctx, i18n.TC(ctx, "clusters.join.step_created", i18n.P{"zone": zoneName, "node": primaryNode.Name}),
		primaryNode.ID, primaryNode.Name, nil)

	// Everything except the apex NS in one go: CreateZone has set those
	// already, and writing them again would only replace them.
	var toWrite []powerdns.RRset
	for _, rrset := range rrsets {
		// Display() never returns "@" - RelativeName does, placing the name
		// relative to the zone. Comparing with Display would always have been
		// false, and the apex NS would have been written twice.
		if strings.EqualFold(rrset.Type, "NS") &&
			normalize.RelativeName(rrset.Name, zoneName) == "@" {
			continue
		}
		toWrite = append(toWrite, rrset)
	}

	if len(toWrite) > 0 {
		if err := primaryClient.PatchRRsets(ctx, zoneName, toWrite); err != nil {
			return fmt.Errorf("%s: %w", i18n.TC(ctx, "clusters.join.error.write_records"), err)
		}
	}

	// --- 3. Verify before deleting ------------------------------------------

	target, err := primaryClient.Zone(ctx, zoneName)
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.TC(ctx, "clusters.join.error.copy_unchecked"), err)
	}

	if missing := missingRRsets(rrsets, target.RRsets); len(missing) > 0 {
		return errors.New(i18n.TC(ctx, "clusters.join.error.copy_incomplete", i18n.P{"node": primaryNode.Name, "missing": strings.Join(missing, ", ")}))
	}

	rec.Step(ctx, i18n.TC(ctx, "clusters.join.step_copy_checked", i18n.P{"zone": zoneName}),
		primaryNode.ID, primaryNode.Name, nil)

	// --- 4. Only now remove the source --------------------------------------

	if err := sourceClient.DeleteZone(ctx, zoneName); err != nil {
		return fmt.Errorf("%s: %w", i18n.TC(ctx, "clusters.join.error.source_not_removed"), err)
	}
	rec.Step(ctx, i18n.TC(ctx, "clusters.join.step_source_removed", i18n.P{"zone": zoneName, "node": sourceNode.Name}),
		sourceNode.ID, sourceNode.Name, nil)

	// --- 5. Keep as a cluster zone ------------------------------------------

	zone, err := o.zones.ByName(ctx, zoneName)
	if err != nil || zone == nil {
		zone, err = o.zones.Create(ctx, CreateInput{
			Name: zoneName, ClusterID: cluster.ID,
		})
		if err != nil {
			return fmt.Errorf("%s: %w", i18n.TC(ctx, "clusters.join.error.adopt_failed"), err)
		}
	}

	if _, err := o.zones.AddPlacement(ctx, zone.ID, primaryNode.ID, RolePrimary); err != nil {
		rec.Note(ctx, zoneName, i18n.TC(ctx, "clusters.join.placement_failed", i18n.P{"reason": err.Error()}))
	}

	return nil
}

// nameserversFrom reads the NS records at the apex, or takes the cluster
// default if the zone has none.
func nameserversFrom(rrsets []powerdns.RRset, zoneName, fallback string) []string {
	var names []string

	for _, rrset := range rrsets {
		if !strings.EqualFold(rrset.Type, "NS") ||
			normalize.RelativeName(rrset.Name, zoneName) != "@" {
			continue
		}
		for _, record := range rrset.Records {
			if trimmed := strings.TrimSpace(record.Content); trimmed != "" {
				names = append(names, trimmed)
			}
		}
	}

	if len(names) > 0 {
		return names
	}

	for _, line := range strings.Split(fallback, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			names = append(names, trimmed)
		}
	}
	return names
}

// missingRRsets compares what should have been written with what arrived.
// Name and type are compared - the content may differ through normalisation,
// a missing set cannot.
func missingRRsets(want, have []powerdns.RRset) []string {
	present := map[string]bool{}
	for _, rrset := range have {
		present[strings.ToLower(rrset.Name)+"/"+strings.ToUpper(rrset.Type)] = true
	}

	var missing []string
	for _, rrset := range want {
		key := strings.ToLower(rrset.Name) + "/" + strings.ToUpper(rrset.Type)
		if !present[key] {
			missing = append(missing, rrset.Name+" "+rrset.Type)
		}
	}
	return missing
}
