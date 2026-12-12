package zones

import (
	"context"
	"errors"

	"zoneforge/internal/dns/powerdns"
	"zoneforge/internal/i18n"
	"zoneforge/internal/operations"
)

// ConfirmDeletion carries out a deletion that happened outside Zoneforge.
//
// The secondaries go with it, on one confirmation. A copy on a secondary is
// only a copy - without its primary it expires on its own anyway - and asking
// per node produces half-cleaned clusters, because somebody stops clicking
// after the third one.
func (o *Orchestrator) ConfirmDeletion(ctx context.Context, actor Actor, zoneID string) (*operations.Operation, error) {
	zone, err := o.zones.ByID(ctx, zoneID)
	if err != nil {
		return nil, err
	}

	rec, err := o.ops.Start(ctx, operations.StartInput{
		Type: "zone.deletion_confirmed", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(), ActorUserID: actor.UserID,
		ActorName: actor.Name, RequestID: actor.RequestID,
	})
	if err != nil {
		return nil, err
	}

	// One last snapshot attempt: if any node still holds the zone, this is the
	// final chance to keep its contents before they are gone for good.
	if snapshot, err := o.TakeSnapshot(ctx, zone, true); err == nil {
		rec.Note(ctx, i18n.TC(ctx, "zones.restore.step_snapshot"),
			i18n.TC(ctx, "zones.restore.snapshot_saved", i18n.P{"serial": snapshot.Serial, "count": snapshot.RRsetCount}))
	} else {
		rec.Note(ctx, i18n.TC(ctx, "zones.restore.step_snapshot"),
			i18n.TC(ctx, "zones.restore.snapshot_impossible"))
	}

	for _, placement := range zone.Placements {
		node, err := o.nodes.ByID(ctx, placement.NodeID)
		if err != nil {
			continue
		}

		client, err := o.nodes.Client(node)
		if err != nil {
			rec.Step(ctx, i18n.TC(ctx, "zones.restore.step_remove"), node.ID, node.Name, err)
			continue
		}

		err = client.DeleteZone(ctx, zone.Name)
		if errors.Is(err, powerdns.ErrNotFound) {
			rec.Skip(ctx, i18n.TC(ctx, "zones.restore.step_remove"), node.ID, node.Name, i18n.TC(ctx, "zones.restore.was_absent"))
			continue
		}
		rec.Step(ctx, i18n.TC(ctx, "zones.restore.step_remove"), node.ID, node.Name, err)
	}

	if err := o.zones.Delete(ctx, zone.ID); err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.restore.step_remove_zoneforge"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.restore.remove_failed")), err
	}
	rec.Step(ctx, i18n.TC(ctx, "zones.restore.step_remove_zoneforge"), "", "", nil)

	return rec.Finish(ctx, i18n.TC(ctx, "zones.restore.removed_everywhere", i18n.P{"zone": zone.Display()})), nil
}

// RestoreResult reports where the content came from.
type RestoreResult struct {
	Source     string `json:"source"`
	Serial     uint32 `json:"serial"`
	RRsetCount int    `json:"rrset_count"`
}

// Restore rebuilds a zone that is gone from its primary.
//
// Two kinds of source: a secondary that still holds the zone, and the newest
// stored state. Whichever has the higher serial is used - a secondary can lag
// behind the state that was stored last. Where neither exists the operation
// stops and says so rather than creating an empty zone that looks restored.
func (o *Orchestrator) Restore(ctx context.Context, actor Actor, zoneID string) (*operations.Operation, error) {
	zone, err := o.zones.ByID(ctx, zoneID)
	if err != nil {
		return nil, err
	}

	rec, err := o.ops.Start(ctx, operations.StartInput{
		Type: "zone.restore", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(), ActorUserID: actor.UserID,
		ActorName: actor.Name, RequestID: actor.RequestID,
	})
	if err != nil {
		return nil, err
	}

	primary, err := o.zones.PrimaryPlacement(ctx, zone.ID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.secondary.step_find_primary"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.secondary.no_primary")), err
	}

	primaryNode, err := o.nodes.ByID(ctx, primary.NodeID)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_load_primary"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "nodes.error.primary_missing")), err
	}

	primaryClient, err := o.nodes.Client(primaryNode)
	if err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.restore.step_contact_primary"), primaryNode.ID, primaryNode.Name, err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.restore.primary_unreachable")), err
	}

	// --- Choose the source --------------------------------------------------
	var candidates []restoreSource
	wasSigned := false

	// Every known serial counts for the new one: also that of a node that is
	// not answering right now but will serve the zone again later.
	knownSerials := []uint32{}
	for _, placement := range zone.Placements {
		knownSerials = append(knownSerials, placement.ObservedSerial)
	}

	for _, placement := range zone.Placements {
		if placement.NodeID == primary.NodeID {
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

		remote, err := client.Zone(ctx, zone.Name)
		if err != nil {
			continue
		}

		knownSerials = append(knownSerials, remote.Serial)
		if carriesSignatures(remote) {
			wasSigned = true
		}
		candidates = append(candidates,
			sourceFromRemote(ctx, remote, zone.Name, "Secondary "+node.Name))
	}

	if latest, err := o.zones.LatestSnapshot(ctx, zone.ID); err == nil {
		full, err := o.zones.SnapshotContent(ctx, latest.ID)
		if err != nil {
			rec.Step(ctx, i18n.TC(ctx, "zones.restore.step_read_snapshot"), "", "", err)
		} else if _, _, err := rrsetsFromZoneFile(ctx, full.Content, zone.Name); err != nil {
			rec.Step(ctx, i18n.TC(ctx, "zones.restore.step_read_snapshot"), "", "", err)
		} else {
			stored := sourceFromZoneFile(ctx, full.Content, zone.Name,
				i18n.TC(ctx, "zones.restore.snapshot_of", i18n.P{"time": latest.CreatedAt}))
			stored.serial = latest.Serial
			knownSerials = append(knownSerials, latest.Serial)
			candidates = append(candidates, stored)
		}
	}

	source := chooseRestoreSource(candidates)
	if source == nil {
		// Neither a placeholder name server nor an empty zone is created here:
		// both would look like a restored zone without being one.
		message := i18n.TC(ctx, "zones.restore.no_source")
		if len(candidates) > 0 {
			message = i18n.TC(ctx, "zones.restore.no_ns")
		}
		err := errors.New(i18n.TC(ctx, "zones.restore.recreate", i18n.P{"message": message}))
		rec.Step(ctx, i18n.TC(ctx, "zones.restore.source"), "", "", err)
		return rec.Finish(ctx, err.Error()), err
	}

	rec.Note(ctx, i18n.TC(ctx, "zones.restore.source"), i18n.TC(ctx, "zones.restore.source_summary", i18n.P{"source": source.label, "serial": source.serial, "count": len(source.sets)}))
	for _, candidate := range candidates {
		if candidate.label == source.label || !candidate.usable() {
			continue
		}
		rec.Note(ctx, i18n.TC(ctx, "zones.restore.unused"), i18n.TC(ctx, "zones.restore.not_newer", i18n.P{"source": candidate.label, "serial": candidate.serial}))
	}

	// --- Create the zone ----------------------------------------------------
	if _, err := primaryClient.Zone(ctx, zone.Name); err == nil {
		err := errors.New(i18n.TC(ctx, "zones.restore.error.exists_on_primary"))
		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_not_existing"), primaryNode.ID, primaryNode.Name, err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.restore.exists_again")), err
	}

	// Zone, SOA and records in one call: if it fails, nothing half-done is
	// left on the primary, and the restore can be repeated.
	rrsets := append([]powerdns.RRset{
		restoredSOA(zone.Name, source, highestSerial(knownSerials...)),
	}, forCreation(source.sets)...)

	_, err = primaryClient.CreateZone(ctx, powerdns.CreateZoneInput{
		Name: zone.Name, Kind: "Master", Nameservers: source.nameservers,
		RRsets: rrsets,
		// As with a new zone: without this value the serial would stay the
		// same after later changes, and no secondary would fetch anything.
		SOAEditAPI: "DEFAULT",
	})
	rec.Step(ctx, i18n.TC(ctx, "zones.restore.step_create", i18n.P{"count": len(source.sets)}),
		primaryNode.ID, primaryNode.Name, err)
	if err != nil {
		return rec.Finish(ctx, i18n.TC(ctx, "zones.create.primary_create_failed")), err
	}

	// --- Set up the secondaries again ---------------------------------------
	for _, placement := range zone.Placements {
		if placement.NodeID == primary.NodeID {
			continue
		}

		node, err := o.nodes.ByID(ctx, placement.NodeID)
		if err != nil {
			continue
		}
		client, err := o.nodes.Client(node)
		if err != nil {
			rec.Step(ctx, i18n.TC(ctx, "zones.create.step_secondary"), node.ID, node.Name, err)
			continue
		}

		if _, err := client.Zone(ctx, zone.Name); err == nil {
			rec.Skip(ctx, i18n.TC(ctx, "zones.create.step_secondary"), node.ID, node.Name,
				i18n.TC(ctx, "zones.restore.already_present"))
		} else {
			_, err = client.CreateZone(ctx, powerdns.CreateZoneInput{
				Name: zone.Name, Kind: "Slave",
				Masters: []string{primaryNode.TransferAddress},
			})
			rec.Step(ctx, i18n.TC(ctx, "zones.create.step_secondary"), node.ID, node.Name, err)
			if err != nil {
				continue
			}
		}

		rec.Step(ctx, i18n.TC(ctx, "zones.create.step_trigger_transfer"), node.ID, node.Name,
			client.Retrieve(ctx, zone.Name))
	}

	o.bindClusterTSIG(ctx, rec, zone.ID)

	rec.Step(ctx, i18n.TC(ctx, "zones.create.step_notify"), primaryNode.ID, primaryNode.Name,
		primaryClient.Notify(ctx, zone.Name))

	if err := o.zones.MarkMissing(ctx, zone.ID, false); err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.restore.step_reset"), "", "", err)
	}

	o.observe(ctx, rec, zone)

	// The keys of a signed zone live only on the primary and are lost with
	// the zone. That cannot be repaired, but it must be mentioned: a DS record
	// at the registry would otherwise point to keys that no longer exist.
	signedHint := ""
	if wasSigned {
		rec.Note(ctx, "DNSSEC",
			i18n.TC(ctx, "zones.restore.was_signed"))
		signedHint = i18n.TC(ctx, "zones.restore.was_signed_suffix")
	}

	if rec.Failed() {
		return rec.Finish(ctx, i18n.TC(ctx, "zones.restore.partial", i18n.P{"zone": zone.Display(), "source": source.label, "hint": signedHint})), nil
	}
	return rec.Finish(ctx, i18n.TC(ctx, "zones.restore.done", i18n.P{"zone": zone.Display(), "source": source.label})+signedHint), nil
}

// Restoring all zones is done by the handler as a background operation,
// which twenty zones on three nodes require. There is deliberately no second
// path for the same thing here.

// DeleteEverywhere removes a zone deliberately: first from the secondaries,
// then from the primary, then from Zoneforge.
//
// The order matters. Removing the primary first would leave the secondaries
// holding a copy whose source is gone - they keep answering until the expire
// timer runs out, which can be a week. Removing them first means no node
// answers for a zone that is supposed to be gone.
func (o *Orchestrator) DeleteEverywhere(ctx context.Context, actor Actor, zoneID string) (*operations.Operation, error) {
	zone, err := o.zones.ByID(ctx, zoneID)
	if err != nil {
		return nil, err
	}

	rec, err := o.ops.Start(ctx, operations.StartInput{
		Type: "zone.deleted", ObjectType: "zone", ObjectID: zone.ID,
		ObjectLabel: zone.Display(), ActorUserID: actor.UserID,
		ActorName: actor.Name, RequestID: actor.RequestID,
	})
	if err != nil {
		return nil, err
	}

	// A last snapshot before the data is gone. That is the difference between
	// "deleted" and "irrecoverable".
	if snapshot, err := o.TakeSnapshot(ctx, zone, true); err == nil {
		rec.Note(ctx, i18n.TC(ctx, "zones.restore.step_snapshot"), i18n.TC(ctx, "zones.restore.snapshot_saved", i18n.P{"serial": snapshot.Serial, "count": snapshot.RRsetCount}))
	} else {
		rec.Note(ctx, i18n.TC(ctx, "zones.restore.step_snapshot"),
			i18n.TC(ctx, "zones.restore.snapshot_impossible_any"))
	}

	primary, primaryErr := o.zones.PrimaryPlacement(ctx, zone.ID)

	deleteOn := func(nodeID string) {
		node, err := o.nodes.ByID(ctx, nodeID)
		if err != nil {
			return
		}

		client, err := o.nodes.Client(node)
		if err != nil {
			rec.Step(ctx, i18n.TC(ctx, "zones.restore.step_remove"), node.ID, node.Name, err)
			return
		}

		err = client.DeleteZone(ctx, zone.Name)
		if errors.Is(err, powerdns.ErrNotFound) {
			rec.Skip(ctx, i18n.TC(ctx, "zones.restore.step_remove"), node.ID, node.Name, i18n.TC(ctx, "zones.restore.was_absent"))
			return
		}
		rec.Step(ctx, i18n.TC(ctx, "zones.restore.step_remove"), node.ID, node.Name, err)
	}

	// Secondaries first.
	for _, placement := range zone.Placements {
		if primaryErr == nil && placement.NodeID == primary.NodeID {
			continue
		}
		deleteOn(placement.NodeID)
	}

	if primaryErr == nil {
		deleteOn(primary.NodeID)
	}

	if err := o.zones.Delete(ctx, zone.ID); err != nil {
		rec.Step(ctx, i18n.TC(ctx, "zones.restore.step_remove_zoneforge"), "", "", err)
		return rec.Finish(ctx, i18n.TC(ctx, "zones.restore.remove_failed")), err
	}
	rec.Step(ctx, i18n.TC(ctx, "zones.restore.step_remove_zoneforge"), "", "", nil)

	return rec.Finish(ctx, i18n.TC(ctx, "zones.restore.removed_all_nodes", i18n.P{"zone": zone.Display()})), nil
}
